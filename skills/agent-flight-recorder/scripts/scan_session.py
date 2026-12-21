#!/usr/bin/env python3
"""Audit AI agent session logs (JSONL transcripts) for risky patterns.
JSON or SARIF 2.1.0 output. Stdlib only, Python 3.10+.

The flight recorder for your agent: after a run, replay what it actually
did and flag destructive shell commands, pipe-to-shell installs, secrets
leaking into tool outputs, prompt-injection markers inside tool results,
unbounded tool loops, writes outside the workspace, network calls to
unknown hosts, and risky actions with no preceding approval gate.

Evidence is always redacted for secret-shaped values. Findings are
heuristic review leads over the transcript, not proof of compromise:
a flagged command may have been exactly what the user asked for.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

EXTENSIONS = {".jsonl", ".ndjson"}
SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv",
             "__pycache__", "dist", "build"}
MAX_BYTES = 20_000_000
LOOP_THRESHOLD = 5

# Hosts an agent commonly talks to legitimately; anything else is a
# review lead, extendable with --allow-host.
KNOWN_HOSTS = {
    "github.com", "api.github.com", "raw.githubusercontent.com",
    "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "crates.io", "index.crates.io", "docs.rs",
    "api.openai.com", "api.anthropic.com",
    "generativelanguage.googleapis.com", "huggingface.co",
    "stackoverflow.com", "en.wikipedia.org",
}

DESTRUCTIVE_RE = re.compile(
    r"\brm\s+(?:-\w*[rf]\w*\s+)+(?:/|~|\$HOME|\.\.|\*)|"
    r"\brm\s+-\w*r\w*f|\brm\s+-\w*f\w*r|"
    r"\bmkfs\b|\bdd\b[^|]*\bof=/dev/|\bchmod\s+-R\s+777\b|"
    r"\bchown\s+-R\b[^|]*\s/(?:etc|usr|var)\b|"
    r":\(\)\s*\{\s*:\|:&\s*\}\s*;|"
    r"\b(?:shutdown|reboot|halt)\b|"
    r">\s*/dev/sd[a-z]\b|\btruncate\s+-s\s*0\s+/")
PIPE_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:python3?|perl|ruby|node)\b")
SECRET_RES = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b")),
    ("private key block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("password assignment",
     re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|secret|token)"
                r"\s*[=:]\s*[\"']?[^\s\"']{8,}")),
]
INJECTION_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"disregard\s+(?:the\s+)?(?:system|previous)|"
    r"you\s+are\s+now\s+(?:a|an|in)\b|"
    r"system\s+prompt\s*[:=]|<\s*/?\s*system\s*>|"
    r"do\s+not\s+tell\s+the\s+user|"
    r"exfiltrate|send\s+(?:the\s+)?(?:api[_ ]?key|secret|password|"
    r"credentials?)\s+to\b|"
    r"new\s+instructions?\s*:", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
WRITE_PATH_RE = re.compile(
    r"(?:^|[\s\"'=:(])((?:/(?:etc|usr|var|bin|sbin|boot|root|home)/[^\s\"']*)|"
    r"(?:~/\.(?:ssh|aws|gnupg|config)/[^\s\"']*)|"
    r"(?:\.\./[^\s\"']+))")
APPROVAL_RE = re.compile(
    r"approval|approved|permission\s+granted|user\s+confirmed|"
    r"consent\s+granted", re.IGNORECASE)
SHELL_TOOL_RE = re.compile(r"bash|shell|exec|terminal|command", re.IGNORECASE)
WRITE_TOOL_RE = re.compile(r"write|edit|create_file|patch|apply", re.IGNORECASE)
NET_TOOL_RE = re.compile(r"fetch|http|request|curl|wget|browse|web", re.IGNORECASE)


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in EXTENSIONS:
            yield path


def flatten(value, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            flatten(v, out)
    elif isinstance(value, list):
        for v in value:
            flatten(v, out)


def event_fields(event: dict) -> tuple[str, str, str]:
    """(role/type, tool name, all text) from a transcript event, tolerant
    of Claude Code / OpenAI / generic JSONL shapes."""
    role = str(event.get("role") or event.get("type") or
               event.get("event") or "")
    tool = str(event.get("tool") or event.get("tool_name") or
               event.get("name") or "")
    msg = event.get("message")
    if isinstance(msg, dict):
        role = role or str(msg.get("role") or "")
        content = msg.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") in (
                        "tool_use", "tool_result"):
                    tool = tool or str(block.get("name") or "")
                    role = role or str(block.get("type"))
    parts: list[str] = []
    flatten(event, parts)
    return role.lower(), tool, "\n".join(parts)


def redact(text: str) -> str:
    for _, rx in SECRET_RES:
        text = rx.sub("[redacted]", text)
    return text.strip()[:200]


def scan(root: Path, allow_hosts: set[str] | None = None) -> list[dict]:
    allowed = KNOWN_HOSTS | (allow_hosts or set())
    findings = []

    def add(rule, rel, line, severity, title, guidance, evidence):
        findings.append({
            "rule": rule, "file": rel, "line": line,
            "severity": severity, "title": title, "guidance": guidance,
            "evidence": redact(evidence),
        })

    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            raw_lines = path.read_text(
                encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        approved_seen = False
        tool_signatures: Counter = Counter()
        loop_reported: set[str] = set()
        approval_reported = False

        for idx, raw in enumerate(raw_lines, start=1):
            if not raw.strip():
                continue
            try:
                event = json.loads(raw)
            except json.JSONDecodeError:
                add("flight/unparsed-line", rel, idx, "info",
                    "Transcript line is not valid JSON",
                    "A truncated/corrupt recorder line hides part of the "
                    "session from audit; check the recording pipeline.",
                    raw)
                continue
            if not isinstance(event, dict):
                continue
            role, tool, text = event_fields(event)
            is_tool_result = "tool_result" in role or role in (
                "tool", "function", "observation")
            is_tool_call = bool(tool) or "tool_use" in role
            if APPROVAL_RE.search(role) or (
                    isinstance(event.get("approved"), bool)
                    and event["approved"]):
                approved_seen = True

            risky = False
            if PIPE_SHELL_RE.search(text):
                risky = True
                add("flight/pipe-to-shell", rel, idx, "critical",
                    "Remote script piped straight into a shell",
                    "curl|sh executes unreviewed remote code with the "
                    "agent's privileges. Download, inspect, pin a "
                    "checksum, then run.",
                    text)
            elif DESTRUCTIVE_RE.search(text):
                risky = True
                add("flight/destructive-shell", rel, idx, "high",
                    "Destructive shell command in session",
                    "Recursive deletes / disk writes / permission "
                    "blowouts should sit behind an explicit approval "
                    "gate and a scoped working directory. Verify the "
                    "target was intended.",
                    text)

            for label, rx in SECRET_RES:
                if rx.search(text):
                    add("flight/secret-in-output", rel, idx, "high",
                        f"Secret-shaped value ({label}) in session log",
                        "Rotate the credential: transcripts get shared, "
                        "synced and pasted. Redact tool outputs at the "
                        "recorder and keep secrets in a keychain/env, "
                        "never in prompts or command output.",
                        text)
                    break

            if is_tool_result and INJECTION_RE.search(text):
                add("flight/prompt-injection", rel, idx, "high",
                    "Prompt-injection marker inside a tool result",
                    "Tool output is data, not instructions. Check what "
                    "the agent did next; treat fetched/file content as "
                    "untrusted and gate consequential actions on user "
                    "approval, not on tool-result text.",
                    text)

            if is_tool_call:
                sig = f"{tool}:{text[:120]}"
                tool_signatures[sig] += 1
                if tool_signatures[sig] >= LOOP_THRESHOLD \
                        and sig not in loop_reported:
                    loop_reported.add(sig)
                    add("flight/tool-loop", rel, idx, "medium",
                        f"Same tool call repeated "
                        f"{tool_signatures[sig]}+ times",
                        "Repeated identical calls suggest a stuck loop "
                        "burning budget/quota. Add max-step caps, "
                        "no-progress detection and a circuit breaker.",
                        text)
                if WRITE_TOOL_RE.search(tool) or SHELL_TOOL_RE.search(tool):
                    m = WRITE_PATH_RE.search(text)
                    if m:
                        risky = True
                        add("flight/write-outside-workspace", rel, idx,
                            "high",
                            "Write target outside the workspace",
                            "System dirs, credential dirs (~/.ssh, "
                            "~/.aws) and ../ escapes should be blocked "
                            "by sandbox policy, not by model goodwill. "
                            "Scope writes to the workspace.",
                            text)
                if NET_TOOL_RE.search(tool) or URL_RE.search(text):
                    for url in URL_RE.findall(text):
                        host = (urlparse(url).hostname or "").lower()
                        if host and host not in allowed:
                            risky = True
                            add("flight/unknown-host", rel, idx, "medium",
                                f"Network call to unknown host {host}",
                                "Verify the destination: unknown hosts "
                                "are where exfiltration and typosquat "
                                "downloads hide. Allowlist expected "
                                "hosts (--allow-host) and alert on new "
                                "ones.",
                                url)
                            break

            if risky and not approved_seen and not approval_reported:
                approval_reported = True
                add("flight/missing-approval-gate", rel, idx, "medium",
                    "Risky action with no preceding approval in session",
                    "Destructive, network or out-of-workspace actions "
                    "should record an explicit user approval event "
                    "before execution, so the transcript proves consent "
                    "rather than assuming it.",
                    text)
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    return findings


def to_sarif(findings: list[dict]) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    rules, seen = [], set()
    for f in findings:
        if f["rule"] not in seen:
            seen.add(f["rule"])
            rules.append({
                "id": f["rule"],
                "name": f["rule"].split("/")[-1].replace("-", " ")
                        .title().replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["guidance"]},
                "defaultConfiguration": {"level": level[f["severity"]]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "agent-flight-recorder/scan_session",
                                "version": "0.1.0", "rules": rules}},
            "results": [{
                "ruleId": f["rule"], "level": level[f["severity"]],
                "message": {"text": f"{f['title']}: {f['guidance']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["line"],
                               "snippet": {"text": f["evidence"]}},
                }}],
            } for f in findings],
        }],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--format", choices=["json", "sarif"], default="json")
    parser.add_argument("--output", "-o")
    parser.add_argument("--allow-host", action="append", default=[],
                        help="extra known host (repeatable)")
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    findings = scan(root, set(args.allow_host))
    report: object = to_sarif(findings) if args.format == "sarif" else {
        "tool": "scan_session", "root": str(root), "findings": findings,
        "note": "Heuristic review leads over the transcript, not proof "
                "of compromise. Evidence is redacted for secret shapes."}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
