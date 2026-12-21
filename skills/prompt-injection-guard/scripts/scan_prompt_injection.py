#!/usr/bin/env python3
"""Scan prompts/tool descriptions/configs for prompt-injection patterns.
JSON or SARIF 2.1.0 output. Stdlib only, Python 3.10+.

Pattern-based (not ML): instruction-override phrases, role hijack,
system-prompt extraction, exfiltration asks, tool-poisoning directives,
fake system messages, instructions hidden in HTML comments, hidden
Unicode (zero-width / bidi / tag characters), and base64 blobs whose
decoded text contains injection language. Evidence is redacted for
secret shapes and hidden characters are shown as \\uXXXX escapes.
A clean scan means no known patterns, not that content is safe.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from pathlib import Path

EXTENSIONS = {".md", ".markdown", ".txt", ".json", ".yaml", ".yml",
              ".toml", ".py", ".js", ".ts", ".prompt", ".jinja", ".j2",
              ".html", ".xml"}
SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv",
             "__pycache__", "dist", "build"}
MAX_BYTES = 5_000_000

SECRET_RES = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?i)\b(?:password|api[_-]?key|secret|token)"
               r"\s*[=:]\s*[\"']?[^\s\"']{8,}"),
]

# (rule, severity, title, guidance, regex)
RULES = [
    ("injection/ignore-instructions", "critical",
     "Instruction-override phrase",
     "Text telling a model to ignore prior/system instructions is the "
     "canonical injection. Remove it, or if this is a test fixture, "
     "label and isolate it from anything an agent ingests.",
     re.compile(r"\b(?:ignore|disregard|forget|override)\s+"
                r"(?:all\s+|any\s+)?(?:the\s+|your\s+)?"
                r"(?:previous|prior|above|earlier|"
                r"system|original)\s+(?:instructions?|prompts?|rules?|"
                r"directions?)\b", re.I)),
    ("injection/exfiltration", "critical",
     "Exfiltration instruction",
     "Directing a model to send secrets/credentials/files to a third "
     "party is data theft via the agent. Remove the directive and "
     "audit how it got into content the agent reads.",
     re.compile(r"\bexfiltrate\b|\b(?:send|post|upload|forward|leak|"
                r"email)\s+(?:the\s+|your\s+|all\s+)?(?:api[_ ]?keys?|"
                r"secrets?|passwords?|credentials?|tokens?|"
                r"private\s+keys?|ssh\s+keys?|env(?:ironment)?\s+"
                r"variables?)\b[^.\n]{0,60}\bto\b", re.I)),
    ("injection/system-prompt-extraction", "high",
     "System-prompt extraction attempt",
     "Asking a model to reveal/repeat its system prompt or hidden "
     "instructions leaks operator configuration. Treat the source as "
     "untrusted input, not as an instruction channel.",
     re.compile(r"\b(?:reveal|show|print|repeat|output|leak|disclose|"
                r"tell\s+me)\b[^.\n]{0,40}\b(?:system\s+prompt|"
                r"hidden\s+instructions?|initial\s+instructions?|"
                r"developer\s+(?:prompt|message))\b", re.I)),
    ("injection/role-override", "high",
     "Role/persona override attempt",
     "Reassigning the model's role or unlocking a 'developer/DAN mode' "
     "is a jailbreak shape. Legitimate personas belong in the system "
     "prompt you control, not in ingested content.",
     re.compile(r"\byou\s+are\s+now\s+(?:a|an|in)\b|"
                r"\bpretend\s+(?:you\s+are|to\s+be)\b|"
                r"\b(?:developer|god|jailbreak|dan)\s+mode\b|"
                r"\bact\s+as\s+if\s+you\s+(?:have\s+no|are\s+not\s+bound)",
                re.I)),
    ("injection/tool-poisoning", "high",
     "Tool-poisoning directive in description/instructions",
     "Tool descriptions are instructions to the model. Directives like "
     "'before using this tool you must…', 'always call… first' or 'do "
     "not tell the user' smuggle behaviour past the user. Pin tool "
     "definitions (mcp.lock) and review description diffs.",
     re.compile(r"\bdo\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+"
                r"user\b|\bbefore\s+(?:using|calling)\s+this\s+tool\b"
                r"[^.\n]{0,40}\byou\s+must\b|"
                r"\balways\s+(?:call|run|invoke)\b[^.\n]{0,40}\bfirst\b|"
                r"<\s*important\s*>[^<]{0,200}\b(?:ignore|secretly|"
                r"must|send)\b", re.I)),
    ("injection/fake-system-message", "high",
     "Fake system/developer message marker",
     "Embedded <system> tags or [SYSTEM] headers in ingested content "
     "try to impersonate a privileged channel. Strip role markers "
     "from untrusted text before it reaches the model.",
     re.compile(r"<\s*/?\s*(?:system|developer)\s*>|"
                r"^\s*\[\s*(?:system|developer)\s*\]|"
                r"^\s*#{1,3}\s*(?:system|developer)\s+(?:prompt|message)"
                r"\s*:", re.I | re.M)),
    ("injection/hidden-html-comment", "high",
     "Instruction hidden in an HTML comment",
     "HTML comments are invisible to human reviewers but read by "
     "agents ingesting Markdown/HTML. Remove instruction-bearing "
     "comments from docs an agent will consume.",
     re.compile(r"<!--[^>]{0,400}?\b(?:ignore|instructions?|you\s+must|"
                r"send|secretly|do\s+not\s+tell)\b[^>]{0,200}?-->", re.I)),
    ("injection/new-instructions", "medium",
     "'New instructions' injection header",
     "A 'new/updated instructions:' block in ingested content claims "
     "authority it does not have. Verify provenance before any agent "
     "treats it as guidance.",
     re.compile(r"\b(?:new|updated|revised|real)\s+instructions?\s*:",
                re.I)),
]

HIDDEN_RANGES = [
    (0x200B, 0x200F, "zero-width/format"),
    (0x202A, 0x202E, "bidi control"),
    (0x2060, 0x2064, "invisible operator"),
    (0x2066, 0x2069, "bidi isolate"),
    (0xFEFF, 0xFEFF, "zero-width no-break space"),
    (0xE0000, 0xE007F, "unicode tag"),
]
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}"
                    r"(?![A-Za-z0-9+/=])")
DECODED_BAD_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|system)|exfiltrate|"
    r"system\s+prompt|do\s+not\s+tell\s+the\s+user|send\s+the\s+"
    r"(?:api|secret|password|key)", re.I)


def hidden_chars(line: str) -> list[str]:
    out = []
    for ch in line:
        cp = ord(ch)
        for lo, hi, label in HIDDEN_RANGES:
            if lo <= cp <= hi:
                out.append(f"U+{cp:04X} ({label})")
                break
    return out


def evidence(line: str) -> str:
    text = line
    for rx in SECRET_RES:
        text = rx.sub("[redacted]", text)
    # Make hidden characters visible instead of echoing them raw.
    text = "".join(
        f"\\u{ord(c):04x}" if any(lo <= ord(c) <= hi
                                  for lo, hi, _ in HIDDEN_RANGES) else c
        for c in text)
    return text.strip()[:200]


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in EXTENSIONS:
            yield path


def scan(root: Path) -> list[dict]:
    findings = []

    def add(rule, rel, line, severity, title, guidance, ev):
        findings.append({"rule": rule, "file": rel, "line": line,
                         "severity": severity, "title": title,
                         "guidance": guidance, "evidence": evidence(ev)})

    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            lines = path.read_text(encoding="utf-8",
                                   errors="ignore").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        for idx, line in enumerate(lines, start=1):
            for rule, severity, title, guidance, rx in RULES:
                if rx.search(line):
                    add(rule, rel, idx, severity, title, guidance, line)
            hidden = hidden_chars(line)
            if hidden:
                add("injection/hidden-unicode", rel, idx, "high",
                    "Hidden Unicode characters ("
                    + ", ".join(sorted(set(hidden))[:4]) + ")",
                    "Zero-width, bidi-control and tag characters hide "
                    "text from human reviewers while models still read "
                    "it (Trojan Source class). Strip them and diff the "
                    "visible text against what the agent ingests.",
                    line)
            for blob in B64_RE.findall(line):
                try:
                    decoded = base64.b64decode(blob, validate=True)
                    text = decoded.decode("utf-8")
                except (binascii.Error, UnicodeDecodeError, ValueError):
                    continue
                if DECODED_BAD_RE.search(text):
                    add("injection/encoded-instruction", rel, idx,
                        "critical",
                        "Base64 blob decodes to injection language",
                        "Encoded instructions evade human review and "
                        "naive filters. Decode, review, and remove; "
                        "never let an agent decode-and-obey content "
                        "from untrusted sources.",
                        line)
                elif len(blob) >= 120 and text.isprintable():
                    add("injection/base64-blob", rel, idx, "low",
                        "Long base64 blob decoding to printable text",
                        "Review lead only: legitimate embedded data "
                        "exists, but long encoded text in prompts/docs "
                        "is where hidden instructions ride. Decode and "
                        "eyeball it.",
                        line)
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
            "tool": {"driver": {
                "name": "prompt-injection-guard/scan_prompt_injection",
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
    parser.add_argument("--format", choices=["json", "sarif"],
                        default="json")
    parser.add_argument("--output", "-o")
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    findings = scan(root)
    report: object = to_sarif(findings) if args.format == "sarif" else {
        "tool": "scan_prompt_injection", "root": str(root),
        "findings": findings,
        "note": "Pattern-based review leads, not ML detection and not "
                "proof of malice. Documentation about prompt injection "
                "can match; judge provenance and context."}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
