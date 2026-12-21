#!/usr/bin/env python3
"""Indirect Taint Tracker: untrusted data flowing into privileged sinks.

    python3 scan_taint.py <repo>                 # JSON
    python3 scan_taint.py <repo> --format sarif -o taint.sarif

Multi-agent workflows ingest webpages, emails and PDFs, then hand the
text to tools that can run shell commands, write files, push git or
POST to the network. That is the indirect prompt-injection path: the
attacker never talks to your agent, they plant instructions in data
your agent reads. This scanner tracks, per file, variables assigned
from untrusted sources (web fetch, email/PDF parsing, user input,
request parameters, argv) and flags them reaching privileged sinks
(shell exec, eval, file write/delete, git push, network POST, raw
SQL) without a sanitizer on the path.

Honest limits: this is a lexical, intra-file dataflow heuristic, not
AST/SSA taint analysis. It follows simple assignments (including
+= and f-string/format interpolation) and tainted-looking parameter
names; it does not follow calls across functions/files, containers,
or aliasing. A clean scan is not proof of safety, and a finding is a
review lead: confirm the data really is attacker-controlled and the
sink really is privileged. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx", ".rb", ".go",
              ".java", ".php", ".sh"}
SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv",
             "__pycache__", "dist", "build"}
MAX_BYTES = 5_000_000

# (source label, regex) — where attacker-controlled text enters.
SOURCES = [
    ("web-fetch", re.compile(
        r"\brequests\.(?:get|post|put|request)\s*\(|\burllib\.request"
        r"\.urlopen\s*\(|\burlopen\s*\(|\bfetch\s*\(|\baxios\."
        r"(?:get|post)\s*\(|\bhttpx\.(?:get|post)\s*\(|\bcurl\b|"
        r"\.text\b.*\bresponse\b|\bresponse\.(?:text|content|json)"
        r"\s*\(?", re.I)),
    ("email", re.compile(
        r"\bimaplib\b|\bmailbox\.|\bemail\.message|\bparse_email\b|"
        r"\bget_payload\s*\(|\bmsg\[.body.\]|"
        r"\bemail_(?:body|content|text)\b", re.I)),
    ("pdf/document", re.compile(
        r"\bPyPDF2\b|\bpypdf\b|\bpdfminer\b|\bfitz\.open\s*\(|"
        r"\bextract_text\s*\(|\bPdfReader\s*\(|\bdocx\.Document\s*\(",
        re.I)),
    ("user-input", re.compile(
        r"\binput\s*\(|\bsys\.argv\b|\bprocess\.argv\b|"
        r"\brequest\.(?:args|form|json|data|values|get_json)\b|"
        r"\breq\.(?:body|query|params)\b|\bprompt\s*\(", re.I)),
    ("tool-output", re.compile(
        r"\btool_(?:result|output|response)\b|"
        r"\bsearch_results?\b|\bscraped_(?:text|content|page)\b|"
        r"\bwebpage_(?:text|content)\b|\bpage_content\b", re.I)),
]

# Parameter/variable names that are tainted by naming convention.
TAINTED_NAME = re.compile(
    r"^(?:untrusted|user_input|web_(?:content|text|page)|page_content|"
    r"email_(?:body|content|text)|pdf_(?:text|content)|"
    r"scraped_(?:text|content)|tool_(?:result|output)|"
    r"external_(?:data|text|content)|raw_(?:input|html|page))",
    re.I)

SANITIZERS = re.compile(
    r"\b(?:sanitize|sanitise|escape|shlex\.quote|html\.escape|"
    r"bleach\.clean|validate|allowlist|allow_list|whitelist|"
    r"parameterize|parameterise|quote_identifier|"
    r"strip_instructions|neutralize|neutralise)\b", re.I)

# (rule, severity, title, guidance, regex)
SINKS = [
    ("taint/shell-exec", "critical", "Untrusted data reaches shell exec",
     "Attacker-controlled text in a shell command is remote code "
     "execution via the agent. Never interpolate ingested content "
     "into a command; use an allowlisted argv array with no shell, "
     "and require human approval for privileged execution.",
     re.compile(r"\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call|"
                r"check_output)\s*\(|\bexecSync\s*\(|\bspawn\s*\(|"
                r"\bshell\s*=\s*True\b|\bchild_process\b", re.I)),
    ("taint/code-eval", "critical", "Untrusted data reaches eval/exec",
     "Evaluating ingested text as code hands the attacker your "
     "process. Parse data with a real parser (json, ast.literal_eval) "
     "and never eval/exec content from web, email or documents.",
     re.compile(r"\beval\s*\(|\bexec\s*\(|\bFunction\s*\(", re.I)),
    ("taint/git-push", "high", "Untrusted data reaches git push/commit",
     "Ingested content steering a git push can publish attacker "
     "changes under your identity. Gate push/commit behind explicit "
     "human approval and an allowlist of paths and remotes.",
     re.compile(r"\bgit\s+(?:push|commit)\b", re.I)),
    ("taint/file-write", "high", "Untrusted data reaches file write/delete",
     "Writing or deleting files with attacker-controlled paths or "
     "content is how indirect injection persists. Constrain writes "
     "to a workspace allowlist, reject path traversal, and diff "
     "before applying.",
     re.compile(r"\bopen\s*\([^)]*,\s*[\"'][wa]|\bwrite_text\s*\(|"
                r"\bwrite_bytes\s*\(|\.write\s*\(|\bos\.remove\s*\(|"
                r"\bshutil\.rmtree\s*\(|\bfs\.writeFile", re.I)),
    ("taint/network-post", "high",
     "Untrusted data reaches outbound network call",
     "Posting ingested content (or to an ingested URL) is the "
     "exfiltration leg of indirect injection. Allowlist destination "
     "hosts and never send secrets or workspace data on a "
     "data-driven instruction.",
     re.compile(r"\brequests\.(?:post|put|patch)\s*\(|"
                r"\bhttpx\.(?:post|put)\s*\(|\bfetch\s*\([^)]*method"
                r"\s*:\s*[\"']POST|\bsocket\.send", re.I)),
    ("taint/sql-exec", "high", "Untrusted data reaches raw SQL",
     "String-built SQL from ingested text is injection into your "
     "database. Use parameterized queries; never format external "
     "content into a query string.",
     re.compile(r"\bcursor\.execute\s*\(|\bexecute\s*\(\s*f[\"']|"
                r"\braw_query\s*\(", re.I)),
]

ASSIGN = re.compile(
    r"^\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_][A-Za-z0-9_]*)"
    r"\s*(\+?=)\s*(.+)$")
PARAMS = re.compile(r"\bdef\s+\w+\s*\(([^)]*)\)|"
                    r"\bfunction\s+\w+\s*\(([^)]*)\)")
SECRET_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|"
    r"sk-(?:ant-)?[A-Za-z0-9_-]{20,})\b")


def _evidence(line: str) -> str:
    return SECRET_RE.sub("[redacted]", line.strip())[:200]


def _vars_in(expr: str) -> set[str]:
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expr))


def scan_file(path: Path, rel: str) -> list[dict]:
    try:
        if path.stat().st_size > MAX_BYTES:
            return []
        lines = path.read_text(encoding="utf-8",
                               errors="ignore").splitlines()
    except OSError:
        return []
    findings = []
    # var -> (source label, line where taint entered)
    tainted: dict[str, tuple[str, int]] = {}
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        # Tainted-by-name function parameters.
        param_match = PARAMS.search(line)
        if param_match:
            params = param_match.group(1) or param_match.group(2) or ""
            for param in params.split(","):
                name = param.strip().split(":")[0].split("=")[0].strip()
                if name and TAINTED_NAME.match(name):
                    tainted[name] = ("parameter", idx)
        # Sink check runs before assignment update so `x = sink(x)`
        # and same-line source->sink both fire.
        line_vars = _vars_in(line)
        hit_vars = sorted(v for v in line_vars if v in tainted)
        source_hit = next((label for label, rx in SOURCES
                           if rx.search(line)), None)
        sanitized = bool(SANITIZERS.search(line))
        for rule, severity, title, guidance, rx in SINKS:
            if not rx.search(line):
                continue
            if hit_vars and not sanitized:
                var = hit_vars[0]
                label, src_line = tainted[var]
                findings.append({
                    "rule": rule, "file": rel, "line": idx,
                    "severity": severity,
                    "title": f"{title} ({label} via `{var}`, "
                             f"tainted at line {src_line})",
                    "guidance": guidance,
                    "evidence": _evidence(line),
                    "source": label, "sink": rule.split("/")[-1],
                    "variable": var, "source_line": src_line,
                })
            elif source_hit and not sanitized and \
                    rule != "taint/network-post":
                # Direct source->sink on one line (network-post is
                # itself a source shape, so it needs a tainted var).
                findings.append({
                    "rule": rule, "file": rel, "line": idx,
                    "severity": severity,
                    "title": f"{title} (direct {source_hit} source)",
                    "guidance": guidance,
                    "evidence": _evidence(line),
                    "source": source_hit,
                    "sink": rule.split("/")[-1],
                    "variable": "", "source_line": idx,
                })
        # Assignment taint propagation / cleansing.
        assign = ASSIGN.match(line)
        if assign:
            var, op, expr = assign.groups()
            expr_vars = _vars_in(expr)
            expr_source = next((label for label, rx in SOURCES
                                if rx.search(expr)), None)
            flows = [v for v in expr_vars if v in tainted]
            if SANITIZERS.search(expr):
                if op == "=":
                    tainted.pop(var, None)
            elif flows:
                tainted[var] = tainted[flows[0]]
            elif expr_source:
                tainted[var] = (expr_source, idx)
            elif TAINTED_NAME.match(var) and op == "=" and \
                    not re.match(r"^[\"'\d\[]", expr.strip()):
                # `email_body = message.get_payload()` style names
                # keep taint even if the source shape is unknown.
                tainted.setdefault(var, ("named-untrusted", idx))
            elif op == "=":
                tainted.pop(var, None)
    return findings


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
    for path in iter_files(root):
        rel = path.relative_to(root).as_posix() if root.is_dir() \
            else path.name
        findings.extend(scan_file(path, rel))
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
                "name": "taint-guard/scan_taint",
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
        "tool": "scan_taint", "root": str(root),
        "findings": findings,
        "note": "Lexical intra-file taint heuristic, not AST/dataflow "
                "proof. Confirm provenance and privilege before "
                "acting; a clean scan is not proof of safety."}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
