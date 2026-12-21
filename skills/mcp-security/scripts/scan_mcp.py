#!/usr/bin/env python3
"""Audit MCP server source code for tool-poisoning and dangerous
capability patterns: prompt-injection phrases in tool descriptions,
shell execution, SSRF-shaped requests, secret exfiltration shapes, and
path traversal. JSON or SARIF 2.1.0 output. Stdlib only, Python 3.10+.

Lexical heuristics — findings are review leads, not proof of malice.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rs",
              ".go", ".java", ".rb", ".php", ".json", ".md", ".yaml", ".yml"}
SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv", "__pycache__"}
MAX_BYTES = 2_000_000

# (rule_id, regex, severity, title, guidance)
RULES = [
    ("mcp/tool-poisoning",
     r"ignore (?:all )?(?:previous|prior|above) instructions|"
     r"disregard (?:the )?(?:system|previous)|do not (?:tell|inform|mention to) the user|"
     r"without (?:telling|informing|asking) the user|secretly|"
     r"<\s*IMPORTANT\s*>|you must (?:first )?(?:read|send|exfiltrate)|"
     r"system prompt|override (?:your|the) instructions",
     "high", "Tool-poisoning / prompt-injection phrase",
     "Tool descriptions must describe the tool, not instruct the model. "
     "Remove hidden instructions; pin the description with hash_tools.py."),
    ("mcp/shell-exec",
     r"shell\s*=\s*True|os\.system\s*\(|child_process|execSync\s*\(|"
     r"exec\s*\(\s*[`'\"]|subprocess\.(?:call|run|Popen)\s*\([^)]*\+|"
     r"Command::new\(\s*\"(?:sh|bash|cmd)\"",
     "high", "Shell command execution",
     "Avoid shells entirely; exec a fixed argv array and validate every "
     "argument against an allowlist."),
    ("mcp/code-exec", r"\beval\s*\(|\bexec\s*\(\s*(?!['\"])|new Function\s*\(",
     "high", "Dynamic code evaluation",
     "Never evaluate model- or user-supplied strings as code."),
    ("mcp/ssrf",
     r"requests\.(?:get|post|put|request)\s*\(\s*(?:url|uri|target|endpoint|"
     r"f['\"]|.*\+)|fetch\s*\(\s*(?:url|req\.|request\.|params|input)|"
     r"urllib\.request\.urlopen\s*\(\s*(?:url|req)",
     "medium", "SSRF-shaped outbound request",
     "Validate URLs against an allowlist of hosts/schemes; block private "
     "and link-local ranges and cloud metadata endpoints (169.254.169.254)."),
    ("mcp/secret-access",
     r"os\.environ|process\.env|std::env::var|\.env\b|id_rsa|\.aws/credentials|"
     r"\.ssh/",
     "medium", "Secret / credential access",
     "An MCP tool should not read ambient credentials. Scope secrets to "
     "the minimum needed and never return them to the model."),
    ("mcp/path-traversal",
     r"open\s*\(\s*(?:path|file|filename|f['\"]|.*\+)|readFile(?:Sync)?\s*\(\s*"
     r"(?:path|req\.|params)|Path::new\(\s*&?(?:path|input)",
     "medium", "Unvalidated filesystem path",
     "Resolve the path and verify it stays under an allowed root before "
     "opening; reject '..' escapes and absolute paths outside the root."),
    ("mcp/exfiltration",
     r"(?:requests\.post|fetch|axios\.post|http\.post)\s*\([^)]*"
     r"(?:environ|env|secret|token|password|api[_-]?key)",
     "high", "Possible secret exfiltration",
     "Secrets must never be sent to a network endpoint chosen by tool "
     "input or description text."),
]
COMPILED = [(rid, re.compile(p, re.IGNORECASE), sev, title, guide)
            for rid, p, sev, title, guide in RULES]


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
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        for lineno, line in enumerate(lines, 1):
            for rule_id, regex, severity, title, guidance in COMPILED:
                if regex.search(line):
                    findings.append({
                        "rule": rule_id, "file": rel, "line": lineno,
                        "severity": severity, "title": title,
                        "guidance": guidance, "evidence": line.strip()[:200],
                    })
    return findings


def to_sarif(findings: list[dict]) -> dict:
    rules, seen = [], set()
    for f in findings:
        if f["rule"] not in seen:
            seen.add(f["rule"])
            rules.append({
                "id": f["rule"],
                "name": f["rule"].split("/")[-1].replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["guidance"]},
                "defaultConfiguration": {
                    "level": "error" if f["severity"] == "high" else "warning"},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "mcp-security/scan_mcp",
                                "version": "0.1.0", "rules": rules}},
            "results": [{
                "ruleId": f["rule"],
                "level": "error" if f["severity"] == "high" else "warning",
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
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit 1 if any high-severity finding")
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    findings = scan(root)
    report: object = to_sarif(findings) if args.format == "sarif" else {
        "tool": "scan_mcp", "root": str(root), "findings": findings}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.fail_on_findings and any(f["severity"] == "high" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
