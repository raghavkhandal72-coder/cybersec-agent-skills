#!/usr/bin/env python3
"""Scan a repo for leaked credentials: cloud/API keys, tokens, private
keys, and high-entropy hardcoded secrets. JSON or SARIF 2.1.0 output.
Stdlib only, Python 3.10+.

Evidence is always REDACTED (first 4 chars + length) — the scanner never
prints a full secret into logs or reports. Lexical heuristics: a hit is a
review lead, and a clean scan does not prove no secret exists (encoded,
split, or novel-format secrets are missed). Rotate any real credential
found; deleting it from HEAD does not remove it from git history.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "target", "vendor", "build",
             "__pycache__", ".venv", "venv"}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz",
                 ".woff", ".woff2", ".ico", ".lock", ".min.js"}
MAX_BYTES = 2_000_000

# (rule, regex, severity, title, guidance)
RULES = [
    ("secrets/aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high",
     "AWS access key ID",
     "Rotate the key in IAM, remove from history (git filter-repo), "
     "and use IAM roles / short-lived credentials instead."),
    ("secrets/github-token",
     r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|github_pat_[A-Za-z0-9_]{50,}",
     "high", "GitHub token",
     "Revoke the token in GitHub settings and issue a fine-grained, "
     "short-lived replacement stored in a secret manager."),
    ("secrets/slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "high",
     "Slack token",
     "Revoke/rotate the Slack token and load it from the environment."),
    ("secrets/stripe-key", r"\b[sr]k_live_[A-Za-z0-9]{16,}\b", "high",
     "Stripe live secret key",
     "Roll the key in the Stripe dashboard immediately; live keys in "
     "source are full account compromise."),
    ("secrets/private-key",
     r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "high",
     "Private key material",
     "Remove and rotate the key pair; private keys belong in a KMS/HSM "
     "or secret manager, never in the repo."),
    ("secrets/jwt",
     r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
     "medium", "Hardcoded JWT",
     "JWTs in source are usually long-lived credentials. Issue tokens "
     "at runtime and keep signing keys in a secret manager."),
    ("secrets/connection-string",
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
     r"[^/\s:@]+:[^/\s:@]{4,}@", "high",
     "Database connection string with password",
     "Rotate the database password and build the DSN from environment "
     "variables or a secret manager."),
]
COMPILED = [(r, re.compile(p), s, t, g) for r, p, s, t, g in RULES]
GENERIC_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|passwd|password|auth[_-]?token|"
    r"access[_-]?token)\b\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']")
PLACEHOLDERS = ("example", "placeholder", "your-", "your_", "xxxx",
                "changeme", "dummy", "sample", "test-", "fake", "<",
                "${", "os.environ", "getenv", "process.env", "redacted",
                "todo", "insert-", "n/a")


def entropy(text: str) -> float:
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact(secret: str) -> str:
    return f"{secret[:4]}…[redacted, {len(secret)} chars]"


def is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(p in low for p in PLACEHOLDERS) or len(set(value)) <= 3


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() not in SKIP_SUFFIXES:
            yield path


def scan_file(path: Path, rel: str) -> list[dict]:
    try:
        if path.stat().st_size > MAX_BYTES:
            return []
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    findings = []
    for lineno, line in enumerate(lines, 1):
        for rule_id, regex, severity, title, guidance in COMPILED:
            match = regex.search(line)
            if match and not is_placeholder(match.group(0)):
                findings.append({
                    "rule": rule_id, "file": rel, "line": lineno,
                    "severity": severity, "title": title,
                    "guidance": guidance,
                    "evidence": redact(match.group(0)),
                })
        generic = GENERIC_RE.search(line)
        if generic:
            value = generic.group(2)
            if not is_placeholder(value) and entropy(value) >= 3.5:
                findings.append({
                    "rule": "secrets/hardcoded-secret", "file": rel,
                    "line": lineno, "severity": "medium",
                    "title": f"Hardcoded {generic.group(1).lower()} "
                             "(high-entropy value)",
                    "guidance": "Move the value to an environment variable "
                                "or secret manager and rotate it — anything "
                                "committed should be treated as public.",
                    "evidence": f"{generic.group(1)} = {redact(value)}",
                })
    return findings


def scan(root: Path) -> list[dict]:
    findings = []
    for path in iter_files(root):
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        findings.extend(scan_file(path, rel))
    return findings


def to_sarif(findings: list[dict]) -> dict:
    level = {"high": "error", "medium": "warning", "info": "note"}
    rules, seen = [], set()
    for f in findings:
        if f["rule"] not in seen:
            seen.add(f["rule"])
            rules.append({
                "id": f["rule"],
                "name": f["rule"].split("/")[-1].replace("-", " ").title()
                        .replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["guidance"]},
                "defaultConfiguration": {"level": level[f["severity"]]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "secret-scanner/scan_secrets",
                                "version": "0.2.0", "rules": rules}},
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
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit 1 if any high-severity finding")
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    findings = scan(root)
    report: object = to_sarif(findings) if args.format == "sarif" else {
        "tool": "scan_secrets", "root": str(root), "findings": findings}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.fail_on_findings and any(
            f["severity"] == "high" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
