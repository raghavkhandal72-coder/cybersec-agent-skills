#!/usr/bin/env python3
"""Audit GitHub Actions workflows for supply-chain weaknesses:
unpinned action refs, over-broad GITHUB_TOKEN permissions,
script injection via ${{ }} in run:, pull_request_target misuse,
and curl|bash installs. JSON or SARIF 2.1.0 output.
Stdlib only, Python 3.10+ (line-based; no YAML dependency).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
EXPR_RE = re.compile(r"\$\{\{\s*([^}]+)\}\}")
DANGEROUS_CONTEXTS = (
    "github.event.issue.title", "github.event.issue.body",
    "github.event.pull_request.title", "github.event.pull_request.body",
    "github.event.comment.body", "github.event.review.body",
    "github.event.pages", "github.head_ref",
)


def workflow_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    candidates = []
    workflows_dir = root / ".github" / "workflows"
    search_root = workflows_dir if workflows_dir.is_dir() else root
    for path in sorted(search_root.rglob("*")):
        if path.is_file() and path.suffix.lower() in (".yml", ".yaml"):
            if ".git" in path.parts:
                continue
            candidates.append(path)
    return candidates


def audit_file(path: Path, rel: str) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    findings = []

    def add(rule, line, severity, title, guidance, evidence):
        findings.append({
            "rule": rule, "file": rel, "line": line, "severity": severity,
            "title": title, "guidance": guidance,
            "evidence": evidence.strip()[:200],
        })

    has_permissions = any(re.match(r"^permissions\s*:", ln) for ln in lines)
    if not has_permissions:
        add("ci/missing-permissions", 1, "medium",
            "No top-level permissions block",
            "Set least-privilege defaults, e.g. `permissions: { contents: read }` "
            "at the top level and grant write scopes per-job only where needed.",
            lines[0] if lines else "")
    has_pr_target = any("pull_request_target" in ln for ln in lines)

    def check_exprs(text: str, lineno: int, line: str) -> None:
        for expr in EXPR_RE.findall(text):
            expr = expr.strip()
            if any(ctx in expr for ctx in DANGEROUS_CONTEXTS):
                add("ci/script-injection", lineno, "high",
                    f"Untrusted context in run: ${{{{ {expr} }}}}",
                    "Attacker-controlled text interpolated into a shell "
                    "script is command injection. Pass it via env: and "
                    "reference the quoted shell variable instead.",
                    line)
            elif "secrets." in expr:
                add("ci/secret-in-run", lineno, "medium",
                    "Secret interpolated directly in run:",
                    "Pass secrets via env: so they are masked and not "
                    "part of the script text.",
                    line)
            else:
                add("ci/expression-in-run", lineno, "info",
                    f"Expression in run: ${{{{ {expr} }}}}",
                    "Prefer env: variables over ${{ }} interpolation "
                    "inside shell scripts.",
                    line)

    in_run_block = False
    run_indent = 0
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())

        uses = USES_RE.match(line)
        if uses:
            ref = uses.group(1).strip("'\"")
            if ref.startswith(("./", "docker://")):
                pass  # local / docker actions are pinned by content/image
            elif "@" not in ref:
                add("ci/unpinned-action", lineno, "high",
                    f"Action without a ref: {ref}",
                    "Pin actions to a full 40-character commit SHA.",
                    line)
            else:
                action, _, version = ref.partition("@")
                if not SHA_RE.match(version):
                    add("ci/unpinned-action", lineno, "medium",
                        f"Action not pinned to a commit SHA: {ref}",
                        f"Pin {action} to a full commit SHA (tags/branches "
                        "can be moved by a compromised maintainer): "
                        f"uses: {action}@<40-char-sha>  # {version}",
                        line)
            if has_pr_target and "actions/checkout" in ref:
                add("ci/pr-target-checkout", lineno, "high",
                    "checkout under pull_request_target",
                    "pull_request_target runs with secrets in the base-repo "
                    "context. Checking out PR head code there is the classic "
                    "pwn-request. Avoid it, or never execute checked-out code.",
                    line)

        if re.search(r"permissions\s*:\s*write-all", line):
            add("ci/write-all-permissions", lineno, "high",
                "permissions: write-all",
                "Grant only the scopes each job needs (e.g. contents: read, "
                "pull-requests: write).",
                line)
        if re.search(r"^\s*[a-z-]+:\s*write\s*$", line) and \
                re.search(r"(contents|packages|id-token|actions):\s*write", line):
            add("ci/write-permission", lineno, "info",
                "Write permission granted (verify necessity)",
                "Confirm this job actually needs write access; scope it to "
                "the job, not the whole workflow.",
                line)

        # Track run: blocks for script-injection detection.
        run_match = re.match(r"^(\s*)-?\s*run:\s*(.*)$", line)
        if run_match:
            in_run_block = True
            run_indent = len(run_match.group(1))
            check_exprs(run_match.group(2), lineno, line)
        elif in_run_block:
            if stripped and indent <= run_indent:
                in_run_block = False
            else:
                check_exprs(line, lineno, line)

        if re.search(r"curl\b[^|]*\|\s*(?:sudo\s+)?(?:bash|sh)\b", line) or \
                re.search(r"wget\b[^|]*\|\s*(?:sudo\s+)?(?:bash|sh)\b", line):
            add("ci/curl-pipe-shell", lineno, "medium",
                "curl | bash install",
                "Download, verify a checksum/signature, then execute — "
                "never pipe the network straight into a shell in CI.",
                line)
        if "secrets." in line and re.search(r"\becho\b", line):
            add("ci/echo-secret", lineno, "high", "Secret echoed in workflow",
                "Never echo secrets; masking is best-effort and logs persist.",
                line)
    return findings


def scan(root: Path) -> list[dict]:
    findings = []
    for path in workflow_files(root):
        try:
            rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        except ValueError:
            rel = path.as_posix()
        findings.extend(audit_file(path, rel))
    return findings


def to_sarif(findings: list[dict]) -> dict:
    level = {"high": "error", "medium": "warning", "info": "note"}
    rules, seen = [], set()
    for f in findings:
        if f["rule"] not in seen:
            seen.add(f["rule"])
            rules.append({
                "id": f["rule"],
                "name": f["rule"].split("/")[-1].replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["guidance"]},
                "defaultConfiguration": {"level": level[f["severity"]]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ci-supply-chain-hardening/audit_workflows",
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
    parser.add_argument("path", nargs="?", default=".",
                        help="repo root, workflows dir, or a workflow file")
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
        "tool": "audit_workflows", "root": str(root), "findings": findings}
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
