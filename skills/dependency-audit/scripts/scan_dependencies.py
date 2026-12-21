#!/usr/bin/env python3
"""Audit dependency manifests for supply-chain risk: unpinned/wildcard
versions, git/URL dependencies, missing lockfiles, and go.mod replace
directives. Covers package.json, requirements*.txt, Cargo.toml, go.mod.
JSON or SARIF 2.1.0 output. Stdlib only, Python 3.10+.

This checks pinning hygiene only — it does NOT look up CVEs (no network,
no vulnerability database). Pair with Dependabot / pip-audit / cargo
audit / govulncheck for known-vulnerability data.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "target", "vendor", "build",
             "__pycache__", ".venv", "venv"}
LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml",
             "bun.lockb")
EXACT_NPM = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def finding(rule, file, line, severity, title, guidance, evidence):
    return {"rule": rule, "file": file, "line": line,
            "severity": severity, "title": title, "guidance": guidance,
            "evidence": evidence[:200]}


def line_of(lines: list[str], needle: str) -> int:
    for i, line in enumerate(lines, 1):
        if needle in line:
            return i
    return 1


def scan_package_json(path: Path, rel: str) -> list[dict]:
    findings = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [finding("deps/unparseable-manifest", rel, 1, "info",
                        "package.json is not valid JSON",
                        "Fix the manifest so tooling can audit it.", rel)]
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    for section in ("dependencies", "devDependencies",
                    "optionalDependencies", "peerDependencies"):
        for name, spec in sorted((data.get(section) or {}).items()):
            if not isinstance(spec, str):
                continue
            line = line_of(lines, f'"{name}"')
            evidence = f'"{name}": "{spec}"'
            if spec.startswith(("git+", "git://", "github:", "http://",
                                "https://")):
                findings.append(finding(
                    "deps/url-dependency", rel, line, "high",
                    f"URL/git dependency: {name}",
                    "URL/git deps bypass registry integrity checks and "
                    "can change under you. Publish or vendor the package, "
                    "or pin a full commit SHA and verify it.", evidence))
            elif spec in ("*", "latest", "x", ""):
                findings.append(finding(
                    "deps/wildcard-version", rel, line, "high",
                    f"Wildcard version: {name}",
                    "Any future (possibly malicious) release installs "
                    "automatically. Pin an exact version and commit the "
                    "lockfile.", evidence))
            elif not EXACT_NPM.match(spec):
                findings.append(finding(
                    "deps/unpinned-version", rel, line, "medium",
                    f"Version range: {name}@{spec}",
                    "Ranges are safe only with a committed lockfile and "
                    "CI installing from it (npm ci). Otherwise pin exact "
                    "versions.", evidence))
    if not any((path.parent / lock).exists() for lock in LOCKFILES):
        findings.append(finding(
            "deps/missing-lockfile", rel, 1, "medium",
            "No JavaScript lockfile next to package.json",
            "Commit package-lock.json / yarn.lock / pnpm-lock.yaml and "
            "install with the frozen/ci mode in CI so builds are "
            "reproducible.", "package.json without a lockfile"))
    return findings


def scan_requirements(path: Path, rel: str) -> list[dict]:
    findings = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    for lineno, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "-c", "--index", "--extra",
                                        "--find-links", "--trusted-host")):
            continue
        if line.startswith(("-e ", "--editable")):
            findings.append(finding(
                "deps/editable-install", rel, lineno, "medium",
                "Editable install in requirements",
                "Editable installs pull moving code. Pin a released "
                "version for deployable environments.", raw.strip()))
            continue
        if "git+" in line or line.startswith(("http://", "https://")):
            findings.append(finding(
                "deps/url-dependency", rel, lineno, "high",
                "URL/git dependency in requirements",
                "Pin a full commit SHA at minimum; prefer a released, "
                "hash-verified package from an index.", raw.strip()))
            continue
        name = re.split(r"[\[<>=!~;\s]", line, 1)[0]
        if "==" not in line:
            findings.append(finding(
                "deps/unpinned-version", rel, lineno, "medium",
                f"Unpinned Python dependency: {name}",
                "Pin with == and generate hashes (pip-compile "
                "--generate-hashes) so installs are reproducible and "
                "tamper-evident.", raw.strip()))
        elif "--hash=" not in raw:
            findings.append(finding(
                "deps/no-hash-pin", rel, lineno, "info",
                f"Pinned without hash: {name}",
                "Add --hash=sha256:... pins (pip-compile "
                "--generate-hashes) to detect a compromised index.",
                raw.strip()))
    return findings


def scan_cargo_toml(path: Path, rel: str) -> list[dict]:
    findings = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    in_deps = False
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.startswith("["):
            in_deps = "dependencies" in line
            continue
        if not in_deps or "=" not in line or line.startswith("#"):
            continue
        name = line.split("=", 1)[0].strip().strip('"')
        if re.search(r'version\s*=\s*"\*"', line) or line.endswith('= "*"'):
            findings.append(finding(
                "deps/wildcard-version", rel, lineno, "high",
                f"Wildcard crate version: {name}",
                "Pin a real version range and commit Cargo.lock for "
                "binaries.", raw.strip()))
        elif re.search(r"\bgit\s*=", line):
            pinned = "rev" in line
            findings.append(finding(
                "deps/url-dependency", rel, lineno,
                "medium" if pinned else "high",
                f"Git dependency: {name}"
                + (" (rev-pinned)" if pinned else " (unpinned)"),
                "Git deps bypass crates.io checksums. Pin rev = "
                "\"<full SHA>\" or publish the crate.", raw.strip()))
        elif re.search(r"\bpath\s*=", line):
            findings.append(finding(
                "deps/path-dependency", rel, lineno, "info",
                f"Path dependency: {name}",
                "Fine in a workspace; breaks published crates. Verify "
                "intent before release.", raw.strip()))
    return findings


def scan_go_mod(path: Path, rel: str) -> list[dict]:
    findings = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    for lineno, raw in enumerate(lines, 1):
        if raw.strip().startswith("replace ") or raw.strip() == "replace (":
            findings.append(finding(
                "deps/go-replace", rel, lineno, "medium",
                "go.mod replace directive",
                "Replace directives redirect a module to other code "
                "(often a local fork). Confirm it is intentional, "
                "reviewed, and removed before release.", raw.strip()))
    if not (path.parent / "go.sum").exists():
        findings.append(finding(
            "deps/missing-lockfile", rel, 1, "medium",
            "go.mod without go.sum",
            "Commit go.sum so module downloads are checksum-verified.",
            "go.mod without go.sum"))
    return findings


SCANNERS = {
    "package.json": scan_package_json,
    "Cargo.toml": scan_cargo_toml,
    "go.mod": scan_go_mod,
}


def scan(root: Path) -> list[dict]:
    findings = []
    if root.is_file():
        paths = [root]
    else:
        paths = [p for p in sorted(root.rglob("*"))
                 if p.is_file()
                 and not any(part in SKIP_DIRS for part in p.parts)]
    for path in paths:
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        if path.name in SCANNERS:
            findings.extend(SCANNERS[path.name](path, rel))
        elif re.fullmatch(r"requirements.*\.(txt|fixture)", path.name):
            findings.extend(scan_requirements(path, rel))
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
            "tool": {"driver": {"name": "dependency-audit/scan_dependencies",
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
        "tool": "scan_dependencies", "root": str(root),
        "findings": findings}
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
