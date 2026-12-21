#!/usr/bin/env python3
"""Heuristic cloud / LLM cost-leak scanner for Terraform, Dockerfiles,
Kubernetes YAML, and application code. JSON or SARIF 2.1.0 output.
Stdlib only, Python 3.10+.

Findings flag patterns that commonly burn money (always-on NAT
gateways, gp2 volumes, oversized instances, premium LLM models in
loops, unbounded retries). They are review leads with qualitative
impact — confirm with your cloud bill before acting.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXTENSIONS = {".tf", ".tfvars", ".yaml", ".yml", ".py", ".js", ".ts",
              ".tsx", ".go", ".rs", ".java", ".rb", ".json", ".toml"}
SKIP_DIRS = {".git", "node_modules", "target", ".terraform", "venv", ".venv"}
MAX_BYTES = 2_000_000

# (rule_id, regex, severity, title, guidance)
RULES = [
    ("finops/nat-gateway", r"aws_nat_gateway|azurerm_nat_gateway|google_compute_router_nat",
     "medium", "Always-on NAT gateway",
     "NAT gateways bill hourly plus per-GB. Consider NAT instances, "
     "VPC endpoints for AWS services, or one NAT per AZ only where needed."),
    ("finops/gp2-volume", r"volume_type\s*=\s*\"gp2\"|\"gp2\"",
     "low", "gp2 EBS volume",
     "gp3 is cheaper per GB and decouples IOPS/throughput. Migrate gp2->gp3."),
    ("finops/oversized-instance",
     r"instance_type\s*=\s*\"[a-z0-9]+\.(?:4xlarge|8xlarge|12xlarge|16xlarge|24xlarge|metal)\"|"
     r"node_instance_type.*(?:4xlarge|8xlarge)",
     "medium", "Large instance type",
     "Verify utilization in CloudWatch; right-size or use Graviton/spot "
     "for fault-tolerant workloads."),
    ("finops/provisioned-throughput",
     r"billing_mode\s*=\s*\"PROVISIONED\"|read_capacity\s*=\s*(?:[1-9]\d{2,})",
     "medium", "Provisioned capacity",
     "Compare against on-demand (DynamoDB) / autoscaling; provisioned "
     "capacity bills whether used or not."),
    ("finops/unattached-eip", r"aws_eip\b(?!.*association)",
     "low", "Elastic IP (check attachment)",
     "Unattached EIPs bill hourly. Release any not associated with a "
     "running resource."),
    ("finops/no-log-retention",
     r"aws_cloudwatch_log_group|retention_in_days\s*=\s*0",
     "low", "CloudWatch log group (check retention)",
     "Set retention_in_days; indefinite log storage grows forever."),
    ("finops/lambda-memory", r"memory_size\s*=\s*(?:[3-9]\d{3}|\d{5,})",
     "low", "Large Lambda memory",
     "Lambda bills GB-seconds. Profile with Lambda Power Tuning; more "
     "memory is only cheaper if it cuts duration proportionally."),
    ("finops/docker-latest", r"^FROM\s+\S+:latest\b",
     "low", "Docker base image :latest",
     "Pin base images; :latest causes unplanned rebuilds, cache misses, "
     "and surprise breakage in CI."),
    ("finops/premium-llm-model",
     r"gpt-4(?:\.1)?\b(?!-mini)|gpt-5\b(?!-mini)|claude-(?:opus|3-opus)|"
     r"o1(?:-preview)?\b|gemini-(?:1\.5|2\.5)-pro",
     "medium", "Premium LLM model hardcoded",
     "Route by task difficulty: small/cheap model by default, premium "
     "only where evals show it pays. Make the model configurable."),
    ("finops/llm-in-loop",
     r"while\s+True\s*:|for\s+.*\bin\b.*:\s*$",
     "info", "Loop (check for LLM calls inside)",
     "If this loop calls an LLM API, add a max-iteration cap, token "
     "budget, and circuit breaker."),
    ("finops/unbounded-retry",
     r"retry.*(?:forever|infinite|max_retries\s*=\s*(?:None|999|1000))|"
     r"while\s+True\s*:.*(?:retry|request)",
     "medium", "Unbounded retry",
     "Cap retries with exponential backoff + jitter; unbounded retries "
     "against a paid API are a billing incident waiting to happen."),
    ("finops/huge-max-tokens", r"max_tokens\s*[=:]\s*(?:[5-9]\d{4}|\d{6,})",
     "low", "Very large max_tokens",
     "Cap max_tokens to what the feature needs; runaway generations "
     "bill per output token."),
    ("finops/multi-az-dev",
     r"multi_az\s*=\s*true|availability_zones\s*=.*(?:dev|staging|test)",
     "info", "Multi-AZ (check environment)",
     "Multi-AZ doubles database cost; usually unnecessary outside prod."),
    ("finops/data-transfer",
     r"price_class\s*=\s*\"PriceClass_All\"|cross_region|replication.*all",
     "low", "Premium data-transfer tier",
     "Check CloudFront price class / cross-region replication scope "
     "against actual user geography."),
]
COMPILED = [(rid, re.compile(p, re.IGNORECASE | re.MULTILINE), sev, title, guide)
            for rid, p, sev, title, guide in RULES]


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and (path.suffix.lower() in EXTENSIONS
                               or path.name.startswith("Dockerfile")):
            yield path


def scan(root: Path) -> list[dict]:
    findings = []
    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        lines = text.splitlines()
        # LLM-in-loop only matters if the file actually calls an LLM.
        has_llm = bool(re.search(
            r"openai|anthropic|chat\.completions|messages\.create|"
            r"generate_content|llm|completion", text, re.IGNORECASE))
        for lineno, line in enumerate(lines, 1):
            for rule_id, regex, severity, title, guidance in COMPILED:
                if rule_id == "finops/llm-in-loop" and not has_llm:
                    continue
                if regex.search(line):
                    findings.append({
                        "rule": rule_id, "file": rel, "line": lineno,
                        "severity": severity, "title": title,
                        "guidance": guidance, "evidence": line.strip()[:200],
                    })
    return findings


def to_sarif(findings: list[dict]) -> dict:
    level = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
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
            "tool": {"driver": {"name": "finops-killer/scan_finops",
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
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    findings = scan(root)
    report: object = to_sarif(findings) if args.format == "sarif" else {
        "tool": "scan_finops", "root": str(root), "findings": findings}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
