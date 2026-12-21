#!/usr/bin/env python3
"""Run every scanner skill against a target and aggregate the findings.

    python3 tools/run_all.py <repo>                    # JSON summary
    python3 tools/run_all.py <repo> --format sarif -o all.sarif
    python3 tools/run_all.py <repo> --format html -o report.html
    python3 tools/run_all.py <repo> --only secrets,deps --fail-on high
    python3 tools/run_all.py <repo> --bell            # ring on critical
    python3 tools/run_all.py <repo> --notify-webhook https://hooks.example/x
    python3 tools/run_all.py --tui <repo>             # interactive TUI

Stdlib only. Each scanner runs as a subprocess exactly as an agent would
run it standalone; findings are normalized to
{tool, rule, file, line, severity, title, guidance, evidence}.
Exit codes: 0 ok, 1 when --fail-on threshold is met, 2 on usage error.
A scanner that crashes is reported in "errors", never silently dropped.

Alerts are strictly opt-in: --bell rings the terminal bell and
--notify-webhook POSTs a counts-only JSON summary (never evidence or
source lines) when findings at/above --notify-on (default: critical)
exist. A friendly completion summary goes to stderr except when JSON is
printed to stdout, so piped JSON stays machine-pure. --quiet silences it.
"""
from __future__ import annotations

import argparse
import html
import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCANNERS = {
    "crypto": "skills/pqc-migration/scripts/scan_crypto.py",
    "mcp": "skills/mcp-security/scripts/scan_mcp.py",
    "ci": "skills/ci-supply-chain-hardening/scripts/audit_workflows.py",
    "finops": "skills/finops-killer/scripts/scan_finops.py",
    "memory": "skills/memory-safety-audit/scripts/scan_memory_safety.py",
    "secrets": "skills/secret-scanner/scripts/scan_secrets.py",
    "deps": "skills/dependency-audit/scripts/scan_dependencies.py",
    "llm-cost": "skills/llm-cost-xray/scripts/scan_llm_cost.py",
    "flight": "skills/agent-flight-recorder/scripts/scan_session.py",
    "injection": "skills/prompt-injection-guard/scripts/scan_prompt_injection.py",
}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalize(tool: str, finding: dict) -> dict:
    severity = str(finding.get("severity", "info")).lower()
    if severity not in SEVERITY_RANK:
        severity = "info"
    return {
        "tool": tool,
        "rule": finding.get("rule")
                or f"{tool}/{str(finding.get('algorithm', 'finding')).lower()}",
        "file": finding.get("file", ""),
        "line": finding.get("line", 1),
        "severity": severity,
        "title": finding.get("title")
                 or f"{finding.get('algorithm', 'Finding')} "
                    f"({finding.get('classification', severity)})",
        "guidance": finding.get("guidance", ""),
        "evidence": finding.get("evidence", ""),
    }


def run_scanners(target: Path, only: list[str] | None) -> dict:
    findings, errors, per_tool = [], [], {}
    for name, rel in SCANNERS.items():
        if only and name not in only:
            continue
        proc = subprocess.run(
            [sys.executable, str(ROOT / rel), str(target)],
            capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            errors.append({"tool": name,
                           "error": (proc.stderr or proc.stdout)[:500]})
            per_tool[name] = 0
            continue
        try:
            raw = json.loads(proc.stdout).get("findings", [])
        except json.JSONDecodeError:
            errors.append({"tool": name, "error": "non-JSON output"})
            per_tool[name] = 0
            continue
        # Crypto "ok" classifications are inventory, not findings.
        raw = [f for f in raw if f.get("classification") != "ok"]
        per_tool[name] = len(raw)
        findings.extend(normalize(name, f) for f in raw)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]],
                                 f["tool"], f["file"], f["line"]))
    by_severity = {s: sum(1 for f in findings if f["severity"] == s)
                   for s in ("critical", "high", "medium", "low", "info")}
    return {"tool": "run_all", "root": str(target),
            "summary": {"total": len(findings), "by_severity": by_severity,
                        "by_tool": per_tool},
            "findings": findings, "errors": errors}


def to_sarif(report: dict) -> dict:
    level = {"high": "error", "medium": "warning", "info": "note",
             "low": "note", "critical": "error"}
    rules, seen = [], set()
    for f in report["findings"]:
        if f["rule"] not in seen:
            seen.add(f["rule"])
            rules.append({
                "id": f["rule"],
                "name": f["rule"].replace("/", " ").replace("-", " ")
                        .title().replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["guidance"]},
                "defaultConfiguration": {"level": level[f["severity"]]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "cybersec-agent-skills/run_all",
                                "version": "0.2.0", "rules": rules}},
            "results": [{
                "ruleId": f["rule"], "level": level[f["severity"]],
                "message": {"text": f"[{f['tool']}] {f['title']}: "
                                    f"{f['guidance']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["line"],
                               "snippet": {"text": f["evidence"]}},
                }}],
            } for f in report["findings"]],
        }],
    }


def to_html(report: dict) -> str:
    esc = html.escape
    s = report["summary"]
    rows = "\n".join(
        f'<tr class="{esc(f["severity"])}"><td>{esc(f["severity"])}</td>'
        f'<td>{esc(f["tool"])}</td><td>{esc(f["rule"])}</td>'
        f'<td>{esc(f["file"])}:{f["line"]}</td><td>{esc(f["title"])}'
        f'<br><small>{esc(f["guidance"])}</small>'
        f'<br><code>{esc(f["evidence"])}</code></td></tr>'
        for f in report["findings"])
    errors = "".join(
        f'<p class="err">Scanner {esc(e["tool"])} failed: '
        f'{esc(e["error"])}</p>' for e in report["errors"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>cybersec-agent-skills report — {esc(report['root'])}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#0d1117;color:#e6edf3}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #30363d;
padding:.5rem;text-align:left;vertical-align:top}}
tr.critical td:first-child{{color:#ff7b72;font-weight:800}}
tr.high td:first-child{{color:#f85149;font-weight:700}}
tr.low td:first-child{{color:#8b949e}}
tr.medium td:first-child{{color:#d29922;font-weight:700}}
tr.info td:first-child{{color:#58a6ff}}code{{color:#a5d6ff}}
.err{{color:#f85149}}small{{color:#8b949e}}
</style></head><body>
<h1>Security scan report</h1>
<p>Target: <code>{esc(report['root'])}</code> · {s['total']} findings
({s['by_severity'].get('critical', 0)} critical,
{s['by_severity']['high']} high, {s['by_severity']['medium']} medium,
{s['by_severity'].get('low', 0)} low, {s['by_severity']['info']} info)
· by tool:
{esc(', '.join(f"{k}={v}" for k, v in s['by_tool'].items()))}</p>
{errors}
<table><thead><tr><th>Severity</th><th>Tool</th><th>Rule</th>
<th>Location</th><th>Finding</th></tr></thead>
<tbody>{rows}</tbody></table>
<p><small>Lexical heuristics with file:line evidence — review leads,
not proof. Generated by cybersec-agent-skills tools/run_all.py.</small></p>
</body></html>
"""


def alert_findings(report: dict, threshold: str) -> list[dict]:
    rank = SEVERITY_RANK[threshold]
    return [f for f in report["findings"]
            if SEVERITY_RANK[f["severity"]] >= rank]


def webhook_payload(report: dict, threshold: str) -> dict:
    """Counts + locations only — never evidence/source lines/secrets."""
    hits = alert_findings(report, threshold)
    return {
        "tool": "cybersec-agent-skills/run_all",
        "event": "findings_at_or_above_threshold",
        "threshold": threshold,
        "root": report["root"],
        "summary": report["summary"],
        "alert_count": len(hits),
        "alerts": [{"tool": f["tool"], "rule": f["rule"],
                    "severity": f["severity"], "file": f["file"],
                    "line": f["line"], "title": f["title"]}
                   for f in hits[:20]],
        "errors": report["errors"],
    }


def send_webhook(url: str, payload: dict, timeout: float = 5.0) -> str:
    parsed = urllib.parse.urlparse(url)
    local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        return "webhook refused: use https:// (http allowed for localhost)"
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": "cybersec-agent-skills/run_all"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return f"webhook delivered (HTTP {resp.status})"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return f"webhook failed: {exc}"


def friendly_summary(report: dict, threshold: str) -> str:
    s, sev = report["summary"], report["summary"]["by_severity"]
    lines = [
        "",
        "─" * 60,
        f"🔍 Scan complete — {s['total']} finding(s): "
        f"{sev.get('critical', 0)} critical, {sev['high']} high, "
        f"{sev['medium']} medium, {sev.get('low', 0)} low, "
        f"{sev['info']} info.",
    ]
    hits = alert_findings(report, threshold)
    if hits:
        lines.append(f"🚨 {len(hits)} finding(s) at/above '{threshold}' — "
                     "please review these first:")
        for f in hits[:5]:
            lines.append(f"   [{f['severity']}] {f['tool']} "
                         f"{f['file']}:{f['line']} — {f['title']}")
        if len(hits) > 5:
            lines.append(f"   …and {len(hits) - 5} more in the report.")
    elif s["total"] == 0:
        lines.append("✅ No findings from these scanners. (Patterns absent "
                     "≠ proof of security — see README limitations.)")
    if report["errors"]:
        lines.append(f"⚠️  {len(report['errors'])} scanner(s) errored — "
                     "see \"errors\" in the report, results are partial.")
    lines += [
        "🙏 Thank you for connecting with cybersec-agent-skills!",
        "   Part of the ecosystem: mcp-keepalive · pqc-ast · "
        "agent-security-suite",
        "   https://github.com/raghavkhandal72-coder/cybersec-agent-skills",
        "─" * 60,
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--format", choices=["json", "sarif", "html"],
                        default="json")
    parser.add_argument("--output", "-o")
    parser.add_argument("--only",
                        help="comma-separated scanner names: "
                             + ",".join(SCANNERS))
    parser.add_argument("--fail-on",
                        choices=["critical", "high", "medium", "low",
                                 "info"],
                        help="exit 1 if any finding at/above this severity")
    parser.add_argument("--bell", action="store_true",
                        help="ring the terminal bell when findings are "
                             "at/above --notify-on (opt-in)")
    parser.add_argument("--notify-webhook", metavar="URL",
                        help="POST a counts-only JSON alert to this "
                             "https URL when findings are at/above "
                             "--notify-on (opt-in; no evidence sent)")
    parser.add_argument("--notify-on", default="critical",
                        choices=["critical", "high", "medium", "low",
                                 "info"],
                        help="alert threshold for --bell/"
                             "--notify-webhook (default: critical)")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress the friendly stderr summary")
    parser.add_argument("--tui", action="store_true",
                        help="interactive 2-pane terminal UI (stdlib "
                             "curses; needs a TTY)")
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    only = None
    if args.only:
        only = [name.strip() for name in args.only.split(",") if name.strip()]
        unknown = [n for n in only if n not in SCANNERS]
        if unknown:
            parser.error(f"unknown scanner(s): {', '.join(unknown)} "
                         f"(choose from {', '.join(SCANNERS)})")
    report = run_scanners(root, only)
    if args.tui:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from tui import run_tui
        return run_tui(report)
    if args.format == "sarif":
        text = json.dumps(to_sarif(report), indent=2)
    elif args.format == "html":
        text = to_html(report)
    else:
        text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    hits = alert_findings(report, args.notify_on)
    if hits and args.bell:
        sys.stderr.write("\a")  # terminal bell — the "ring"
        sys.stderr.flush()
    if hits and args.notify_webhook:
        status = send_webhook(args.notify_webhook,
                              webhook_payload(report, args.notify_on))
        if not args.quiet:
            print(f"🔔 {status}", file=sys.stderr)
    # Friendly summary: stderr only, and never when JSON goes to stdout
    # (piped JSON must stay machine-pure).
    json_to_stdout = args.format == "json" and not args.output
    if not args.quiet and not json_to_stdout:
        print(friendly_summary(report, args.notify_on), file=sys.stderr)
    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f["severity"]] >= threshold
               for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
