#!/usr/bin/env python3
"""Heuristic LLM API cost-risk scanner. JSON or SARIF 2.1.0 output.
Stdlib only, Python 3.10+.

Finds LLM call sites (OpenAI / Anthropic / Gemini / Bedrock shapes) and
flags patterns that commonly waste spend: premium models on trivial
tasks, missing output caps, no prompt caching, unbounded agent loops,
whole-file context stuffing, retries without backoff, and non-streaming
long generations.

Savings guidance is qualitative (relative tiers only). This scanner
deliberately ships NO price table: provider prices change often, so any
dollar estimate must come from your provider's current pricing page and
your actual token volumes. Confirm against your bill before acting.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs",
              ".java", ".rb", ".php"}
SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv",
             "__pycache__", "dist", "build"}
MAX_BYTES = 2_000_000

CALL_RE = re.compile(
    r"chat\.completions\.create|responses\.create|messages\.create|"
    r"messages\.stream|generate_content|generateContent|"
    r"GenerativeModel|invoke_model|converse\s*\(|"
    r"ChatCompletion\.create|completion\s*\(")
PREMIUM_RE = re.compile(
    r"gpt-4(?:\.1)?\b(?!-mini)|gpt-5\b(?!-mini|-nano)|"
    r"claude-(?:opus|3-opus)|claude-opus|opus-4|"
    r"\bo1(?:-preview|-pro)?\b|\bo3\b(?!-mini)|"
    r"gemini-(?:1\.5|2\.5|3)-pro|gemini-pro\b", re.IGNORECASE)
TRIVIAL_RE = re.compile(
    r"classif|sentiment|extract|translat|tagging|\btags?\b|title|"
    r"summar|yes or no|yes/no|format(?:ting)? (?:the|this)|"
    r"keyword|categor|label(?:ling)?|spell|grammar", re.IGNORECASE)
MAX_TOKENS_RE = re.compile(
    r"max_(?:output_)?tokens|maxOutputTokens|maxTokens")
MAX_TOKENS_VAL_RE = re.compile(
    r"max_(?:output_)?tokens\s*[=:]\s*(\d+)|maxOutputTokens\s*[=:]\s*(\d+)")
CACHE_RE = re.compile(
    r"cache_control|prompt_cache_key|cached_content|CachedContent|"
    r"cachePoint|promptCache")
RETRY_RE = re.compile(
    r"tenacity|backoff|max_retries|retry|Retry|exponential", re.IGNORECASE)
SLEEP_RE = re.compile(r"sleep|backoff|jitter|delay", re.IGNORECASE)
STREAM_ON_RE = re.compile(r"stream\s*[=:]\s*(?:True|true)")
STREAM_OFF_RE = re.compile(r"stream\s*[=:]\s*(?:False|false)")
LOOP_RE = re.compile(r"^\s*(while\s+(?:True|true|1)\b|for\s+\w+\s+in\b|"
                     r"for\s*\(|while\s*\()")
CAP_RE = re.compile(
    r"max_(?:iterations|steps|turns|rounds)|iteration\s*[<>=]|"
    r"attempts?\s*[<>=]|budget|break\b|range\s*\(\s*\d+\s*\)")
CONTEXT_STUFF_RE = re.compile(
    r"read_text\s*\(\)|\.read\s*\(\)|readFileSync|os\.ReadFile|"
    r"Path\([^)]*\)\.read|open\([^)]*\)\.read")
PROMPT_USE_RE = re.compile(
    r"content|prompt|messages|system|input", re.IGNORECASE)
LONG_SYSTEM_RE = re.compile(
    r"(?:system|SYSTEM_PROMPT|system_prompt)\s*[=:]\s*"
    r"(?:\"\"\"|'''|\"|')(.{400,}?)(?:\"\"\"|'''|\"|')", re.DOTALL)


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in EXTENSIONS:
            yield path


def call_block(lines: list[str], start: int) -> str:
    """Source text of the call starting at line index `start`
    (paren-balanced, capped at 40 lines)."""
    depth, out = 0, []
    for line in lines[start:start + 40]:
        out.append(line)
        depth += line.count("(") - line.count(")")
        if depth <= 0 and len(out) > 1:
            break
        if depth <= 0 and "(" in line and ")" in line:
            break
    return "\n".join(out)


def scan(root: Path) -> list[dict]:
    findings = []

    def add(rule, rel, line, severity, title, guidance, savings, evidence):
        findings.append({
            "rule": rule, "file": rel, "line": line,
            "severity": severity, "title": title, "guidance": guidance,
            "estimated_savings": savings,
            "evidence": evidence.strip()[:200],
        })

    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not CALL_RE.search(text):
            continue
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        lines = text.splitlines()
        has_cache = bool(CACHE_RE.search(text))
        has_retry = bool(RETRY_RE.search(text))
        call_lines = [i for i, ln in enumerate(lines) if CALL_RE.search(ln)]

        for i in call_lines:
            block = call_block(lines, i)
            context = "\n".join(lines[max(0, i - 6):i + 2])
            premium = PREMIUM_RE.search(block) or PREMIUM_RE.search(context)
            if premium and TRIVIAL_RE.search(context + block):
                add("llm-cost/expensive-model-trivial", rel, i + 1, "high",
                    "Premium model on a trivial-looking task (heuristic)",
                    "Task keywords nearby (classify/extract/translate/"
                    "summarize/tag…) suggest a mini/haiku/flash-tier model "
                    "would likely suffice. Route by difficulty and verify "
                    "with a small eval set before switching.",
                    "Often the single biggest lever: small-tier models are "
                    "typically an order of magnitude cheaper per token "
                    "than premium tiers (check current provider pricing).",
                    lines[i])
            elif premium:
                add("llm-cost/premium-model", rel, i + 1, "info",
                    "Premium model hardcoded",
                    "Make the model configurable and route: cheap model by "
                    "default, premium only where evals show it pays.",
                    "Depends on call volume; routing bulk traffic to a "
                    "small tier usually cuts that traffic's cost by "
                    "roughly 5-20x (verify with current pricing).",
                    lines[i])
            if not MAX_TOKENS_RE.search(block):
                add("llm-cost/missing-max-tokens", rel, i + 1, "medium",
                    "LLM call without an output-token cap",
                    "Set max_tokens / max_output_tokens to what the feature "
                    "actually needs; uncapped generations bill per output "
                    "token and a runaway response is unbounded spend.",
                    "Caps worst-case per-call output cost; savings show up "
                    "as avoided tail spend, not average spend.",
                    lines[i])
            else:
                m = MAX_TOKENS_VAL_RE.search(block)
                val = int(next(g for g in m.groups() if g)) if m else 0
                if val >= 4000 and not STREAM_ON_RE.search(block) \
                        and not STREAM_OFF_RE.search(block):
                    add("llm-cost/streaming-disabled", rel, i + 1, "low",
                        "Long generation without streaming",
                        "stream=True lets users (and timeouts) cut off "
                        "generations early instead of paying for a full "
                        "unread response; also improves perceived latency.",
                        "Avoids paying for tokens nobody reads when users "
                        "abandon or requests time out.",
                        lines[i])
            if STREAM_OFF_RE.search(block):
                add("llm-cost/streaming-disabled", rel, i + 1, "low",
                    "Streaming explicitly disabled",
                    "For user-facing or long outputs, stream so abandoned "
                    "generations can be cancelled early.",
                    "Avoids paying for tokens nobody reads.",
                    lines[i])

        # Prompt caching: long static system prompt, no cache markers.
        m = LONG_SYSTEM_RE.search(text)
        if m and not has_cache:
            line_no = text[:m.start()].count("\n") + 1
            add("llm-cost/no-prompt-caching", rel, line_no, "medium",
                "Long static system prompt without prompt caching",
                "Mark the static prefix cacheable (Anthropic "
                "cache_control, OpenAI prompt_cache_key / automatic "
                "prefix caching, Gemini cached_content) and keep dynamic "
                "content after it.",
                "Cached input tokens are typically billed at a steep "
                "discount vs fresh input (provider-dependent); wins "
                "scale with prompt length x call volume.",
                lines[line_no - 1])

        # Unbounded loops containing an LLM call.
        for i, line in enumerate(lines):
            if not LOOP_RE.search(line):
                continue
            indent = len(line) - len(line.lstrip())
            body = []
            for j in range(i + 1, min(len(lines), i + 60)):
                if lines[j].strip() and \
                        len(lines[j]) - len(lines[j].lstrip()) <= indent:
                    break
                body.append(lines[j])
            body_text = "\n".join(body)
            if CALL_RE.search(body_text) and not CAP_RE.search(body_text):
                add("llm-cost/unbounded-loop", rel, i + 1, "high",
                    "Loop calling an LLM with no visible cap",
                    "Add a max-iteration cap, a token/cost budget, and a "
                    "circuit breaker. An agent loop without a cap can "
                    "burn a month's budget in an afternoon.",
                    "Bounds worst-case spend per run; the difference "
                    "between a capped loop and an incident.",
                    line)
            if re.search(r"retry", body_text, re.IGNORECASE) and \
                    CALL_RE.search(body_text) and \
                    not SLEEP_RE.search(body_text):
                add("llm-cost/retry-no-backoff", rel, i + 1, "medium",
                    "Retry loop around LLM call without backoff",
                    "Cap attempts and sleep with exponential backoff + "
                    "jitter; hammering a rate-limited paid API multiplies "
                    "both cost and 429s.",
                    "Avoids multiplying spend during provider outages.",
                    line)

        # Whole-file context stuffing into a prompt.
        for i, line in enumerate(lines):
            if CONTEXT_STUFF_RE.search(line):
                window = "\n".join(lines[max(0, i - 3):i + 4])
                if PROMPT_USE_RE.search(window) and \
                        not re.search(r"\[:\s*\d+\]|truncate|chunk|"
                                      r"split|retriev|embed", window,
                                      re.IGNORECASE):
                    add("llm-cost/context-stuffing", rel, i + 1, "medium",
                        "Whole file read into prompt context (heuristic)",
                        "Retrieve/chunk/truncate instead of stuffing whole "
                        "files: send only relevant sections, cap characters, "
                        "and cache static parts.",
                        "Input tokens scale with file size on every call; "
                        "retrieval typically cuts prompt size by 80-99% "
                        "for large documents.",
                        line)

        if call_lines and not has_retry:
            add("llm-cost/no-retry-backoff", rel, call_lines[0] + 1, "low",
                "No retry/backoff handling around LLM calls",
                "Add bounded retries with exponential backoff + jitter "
                "(SDK max_retries or tenacity-style) so transient 429/5xx "
                "don't become duplicate user-triggered calls.",
                "Mostly reliability; prevents duplicate-spend retries "
                "by users hammering refresh.",
                lines[call_lines[0]])
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    return findings


def to_sarif(findings: list[dict]) -> dict:
    level = {"high": "error", "medium": "warning", "low": "note",
             "info": "note"}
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
            "tool": {"driver": {"name": "llm-cost-xray/scan_llm_cost",
                                "version": "0.1.0", "rules": rules}},
            "results": [{
                "ruleId": f["rule"], "level": level[f["severity"]],
                "message": {"text": f"{f['title']}: {f['guidance']} "
                                    f"Savings: {f['estimated_savings']}"},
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
        "tool": "scan_llm_cost", "root": str(root), "findings": findings,
        "note": "Heuristic review leads. Savings are qualitative tiers, "
                "not prices — confirm with current provider pricing and "
                "your bill."}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
