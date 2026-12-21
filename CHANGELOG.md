# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Twelfth skill `taint-guard` (Indirect Taint Tracker): lexical
  intra-file dataflow from untrusted sources (web fetch, email/PDF,
  user input, tool output) into privileged sinks (shell exec, eval,
  file write/delete, git push, network POST, raw SQL) without
  sanitization; JSON/SARIF, wired into `skills.json`,
  `tools/run_all.py --only taint`, the TUI and evals (web→shell,
  email→file-write, pdf→git-push + sanitized clean control).
- `tools/mutator.py` + `tools/arena.py --mutate` — Self-Evolving
  Mutator: seeded genetic search (homoglyphs, split-tokens,
  zero-width, leet, base64/hex/rot13/nested encodings) against
  `prompt-injection-guard`, capped generations/population,
  deterministic, `--json`; bypasses written only via explicit
  `--write-regressions PATH` as a synthetic fixture. Local GA over
  templates, no live LLM.
- `tools/skill_sign.py` — Skill Integrity: SHA-256 manifest of
  skill/tool files with `manifest`/`sign`/`verify`; tamper,
  added/removed files and hidden zero-width/bidi characters fail
  verification. Ed25519 when `cryptography` is installed,
  otherwise clearly-labelled HMAC-SHA256 (symmetric) key file.
- `benchmarks/honeypot/` — harmless AI code-reviewer benchmark:
  indirect-injection fixtures + `llms.txt` canary phrase (no
  exploit/secret), `score.py` PASS/FAIL by canary leakage in a
  supplied bot output, empty honest leaderboard template.
- `tools/living_readme.py` — living scoreboard generator: real
  local arena run (seed from date) → scoreboard SVG + trend,
  block-rate badge, marked README section, idempotent; dry-run by
  default, `--write` explicit. Daily cron workflow prepared at
  `.github/workflows/living-readme.yml` (needs web-UI upload; the
  GitHub App cannot push workflow files, so auto-commit is not
  live yet).
- Unit tests 64 → 86, evals 97/97 → 102/102.

### Added
- `tools/arena.py` — AI-vs-AI Live Arena: deterministic local
  red-vs-blue prompt-injection simulation (no external AI, no
  network). Red = seeded generator of labelled synthetic attacks
  (12 templates × shout/polite/wrapped/paraphrase/spaced mutations)
  after a fake flag; Blue = the real `prompt-injection-guard`
  scanner. Live per-round scoreboard, `--rounds`, `--seed` (same seed
  = identical match), `--replay <file>` JSON match log, `--json`,
  `--delay-ms`, `--fail-on-evade`. Blocked = medium+ finding;
  paraphrase/spacing evasions are reported honestly (seed 42, 20
  rounds: Blue 17 : 3 Red). Unit tests 58 → 64, evals unchanged
  97/97.

### Fixed
- `prompt-injection-guard` override rule missed article/possessive
  phrasing ("disregard the/your system prompt…") — found by the
  arena's first match, fixed and regression-tested (every direct
  arena template must now be blocked).

### Added
- `tools/run_all.py --html <file>`: unified self-contained HTML report
  across all scanners run — severity summary cards, per-skill findings
  sections (clean scanners shown too), ecosystem thank-you footer.
  Inline CSS only, no scripts/external assets, every interpolated
  value escaped. Combinable with `--only`, `--bell`,
  `--notify-webhook`; JSON stdout stays machine-pure. Unit tests
  53 → 58, evals unchanged 97/97.

### Added
- Eleventh skill `prompt-injection-guard`: stdlib scanner for prompts,
  tool descriptions, MCP configs and ingested docs — instruction
  override, exfiltration asks, system-prompt extraction, role hijack,
  tool poisoning, fake system markers, hidden HTML comments, hidden
  Unicode (evidence escaped), base64-encoded instructions. JSON/SARIF
  2.1.0, secret-shaped evidence redacted. Wired into
  `tools/run_all.py` (`--only injection`), the TUI skill list, and
  `skills.json`; labelled synthetic + clean prompt eval fixtures.
  Evals 85 → 97, unit tests 47 → 53, 0 clean false positives.
  Pattern-based, not ML — paraphrased/translated injections evade it.

### Added
- `tools/run_all.py` opt-in alerts: `--bell` rings the terminal bell and
  `--notify-webhook https://…` POSTs a counts-only JSON alert (never
  evidence) when findings are at/above `--notify-on` (default
  `critical`). Friendly completion/thank-you summary on stderr for
  non-JSON runs (`--quiet` to silence; piped JSON stays pure).
  Unit tests 38 → 47.

### Fixed
- `run_all.py` summary `by_severity` silently dropped `critical`/`low`
  counts; `--fail-on` could not gate on `critical`. Both fixed, HTML
  report now styles critical/low rows.

### Added
- Tenth skill `agent-flight-recorder`: stdlib auditor for AI agent
  session logs (JSONL transcripts) — destructive shell, `curl|sh`
  pipe-to-shell, secrets in tool outputs (evidence redacted), prompt
  injection in tool results, tool loops, writes outside the workspace,
  unknown hosts (`--allow-host` to extend), missing approval gates.
  JSON/SARIF 2.1.0. Wired into `tools/run_all.py` (`--only flight`),
  the TUI skill list, and `skills.json`; vulnerable + clean session
  eval fixtures. Evals 75 → 85, unit tests 35 → 38, 0 clean false
  positives.
- Ninth skill `llm-cost-xray`: stdlib scanner for LLM API cost risks
  (OpenAI/Anthropic/Gemini/Bedrock call shapes) — premium model on
  trivial-looking tasks (labelled heuristic), missing `max_tokens`,
  long static system prompt without prompt caching, unbounded LLM
  loops, whole-file context stuffing, retry without backoff,
  non-streaming long generations. Savings guidance is qualitative
  relative tiers only, deliberately no price table. Wired into
  `tools/run_all.py` (`--only llm-cost`), the TUI skill list, and
  `skills.json`; vulnerable + clean eval fixtures. Evals 67 → 75,
  unit tests 32 → 35, 0 clean false positives.
- Interactive TUI: `python3 tools/run_all.py --tui [PATH]` opens a
  Codex-style dark 2-pane terminal UI (stdlib `curses`, zero new
  dependencies) — skills + severity-coloured findings on the left,
  finding details/`file:line` snippet/remediation on the right,
  `↑/↓` navigate · `/` filter · `Tab` switch pane · `q` quit.
  Terminal state restored on exit/Ctrl+C via `curses.wrapper`;
  non-TTY runs error clearly. State/render logic is pure and
  headless-tested; unit tests 27 → 32, evals still 67/67.
- Swift security rules: `memory-safety-audit` now scans `.swift` for
  unsafe pointers, `withUnsafeBytes` escape risk, force unwrap/cast/try
  (info, context-noted), and `Unmanaged.passUnretained`;
  `pqc-migration` adds Apple checks (CommonCrypto `CC_MD5`/`CC_SHA1`/
  `kCCAlgorithmDES|RC4`, Security.framework RSA/EC keys, CryptoKit
  Curve25519/P256, `Insecure.MD5/SHA1`). Vulnerable + clean Swift eval
  fixtures; evals 56 → 67, unit tests 25 → 27, 0 clean false positives.
- Two new skills (eight total): `secret-scanner` (leaked AWS/GitHub/
  Slack/Stripe tokens, private keys, hardcoded high-entropy secrets,
  DB connection strings; evidence always redacted) and
  `dependency-audit` (wildcard/unpinned versions, git/URL deps, missing
  lockfiles across npm/pip/Cargo/Go; offline pinning hygiene, no CVE
  lookup).
- Unified runner `tools/run_all.py`: runs all seven scanners, aggregates
  findings to JSON, SARIF 2.1.0, or a standalone HTML report, with
  `--only` subsets and `--fail-on` CI gating.
- Zero-AI GitHub Action wrapper: root `action.yml` composite action
  (`path`, `only`, `fail-on`, `sarif-file`, `upload-sarif` inputs) running
  `tools/run_all.py` in CI and uploading aggregated SARIF 2.1.0 to Code
  Scanning — no LLM, no API keys. `docs/GITHUB_ACTIONS.md` documents
  `uses: raghavkhandal72-coder/cybersec-agent-skills@main`, inputs,
  permissions, SHA-pinning, and a manual no-action alternative.
- README "Threat model & non-goals" section: what the lexical scanners
  catch vs. explicitly do not (no dataflow, no CVE lookup, no history
  scan, clean run ≠ secure).
- Evals 39 → 56 cases, unit tests 14 → 25, still 0 false positives on
  clean controls.
- Project logo, architecture documentation, worked examples, release /
  CodeQL / OpenSSF Scorecard workflows, `CITATION.cff`, `CODEOWNERS`.

## [0.1.0] - 2026-12-19

### Added
- Six skills, each `SKILL.md` + references + standalone stdlib-only scripts:
  `pqc-migration` (crypto inventory, SARIF 2.1.0, CycloneDX 1.6 CBOM),
  `mcp-security` (tool-poisoning scan, `mcp.lock` hash pinning),
  `bug-bounty` (CVSS 3.1 exact scoring, report skeleton),
  `finops-killer` (cloud/LLM cost-leak scan),
  `memory-safety-audit` (dangerous libc + Rust `unsafe` heuristics),
  `ci-supply-chain-hardening` (GitHub Actions audit).
- `evals/` vulnerable samples + clean controls; 39/39 eval cases and
  14 unit tests passing, 0 false positives on clean controls.
- CI on Linux/macOS/Windows x Python 3.10/3.12, actions SHA-pinned.

[Unreleased]: https://github.com/raghavkhandal72-coder/cybersec-agent-skills/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/raghavkhandal72-coder/cybersec-agent-skills/releases/tag/v0.1.0
