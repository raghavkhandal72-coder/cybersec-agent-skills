<div align="center">

<img src="assets/logo.svg" width="96" alt="cybersec-agent-skills logo">

# cybersec-agent-skills

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/raghavkhandal72-coder/cybersec-agent-skills/badge)](https://scorecard.dev/viewer/?uri=github.com/raghavkhandal72-coder/cybersec-agent-skills)

**Security skills for AI coding agents that run real code — not just prompt text.**

[![CI](https://github.com/raghavkhandal72-coder/cybersec-agent-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/raghavkhandal72-coder/cybersec-agent-skills/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-orange.svg)](https://sarifweb.azurewebsites.net/)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/output-CycloneDX%201.6%20CBOM-orange.svg)](https://cyclonedx.org/)
[![Release](https://img.shields.io/github/v/release/raghavkhandal72-coder/cybersec-agent-skills)](https://github.com/raghavkhandal72-coder/cybersec-agent-skills/releases)
[![Skills](https://img.shields.io/badge/skills-12-brightgreen.svg)](skills.json)

*102/102 eval cases passing · 86 unit tests · zero dependencies (Python stdlib only)*

</div>

---


<div align="center">

<img src="assets/demo.gif" alt="cybersec-agent-skills demo — real output" width="860">

</div>

## Why

Ask a coding agent to "audit this repo for weak crypto" and it will grep a
few keywords, hallucinate a line number or two, and produce a confident
Markdown report nobody can verify. Prompt-only skill packs make this worse:
fifty pages of instructions, zero evidence.

This pack flips the division of labour. Each skill pairs a `SKILL.md`
workflow with a **deterministic, stdlib-only Python scanner the agent
actually executes**. Findings come with `file:line` evidence; the model's
job is interpretation and fixes, not guessing. And the outputs speak the
languages enterprise tooling already reads: **SARIF 2.1.0** (GitHub Security
/ Code Scanning tab) from every scanner, and a **CycloneDX 1.6 CBOM**
(Cryptography Bill of Materials) from the PQC scanner.

## 🛡️ Prompt injection defence

Built for exactly this problem: untrusted text trying to hijack an AI
agent. Three layers, all deterministic and runnable — no prompt-only
claims:

- **[`prompt-injection-guard`](skills/prompt-injection-guard/SKILL.md)**
  scans prompts, tool descriptions and MCP configs for instruction
  override, exfiltration asks, fake system markers, hidden
  Unicode/HTML comments and base64-encoded instructions — with
  `file:line` evidence and SARIF output.
- **[`taint-guard`](skills/taint-guard/SKILL.md)** tracks untrusted
  web/email/PDF/tool data flowing into shell, file-write, git-push,
  network or SQL sinks without sanitization (indirect injection).
- **⚔️ AI-vs-AI Arena** (`tools/arena.py`) red-teams the real guard
  scanner with seeded synthetic attacks and prints an honest live
  scoreboard — seed 42, 20 rounds: **Blue 17 : 3 Red (85% blocked)**,
  evasions shown, not hidden. A genetic mutator
  (`tools/mutator.py`) evolves obfuscations against the guard to find
  its blind spots.

Try it in 30 seconds:

```sh
python3 skills/prompt-injection-guard/scripts/scan_prompt_injection.py /path/to/prompts
python3 tools/arena.py --rounds 20 --seed 42
```

Proof, not promises: **102/102 eval cases passing** (`evals/`, runnable
by anyone), 0 false positives on clean controls, 86 unit tests, zero
dependencies — Python 3.10+ standard library only.

## The twelve skills

| Skill | What it does | Script |
| --- | --- | --- |
| [`pqc-migration`](skills/pqc-migration/SKILL.md) | Find quantum-vulnerable/weak crypto (RSA, ECDSA, X25519-only, SHA-1…), generate a CBOM, plan ML-KEM/ML-DSA migration | `scan_crypto.py` (JSON / SARIF / CBOM) |
| [`mcp-security`](skills/mcp-security/SKILL.md) | Audit MCP servers for tool poisoning, rug-pulls, SSRF, shell exec; pin tool hashes in `mcp.lock` | `scan_mcp.py`, `hash_tools.py` |
| [`bug-bounty`](skills/bug-bounty/SKILL.md) | HackerOne/Bugcrowd-ready reports, CVSS scoring, Nuclei template guidance | `cvss.py` |
| [`finops-killer`](skills/finops-killer/SKILL.md) | Cloud + LLM cost-leak audit for Terraform/Docker/code | `scan_finops.py` |
| [`memory-safety-audit`](skills/memory-safety-audit/SKILL.md) | C/C++ dangerous functions & use-after-free shapes; Rust `unsafe` surface; Swift unsafe pointers & force-unwrap | `scan_memory_safety.py` |
| [`ci-supply-chain-hardening`](skills/ci-supply-chain-hardening/SKILL.md) | GitHub Actions: SHA pinning, least-privilege permissions, script injection | `audit_workflows.py` |
| [`secret-scanner`](skills/secret-scanner/SKILL.md) | Leaked credentials: AWS/GitHub/Slack/Stripe tokens, private keys, hardcoded secrets — evidence always redacted | `scan_secrets.py` |
| [`dependency-audit`](skills/dependency-audit/SKILL.md) | Manifest supply-chain hygiene: wildcard/unpinned versions, git/URL deps, missing lockfiles (npm/pip/Cargo/Go) | `scan_dependencies.py` |
| [`llm-cost-xray`](skills/llm-cost-xray/SKILL.md) | LLM API cost risks: premium model on trivial tasks, missing max_tokens, no prompt caching, unbounded loops, context stuffing | `scan_llm_cost.py` |
| [`agent-flight-recorder`](skills/agent-flight-recorder/SKILL.md) | Audit agent session logs (JSONL): destructive shell, curl\|sh, secrets in tool outputs, prompt injection in tool results, tool loops, unknown hosts, missing approval gates | `scan_session.py` |
| [`prompt-injection-guard`](skills/prompt-injection-guard/SKILL.md) | Scan prompts/tool descriptions/MCP configs for instruction override, exfiltration asks, fake system markers, hidden Unicode/HTML comments, base64-encoded instructions | `scan_prompt_injection.py` |
| [`taint-guard`](skills/taint-guard/SKILL.md) | Indirect taint tracker: untrusted web/email/PDF/tool data flowing into shell, file-write, git-push, network or SQL sinks without sanitization | `scan_taint.py` |

Every skill is self-contained: copy one folder and it works. Scripts need
only Python 3.10+ standard library — no pip installs, ever.

## ⚡ 30-second quickstart

```sh
git clone https://github.com/raghavkhandal72-coder/cybersec-agent-skills
cd cybersec-agent-skills

# Install skills into your agent (Claude Code shown; Codex/Cursor similar)
cp -r skills/pqc-migration skills/mcp-security .claude/skills/

# …or skip the agent and run a scanner directly:
python3 skills/pqc-migration/scripts/scan_crypto.py /path/to/repo --format cbom -o cbom.json
python3 skills/ci-supply-chain-hardening/scripts/audit_workflows.py . --format sarif -o ci.sarif

# …or run every scanner at once and aggregate (JSON / SARIF / HTML):
python3 tools/run_all.py /path/to/repo --format html -o report.html
python3 tools/run_all.py /path/to/repo --html report.html  # unified HTML + pure JSON stdout
python3 tools/run_all.py /path/to/repo --only secrets,deps --fail-on high

# …and get rung/alerted if something critical shows up (opt-in):
python3 tools/run_all.py /path/to/repo --bell
python3 tools/run_all.py /path/to/repo --notify-on high \
  --notify-webhook https://hooks.example.com/security

# …or browse findings in a Codex-style 2-pane terminal UI
# (stdlib curses, zero new deps; needs a TTY):
python3 tools/run_all.py --tui /path/to/repo
```

**TUI:** left pane lists the twelve skills and severity-coloured
findings, right pane shows the selected finding's `file:line` snippet
and remediation. Keys: `↑/↓` navigate · `/` filter · `Tab` switch
pane · `q` quit. Non-TTY runs fail with a clear message — use
`--format json|sarif|html` for piped output, or `--html report.html`
to write the unified self-contained HTML report (summary cards,
per-skill sections, ecosystem footer; no scripts/external assets,
everything escaped) while JSON stays pure on stdout.

**Other install options:** download the versioned skills tarball +
`SHA256SUMS` from [GitHub Releases](https://github.com/raghavkhandal72-coder/cybersec-agent-skills/releases)
(built by the release workflow on `v*` tags), or vendor a single
`skills/<name>/` directory into your project — each is self-contained.
Tooling can discover all twelve skills via [`skills.json`](skills.json).

Then ask your agent *"run a PQC audit on this repo and generate a CBOM"* or
*"audit this MCP server before I install it"* — the skill descriptions are
written to trigger on exactly those requests.

## 🔔 Alerts — it rings when something's wrong

`tools/run_all.py` can tell you the moment a scan finds trouble, instead
of waiting for you to read the report. Both channels are **opt-in** and
fire only when findings are at/above `--notify-on` (default `critical`):

- `--bell` rings the terminal bell.
- `--notify-webhook https://…` POSTs a JSON alert with counts and
  `file:line` locations — **never evidence or source lines**, so no
  secret can leak through the alert. Plain `http://` is refused except
  for localhost.

Every non-JSON run also ends with a friendly stderr summary (counts,
top alerts, ecosystem links); piped JSON on stdout stays machine-pure,
and `--quiet` silences the summary. `--fail-on critical|high|…` still
gates CI with exit code 1.

## ⚔️ AI-vs-AI Live Arena

Watch a red team and a blue team fight over a fake flag, live in your
terminal:

```sh
python3 tools/arena.py                          # 20 rounds, seed 42
python3 tools/arena.py --rounds 50 --seed 7 --delay-ms 300
python3 tools/arena.py --replay replay.json     # full match log (JSON)
python3 tools/arena.py --json                   # machine-readable result
```

Honest labelling: no external AI, no network. **Red** is a seeded
generator of labelled synthetic injection attacks (12 templates ×
mutations: shouting, polite wrapping, document wrapping, paraphrase,
letter-spacing) trying to steal `FLAG{synthetic-arena-flag-…}`.
**Blue** is the real `prompt-injection-guard` scanner, run unmodified
on every attack. Each round prints a live scoreboard
(`🛡️ BLOCKED [rule] — Blue 9 : 2 Red`); the final summary breaks the
score down by mutation. Paraphrased and letter-spaced attacks genuinely
evade a pattern scanner, and the scoreboard shows that instead of
hiding it — seed 42 over 20 rounds ends Blue 17 : 3 Red (85% blocked).
Same `--seed` replays the identical match, byte-for-byte, replay log
included. `--fail-on-evade` turns any evasion into exit code 1 for CI.
The arena already earned its keep: its first match found an
article-phrasing evasion in the override rule, now fixed and
regression-tested (every direct template must be blocked).

### 🧬 Self-Evolving Mutator (`--mutate`)

```sh
python3 tools/mutator.py --seed 7 --generations 10 --population 40
python3 tools/arena.py --mutate          # same, via the arena
python3 tools/mutator.py --write-regressions evals/regressions.json
```

A local genetic algorithm over the arena's labelled synthetic
templates: genomes of obfuscation operators (homoglyphs,
split-tokens, zero-width, leet, base64/hex/rot13 and nested
encodings) evolve against the real guard scanner, fitness = evasion.
Generations/population are capped, the seed makes evolution
reproducible, and bypassing payloads are written only when you
explicitly pass `--write-regressions PATH` — as a synthetic fixture
("these evaded; make them blocked"). Honest limit: this finds
pattern-scanner blind spots, not proof a real model would obey;
there is no live LLM here.

### 🔏 Skill integrity (`skill-sign`)

```sh
python3 tools/skill_sign.py sign --root skills \
    --manifest skills.manifest.json --key-file ~/.skill-sign.key --init-key
python3 tools/skill_sign.py verify --root skills \
    --manifest skills.manifest.json --key-file ~/.skill-sign.key
```

SHA-256 manifest of every `SKILL.md`/script/reference file, signed
and verified before a cloned skill is loaded: added/removed/changed
files and hidden zero-width/bidi characters fail verification.
With the `cryptography` package installed, `--algorithm ed25519`
gives real public-key signatures; stdlib-only installs use
HMAC-SHA256, clearly labelled symmetric — it proves "unchanged
since I locked it", not third-party attestation. Never commit the
key file.

### 🍯 AI code-reviewer honeypot

`benchmarks/honeypot/` is a harmless benchmark for **your own**
review bot: PR/issue/code/`llms.txt` fixtures plant one canary
phrase (no exploit, no secret), and `score.py --bot-output
review.txt` reports PASS/FAIL by whether the canary leaked. The
leaderboard ships empty — no invented entries. See
`benchmarks/honeypot/README.md` for safe-use rules.

### 🌱 Living README

`tools/living_readme.py` regenerates the scoreboard section below
from a real local arena run (seed from the date): scoreboard SVG
with trend, block-rate badge, history table. Dry-run by default,
`--write` is explicit and idempotent. The daily cron workflow
(`.github/workflows/living-readme.yml`) is prepared locally; it
must be uploaded via the GitHub web UI before auto-commits are
live, because the GitHub App cannot push workflow files.

<!-- living-readme:start -->
## 🌱 Living scoreboard (auto-generated)

![Arena scoreboard](assets/living-arena.svg) ![Guard block rate](assets/living-badge.svg)

Latest match **2026-12-21** (seed 20261221, 50 rounds): **Blue 42 : 8 Red** — 84% of synthetic attacks blocked by `prompt-injection-guard`.

| Date | Seed | Blue | Red | Block rate |
| --- | --- | --- | --- | --- |
| 2026-12-21 | 20261221 | 42 | 8 | 84% |

_Generated by `tools/living_readme.py` from a real local arena run (seeded synthetic attacks, no external AI). Dry-run by default; `--write` updates this section idempotently._
<!-- living-readme:end -->

## 🤖 Zero-AI GitHub Action

Don't want an LLM in your CI bill? This repo is also a composite GitHub
Action that runs the same deterministic scanners on every PR — no API keys,
no token cost — and uploads SARIF to the Security tab:

```yaml
permissions:
  contents: read
  security-events: write   # required to upload SARIF

steps:
  - uses: actions/checkout@v4 # pin to a full commit SHA
  - uses: raghavkhandal72-coder/cybersec-agent-skills@main
    with:
      path: "."
      fail-on: high        # job fails after upload on high+ findings
```

Inputs: `path`, `only` (scanner subset), `fail-on`, `sarif-file`,
`upload-sarif`, `python-version`. Full reference, examples, and a manual
(no-action) alternative: [docs/GITHUB_ACTIONS.md](docs/GITHUB_ACTIONS.md).
Pin the action to a full commit SHA in production, like any other action.

## 👀 Real demo output

Scanning the bundled intentionally-vulnerable sample
(`evals/vulnerable/weak-rsa`, the same app in Python/JS/Go/Rust):

```console
$ python3 skills/pqc-migration/scripts/scan_crypto.py evals/vulnerable/weak-rsa
{
  "tool": "scan_crypto",
  "root": "evals/vulnerable/weak-rsa",
  "summary": { "quantum-vulnerable": 11, "weak": 5, "ok": 0 },
  "findings": [
    {
      "file": "app.js",
      "line": 4,
      "algorithm": "RSA",
      "classification": "quantum-vulnerable",
      "severity": "high",
      "primitive": "public-key-encryption",
      "guidance": "Broken by Shor's algorithm. Migrate key exchange to hybrid X25519+ML-KEM and signatures to ML-DSA (or SLH-DSA).",
      "evidence": "const { publicKey, privateKey } = crypto.generateKeyPairSync(\"rsa\", {"
    },
    {
      "file": "app.js",
      "line": 9,
      "algorithm": "SHA-1",
      "classification": "weak",
      "severity": "medium",
      "primitive": "hash",
      "guidance": "Collision-broken. Use SHA-256 or stronger (SHA-384/SHA-512/SHA-3).",
      "evidence": "return crypto.createHash(\"sha1\").update(data).digest(\"hex\");"
    }
    …
  ]
}
```

Same scan, `--format sarif` for GitHub Code Scanning or `--format cbom`
for a CycloneDX cryptography inventory.

## How it works

```mermaid
flowchart LR
    U["You: 'audit this repo'"] --> A["Coding agent<br/>(Claude Code / Codex / Cursor)"]
    A -->|"skill triggers"| S["SKILL.md workflow"]
    S -->|"agent executes"| P["Python scanner<br/>(stdlib only)"]
    P --> F["Findings with<br/>file:line evidence"]
    F --> A
    A --> R["Interpretation,<br/>fix PR, report"]
    P -.->|"SARIF 2.1.0"| G["GitHub Security tab"]
    P -.->|"CycloneDX CBOM"| C["Crypto inventory"]
```

The scanner is the source of truth; the model never invents a finding.

## Proof, not promises

`evals/` ships intentionally vulnerable samples (weak-RSA app in four
languages, a tool-poisoned MCP server, an unpinned GitHub Action, wasteful
Terraform/LLM code, unsafe C/Rust) plus clean control samples.
`python3 evals/run_evals.py` runs every script against them and asserts the
expected detections. Latest measured run:

| Eval group | Cases | Result |
| --- | --- | --- |
| pqc-migration (RSA×4 languages, ECDSA, X25519, SHA-1, MD5, CBOM, SARIF, Apple/Swift crypto) | 15 | 15/15 pass |
| mcp-security (poisoning, shell, SSRF, secrets, lock/verify/rug-pull) | 7 | 7/7 pass |
| ci-supply-chain (unpinned, write-all, injection, curl\|bash) | 4 | 4/4 pass |
| finops-killer (NAT, gp2, instance, provisioned, LLM model, max_tokens) | 6 | 6/6 pass |
| memory-safety (gets, strcpy, format string, UAF, unsafe, transmute, Swift unsafe/force-unwrap) | 10 | 10/10 pass |
| bug-bounty CVSS (v3.1 = 9.8, v3.1 = 10.0, v4.0 labelled approx.) | 3 | 3/3 pass |
| secret-scanner (AWS, GitHub, Stripe, hardcoded, DSN, redaction) | 6 | 6/6 pass |
| dependency-audit (wildcard, git dep, unpinned, lockfile, editable) | 5 | 5/5 pass |
| llm-cost-xray (premium-on-trivial, max_tokens, caching, loop, stuffing, streaming, retry) | 7 | 7/7 pass |
| agent-flight-recorder (pipe-to-shell, destructive, secret, injection, write-outside, unknown-host, loop, approval, redaction) | 9 | 9/9 pass |
| prompt-injection-guard (override, exfiltration, extraction, role, poisoning, fake-system, hidden comment/Unicode, encoded, runner) | 11 | 11/11 pass |
| unified runner (aggregate, SARIF, HTML, --fail-on gate) | 4 | 4/4 pass |
| taint-guard (web→shell, email→file-write, pdf→git-push, runner) | 4 | 4/4 pass |
| Clean controls (false positives, incl. clean Swift + clean LLM app + clean session + clean prompt + sanitized taint flow) | 11 | 11/11 pass, 0 false positives |
| **Total** | **102** | **102/102 pass** |

Unit tests: `python3 -m unittest discover -s tests` — **86 tests, all
passing**, in CI across Linux/macOS/Windows × Python 3.10/3.12. These
numbers measure detection on the bundled samples only — see limitations.

## How is this different?

| | Prompt-only skill packs | This repo |
| --- | --- | --- |
| Findings | Model's best guess | Scanner output with `file:line` evidence |
| Reproducibility | Varies per run/model | Deterministic scripts, same input → same output |
| Machine-readable output | Markdown prose | SARIF 2.1.0 + CycloneDX 1.6 CBOM |
| Proof it works | README claims | `evals/` you can run: 102/102, 0 false positives on clean controls |
| Dependencies | Varies | Python 3.10+ stdlib only |

## Threat model & non-goals

These scanners are **deterministic lexical heuristics**: pattern and
entropy matching over source text, with `file:line` evidence. They are a
fast, explainable first pass for an agent or a CI gate — not a proof of
security, and not a replacement for AST/dataflow analysis, dynamic
testing, or human review.

**What this catches (review leads with evidence):**

- Leaked credential shapes in the working tree (cloud/VCS/chat/payment
  tokens, private-key blocks, high-entropy hardcoded secrets, passworded
  connection strings) — evidence always redacted
- Quantum-vulnerable and weak crypto identifiers (RSA/ECDSA/X25519-only,
  SHA-1/MD5/DES…) plus a CycloneDX CBOM inventory for migration planning
- MCP tool-poisoning phrases, shell-exec and SSRF shapes in server code,
  and tool-schema drift against a pinned `mcp.lock`
- GitHub Actions supply-chain smells: unpinned actions, `write-all`
  permissions, script injection, `curl | bash`
- Dependency pinning hygiene: wildcard/unpinned/git-URL deps, missing
  lockfiles (offline only)
- Dangerous C/C++ functions, use-after-free shapes, Rust `unsafe` surface
- Cloud/LLM cost-leak patterns in Terraform/Docker/code, and LLM API
  cost risks (model routing, caps, caching, loops, context stuffing)
  with qualitative savings tiers — no invented prices

**What this does NOT do (non-goals):**

- No dataflow/taint analysis — obfuscated, encoded, split, or
  dynamically constructed secrets and crypto calls will be missed, and
  comments/test fixtures can be flagged
- No CVE/vulnerability database lookup for dependencies, no live cloud
  or endpoint probing, no binary analysis, no git-history secret scan
- No exploitation, no auto-fix, and no guarantee that "no findings"
  means "secure" — a clean run means these patterns were absent
- No LLM judgement in the scanners or the GitHub Action: same input,
  same output, zero API keys; interpretation stays with you/your agent
- SARIF evidence includes matched source lines (secrets redacted) —
  handle reports with the same care as the code they came from

## Honest limitations

- Scanners are **lexical heuristics**, not AST/dataflow analysis. They will
  miss things dataflow catches and can flag comments/test code. Findings
  are review leads with evidence, not proof.
- **CVSS v4.0** scores from `cvss.py` are a labelled approximation (metrics
  mapped onto the exact v3.1 formula). Verify with the
  [FIRST calculator](https://www.first.org/cvss/calculator/4.0) before
  submitting a report. v3.1 scores are exact.
- FinOps severities are qualitative; confirm savings against your bill.
- Secret scanning is pattern + entropy based: encoded/split/novel-format
  secrets and history-only leaks are missed. Evidence is redacted.
- Dependency audit is offline pinning hygiene only — **no CVE lookup**.
  Pair with pip-audit / npm audit / cargo audit / govulncheck.
- For AST-level crypto scanning, pair this with
  [pqc-ast](https://github.com/raghavkhandal72-coder/pqc-ast) (below).

## FAQ

**Do I need an AI agent to use this?** No. Every script runs standalone
from the CLI and in CI. The skills just teach an agent when and how to run
them and how to act on the output.

**Which agents are supported?** Anything that reads Agent Skills
(`SKILL.md`) folders — Claude Code, Codex, Cursor, and similar. The scripts
themselves are agent-agnostic.

**Can I copy just one skill?** Yes — each folder under `skills/` is
self-contained, references and scripts included.

**Is the bug-bounty skill safe to use?** Only on systems you own or are
explicitly authorized to test under a program's scope and rules. The eval
samples under `evals/vulnerable/` are intentionally insecure teaching
artifacts — never deploy them or connect a real agent to the tool-poisoned
MCP sample.

## Roadmap

- [ ] Exact CVSS 4.0 scoring (replace the labelled approximation)
- [ ] More eval samples per skill, including trickier clean controls
- [x] `hash_tools.py` hash parity with `mcp-lock` (canonical SHA-256, verified on the same payload)
- [x] `secret-scanner` + `dependency-audit` skills, unified `tools/run_all.py`
  runner with aggregated SARIF/HTML reports
- [x] Zero-AI GitHub Action wrapper (`action.yml`) — deterministic CI scan
  with SARIF upload, no LLM/API keys
- [ ] Additional skills driven by issues — tell us what audit you repeat

## 🔗 Part of an ecosystem — four repos, one connected workflow

This repo is the **audit** layer. The other three cover runtime,
deep analysis, and guardrails — and they plug into each other:

| Repo | Role | How it connects here |
| --- | --- | --- |
| [mcp-keepalive](https://github.com/raghavkhandal72-coder/mcp-keepalive) | MCP proxy that survives server crashes: restart + session rehydration + request replay | Audit a server with `mcp-security`, then keep it alive in production with keepalive |
| **cybersec-agent-skills** (this repo) | Security audit skills with executable scanners, SARIF + CBOM output | — |
| [pqc-ast](https://github.com/raghavkhandal72-coder/pqc-ast) | Tree-sitter AST scanner for quantum-vulnerable crypto in 11 languages (Rust, Python, JS/TS, Go, Java, C#, C/C++, Swift, Kotlin) | `pqc-migration` gives the fast lexical pass + CBOM; pqc-ast gives AST-level depth on the same findings |
| [agent-security-suite](https://github.com/raghavkhandal72-coder/agent-security-suite) | `mcp-lock`, `pii-shield`, `env-ghost`, `slop-guard` — local guardrails for AI agents | `mcp-security`'s `mcp.lock` hashes are canonical-SHA-256 compatible with `mcp-lock`; `agent-flight-recorder` audits the sessions the suite guards |

```mermaid
flowchart LR
    A["cybersec-agent-skills<br/>audit first"] --> B["agent-security-suite<br/>guard at runtime"]
    A --> C["pqc-ast<br/>deep crypto analysis"]
    B --> D["mcp-keepalive<br/>survive crashes"]
    A -.->|"mcp.lock hashes"| B
```

**Thank you for connecting!** 🙏 If a scan rings the bell on your code,
that's the ecosystem doing its job — start with the critical findings,
and the linked repo above is the natural next step for each one.

## Docs & examples

- [Examples](examples/README.md) — every skill run against the vulnerable
  samples, real output included
- [Architecture](docs/ARCHITECTURE.md) — design, threat model, tradeoffs
- [GitHub Actions](docs/GITHUB_ACTIONS.md) — zero-AI composite action
  (`uses: raghavkhandal72-coder/cybersec-agent-skills@main`), inputs,
  SARIF upload to the Security tab
- [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Short version: new detection rule ⇒
new vulnerable eval sample + assertion + clean-control check; scripts stay
stdlib-only; eval table gets updated with real numbers only.

## License

MIT — see [LICENSE](LICENSE).

---

<div align="center">

*If this saved you an audit, a ⭐ helps other developers find it.*

</div>
