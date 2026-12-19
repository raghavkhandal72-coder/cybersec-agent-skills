# Architecture

## Design principle: evidence over vibes

Prompt-only skills ask a model to *remember* how to audit. This pack splits
the job: the **model plans and interprets**, a **deterministic script
measures**. Every finding carries `file:line` evidence a human (or CI) can
re-check in seconds, and identical input always yields identical output.

## Anatomy of a skill

```
skills/<name>/
  SKILL.md       # when to trigger, workflow, how to present/fix findings
  references/    # deep guidance the agent loads on demand
  scripts/       # stdlib-only Python scanner(s), runnable standalone
```

- **Zero dependencies.** Python 3.10+ standard library only, so a skill works
  in any sandbox an agent runs in — no `pip install`, no network.
- **Machine-readable output.** JSON by default; SARIF 2.1.0 for GitHub Code
  Scanning; CycloneDX 1.6 CBOM for crypto inventory. `--fail-on-findings`
  turns a scanner into a CI gate (exit 1).
- **Self-contained.** Copy one skill directory into your agent's skills
  folder; nothing else in this repo is required at runtime.

## Data flow

```mermaid
flowchart LR
    U[User request] --> A[Agent reads SKILL.md]
    A --> S[Scanner script]
    S --> T[(Target code / config)]
    T --> S
    S -->|JSON / SARIF / CBOM findings| A
    A --> R[Report + fixes with file:line evidence]
```

## Threat model

| Threat | Mitigation |
| --- | --- |
| Model hallucinates findings | Findings come only from scanner output with evidence lines |
| Scanner itself is supply-chain risk | Stdlib-only, single-file scripts, SHA-pinned CI actions, CodeQL + Scorecard |
| Skill text smuggles instructions | Skills are plain Markdown in-repo; reviewable, diffable, no remote fetch |
| False confidence | Limitations documented per skill; clean-control evals guard false positives |

## Tradeoffs (honest)

- Scanners are **lexical heuristics**, not AST/dataflow analysis: fast and
  dependency-free, but they can miss wrapper-hidden or runtime-configured
  issues and need human triage.
- CVSS 3.1 scoring is exact; **CVSS 4.0 is a labelled approximation** —
  verify with the FIRST calculator before submitting a report.
- FinOps severities are qualitative; the scanner makes no dollar claims.

## Verification

`evals/` holds vulnerable samples plus clean controls; `evals/run_evals.py`
asserts expected findings and zero false positives (39/39 cases), and
`tests/` covers script behaviour (14 unit tests). CI runs both on
Linux/macOS/Windows x Python 3.10/3.12.
