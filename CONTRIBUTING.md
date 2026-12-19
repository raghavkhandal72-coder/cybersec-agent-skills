# Contributing to cybersec-agent-skills

Thanks for helping make agent-run security audits evidence-based.

## Ground rules

1. **Scripts stay stdlib-only.** Python 3.10+ standard library, no pip
   installs. If a check needs a dependency, it doesn't belong here yet.
2. **Each skill is self-contained.** Copying one folder under `skills/`
   must keep working — no cross-skill imports.
3. **No detection without an eval.** A new rule needs:
   - an intentionally vulnerable sample under `evals/vulnerable/`,
   - an assertion in `evals/run_evals.py`,
   - a clean-control check if the rule could false-positive.
4. **Real numbers only.** If your change moves the eval counts, update the
   README table with the actual run output. Never round up.
5. **Honest limitations.** If a check is a heuristic, say so in the skill
   and README. Findings are review leads, not proof.

## Development

```sh
python3 -m unittest discover -s tests
python3 evals/run_evals.py
for s in skills/*/scripts/*.py; do python3 "$s" --help > /dev/null; done
```

All three must pass (CI runs them on Linux/macOS/Windows × Python
3.10/3.12).

## Adding a skill

- `skills/<name>/SKILL.md` with trigger-rich frontmatter (`name`,
  `description` written as "use when…"), workflow, script usage, output
  interpretation, fix guidance, guardrails.
- `skills/<name>/scripts/<script>.py` — standalone, `--help`, JSON output,
  SARIF 2.1.0 via `--format sarif` where it's a scanner.
- `skills/<name>/references/` for checklists/templates the agent reads.
- Evals + unit tests as above, and a row in the README skill table.

## Safety

The bug-bounty skill and eval samples are for systems you own or are
explicitly authorized to test. Never add samples that target real systems,
and never deploy anything under `evals/vulnerable/`.

## Pull requests

Keep PRs focused: one rule/skill/fix per PR, with the eval output in the
description. See the PR template checklist.
