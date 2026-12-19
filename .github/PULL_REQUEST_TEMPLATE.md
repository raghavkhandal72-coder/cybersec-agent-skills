## What & why

<!-- One rule / skill / fix per PR. What changes, and what evidence shows it works? -->

## Checklist

- [ ] Scripts remain Python-stdlib-only; skill folders remain self-contained
- [ ] New/changed detection has a vulnerable eval sample + assertion in `evals/run_evals.py`
- [ ] Clean-control check added if the rule could false-positive
- [ ] `python3 -m unittest discover -s tests` passes
- [ ] `python3 evals/run_evals.py` passes — paste the summary line below
- [ ] README eval table updated with the real numbers (if they changed)
- [ ] Limitations documented honestly (heuristic vs. proof)

## Eval output

```text
<!-- paste the final line, e.g. "39/39 eval cases passed." -->
```
