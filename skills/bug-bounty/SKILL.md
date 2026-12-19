---
name: bug-bounty
description: Write high-quality vulnerability reports for bug bounty programs (HackerOne/Bugcrowd style) with correct CVSS 3.1 scoring, CVSS 4.0 vector parsing, minimal PoCs, impact framing, and Nuclei template guidance. Use when drafting, scoring, or improving a security report, or converting a finding into a nuclei template. Only for systems the user is authorized to test.
---

# Bug Bounty Report Writing

## Authorization first (non-negotiable)
Only help test/report on systems in scope of a program the user is
authorized for, or systems they own. If scope is unclear, ask. Never
help access other users' data, persist access, or evade detection on
systems without authorization. Keep PoCs minimal and harmless; redact
real user data and secrets from evidence.

## Workflow
1. **Confirm scope & rules** of the program (in-scope assets, safe
   harbor, disclosure policy, prohibited techniques).
2. **Reproduce minimally.** Smallest PoC that proves impact; note exact
   preconditions (auth level, user interaction, race conditions).
3. **Score it** with the bundled calculator:
   ```sh
   python3 scripts/cvss.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
   python3 scripts/cvss.py "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
   ```
   v3.1 scores are exact. v4.0 scores are a labelled approximation —
   verify with the FIRST calculator before submitting. Justify every
   metric in one line each; triagers downgrade unjustified vectors.
4. **Draft the report** (skeleton generator):
   ```sh
   python3 scripts/cvss.py "<vector>" --report "<title>" --asset "<asset>"
   ```
   Title format: `[Vuln type] in [component] allows [actor] to [impact]`.
   See `references/report-template.md`.
5. **Optional: Nuclei template** for regression/detection — see
   `references/nuclei-templates.md`. Only run it against in-scope assets.

## What gets reports accepted
- Clear impact in business terms, not just "XSS exists"
- Exact steps a triager can replay in minutes
- Honest severity: an inflated CVSS hurts credibility on the next report
- A specific fix recommendation
- No duplicate bait: search disclosed reports first

## Guardrails
- No testing outside scope, no data exfiltration beyond minimal proof,
  no DoS, no social engineering unless the program explicitly allows it.
- Report through the program's channel; respect disclosure timelines.
