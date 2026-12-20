---
name: secret-scanner
description: Scan a repository for leaked credentials — AWS keys, GitHub/Slack/Stripe tokens, private keys, hardcoded high-entropy secrets, database connection strings — with redacted evidence and SARIF output. Use before publishing a repo, after a suspected leak, or as a CI gate against committing secrets.
---

# Secret Scanner

## Workflow
1. **Scan:**
   ```sh
   python3 scripts/scan_secrets.py <repo>                     # JSON
   python3 scripts/scan_secrets.py <repo> --format sarif -o secrets.sarif
   python3 scripts/scan_secrets.py <repo> --fail-on-findings  # CI gate
   ```
   Evidence is redacted by design — never ask the scanner (or the user)
   to print a full secret into chat, logs, or a report.
2. **Treat every real hit as compromised.** Order matters:
   1. **Rotate/revoke first** (IAM, GitHub settings, Stripe dashboard…).
      Deleting the line does not un-leak it.
   2. **Purge history** with `git filter-repo` / BFG, force-push, and
      tell collaborators to re-clone. Old clones still contain it.
   3. **Replace** with environment variables or a secret manager
      (see `references/remediation.md`).
3. **Triage false positives** by context: docs examples, test fixtures
   with obviously fake values, and public identifiers (publishable keys)
   are not leaks. Say why each dismissed hit is safe.
4. **Prevent recurrence:** `--fail-on-findings` in CI plus a pre-commit
   hook; enable GitHub secret scanning + push protection on the repo.

## Output interpretation
Rules: `secrets/aws-access-key`, `github-token`, `slack-token`,
`stripe-key`, `private-key`, `connection-string` (high), `jwt` and
`hardcoded-secret` (medium, entropy-gated). File:line + redacted
evidence is enough to locate and rotate — that is intentional.

## Guardrails
- A clean scan ≠ no secrets: encoded/split/novel-format secrets and
  secrets only in git history (not HEAD) are missed. For history, scan
  a full clone and pair with GitHub secret scanning / gitleaks.
- Never copy a found secret into an issue, PR, or chat message.
