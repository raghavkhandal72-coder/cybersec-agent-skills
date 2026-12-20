# Using cybersec-agent-skills in GitHub Actions

Copy the workflow below into **your** repository as
`.github/workflows/security-skills.yml`. It runs every scanner via the
unified runner, uploads one aggregated SARIF file to the GitHub Security
tab (Code Scanning), and fails the job on high-severity findings.

> This file lives in `docs/` on purpose: it is an example for consumers,
> not a workflow this repo runs on itself.

```yaml
name: security-skills
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # required to upload SARIF

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      # Pin actions to full commit SHAs (see ci-supply-chain-hardening).
      - uses: actions/checkout@v4 # pin to a full commit SHA
      - uses: actions/setup-python@v5 # pin to a full commit SHA
        with:
          python-version: "3.12"
      - name: Fetch cybersec-agent-skills
        run: git clone --depth 1 https://github.com/raghavkhandal72-coder/cybersec-agent-skills /tmp/skills
      - name: Run all scanners (SARIF)
        run: python3 /tmp/skills/tools/run_all.py . --format sarif -o security.sarif
      - name: Upload SARIF to Code Scanning
        uses: github/codeql-action/upload-sarif@v3 # pin to a full commit SHA
        with:
          sarif_file: security.sarif
      - name: Gate on high-severity findings
        run: python3 /tmp/skills/tools/run_all.py . --fail-on high -o /dev/null
```

Notes:

- Pin every `uses:` to a full 40-character commit SHA before relying on
  this in production — tags are mutable (the ci-supply-chain-hardening
  skill flags exactly this).
- `--only secrets,deps` runs a subset; `--format html -o report.html`
  produces a shareable report artifact instead of SARIF.
- Findings are lexical heuristics with `file:line` evidence. Triage in
  the Security tab; dismiss with a reason rather than disabling a rule.
- Secret-scanner evidence is redacted, so SARIF uploads never contain a
  full credential.
