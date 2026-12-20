# Using cybersec-agent-skills in GitHub Actions

This repo ships a **zero-AI composite GitHub Action** (`action.yml` at the
repo root). It runs the deterministic, stdlib-only Python scanners via
`tools/run_all.py` directly in your workflow — **no LLM calls, no API keys,
no per-PR token cost** — and uploads one aggregated SARIF 2.1.0 report to
the GitHub Security tab (Code Scanning).

## Quickstart

Add this to **your** repository as `.github/workflows/security-skills.yml`:

```yaml
name: security-skills
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # required to upload SARIF to Code Scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      # Pin actions to full commit SHAs in production (tags are mutable) —
      # including this one. @main is shown only to get you started.
      - uses: actions/checkout@v4 # pin to a full commit SHA
      - uses: raghavkhandal72-coder/cybersec-agent-skills@main
        with:
          path: "."
          fail-on: high
```

That's it. The job summary shows the finding counts, the Security tab gets
the SARIF alerts, and the job fails **after** the upload if any finding is
at or above `fail-on` severity — so you always see the alerts, even on a
red build.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Path in the checked-out workspace to scan |
| `only` | *(all)* | Comma-separated scanner subset: `crypto,mcp,ci,finops,memory,secrets,deps` |
| `fail-on` | `high` | Fail after upload on findings at/above `high`, `medium`, or `info`; empty never fails on findings |
| `sarif-file` | `cybersec-agent-skills.sarif` | Where the aggregated SARIF report is written |
| `upload-sarif` | `true` | Upload to Code Scanning (needs `security-events: write`) |
| `python-version` | `3.12` | Python for the stdlib-only scanners |

Outputs: `sarif-file` (report path) and `findings-count` (total findings),
usable from later steps via `steps.<id>.outputs.*` if you give the step an
`id`.

Examples:

```yaml
      # Secrets + dependency hygiene only, never fail the build:
      - uses: raghavkhandal72-coder/cybersec-agent-skills@main
        with:
          only: secrets,deps
          fail-on: ""

      # Scan a subdirectory, keep the SARIF as a build artifact instead:
      - uses: raghavkhandal72-coder/cybersec-agent-skills@main
        with:
          path: services/api
          upload-sarif: "false"
          sarif-file: api.sarif
```

## Notes

- **Pin everything to full 40-character commit SHAs** before relying on
  this in production — including `raghavkhandal72-coder/cybersec-agent-skills`
  itself and the `actions/setup-python` /
  `github/codeql-action/upload-sarif` steps inside it. Tags are mutable;
  the ci-supply-chain-hardening skill flags exactly this.
- Findings are **lexical heuristics with `file:line` evidence** — review
  leads, not proof. Triage in the Security tab; dismiss with a reason
  rather than disabling a rule. See "Threat model & non-goals" in the
  README for what the scanners do and do not catch.
- Secret-scanner evidence is redacted, so SARIF uploads never contain a
  full credential. Other scanners include the matched source line as
  evidence — treat the SARIF file like source code.
- Code never leaves the runner except the SARIF upload you opt into.
  There is no telemetry and no network call in the scanners themselves.

## Manual alternative (no action)

Prefer not to use a third-party action? Clone and run the runner yourself:

```yaml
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

`--format html -o report.html` produces a shareable report artifact
instead of SARIF.
