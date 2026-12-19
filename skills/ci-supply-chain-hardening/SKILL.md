---
name: ci-supply-chain-hardening
description: Audit and harden GitHub Actions workflows — pin actions to full commit SHAs instead of tags, enforce least-privilege GITHUB_TOKEN permissions, fix script injection from ${{ }} interpolation in run steps, flag pull_request_target pwn-request patterns and curl|bash installs, with SARIF output. Use for CI/CD security review or supply-chain hardening.
---

# CI Supply-Chain Hardening (GitHub Actions)

## Workflow
1. **Audit:**
   ```sh
   python3 scripts/audit_workflows.py <repo>                    # JSON
   python3 scripts/audit_workflows.py <repo> --format sarif -o ci.sarif
   python3 scripts/audit_workflows.py <repo> --fail-on-findings # CI gate
   ```
2. **Pin every action to a full 40-char commit SHA**, with the version
   as a trailing comment:
   ```yaml
   - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
   ```
   Tags and branches are mutable — a compromised maintainer account can
   retag `v4` to malicious code. Resolve SHAs from the action's repo
   releases; automate updates with Dependabot/Renovate (they update
   SHA + comment together).
3. **Least-privilege permissions.** Top-level default read-only, write
   scopes only on the jobs that need them:
   ```yaml
   permissions:
     contents: read
   ```
   Never `write-all`. Treat `id-token: write` (OIDC) as sensitive:
   scope the cloud trust policy to repo + branch/environment.
4. **Kill script injection.** Never interpolate untrusted contexts
   (`github.event.issue.title`, PR titles/bodies, `github.head_ref`, …)
   into `run:`. Pass via `env:` and quote the shell variable:
   ```yaml
   - env:
       TITLE: ${{ github.event.issue.title }}
     run: echo "$TITLE"
   ```
5. **pull_request_target**: runs with secrets in the base-repo context.
   Never check out and execute PR head code there (pwn-request). If you
   must label/comment, do it without running PR code.
6. **No curl|bash.** Download, verify checksum/signature, then run.

## Output interpretation
Findings: rule, file, line, severity, fix guidance. `expression-in-run`
(info) is hygiene; `script-injection`, `write-all-permissions`, and
`pr-target-checkout` (high) are fix-now.

## Guardrails
- Verify each pinned SHA actually corresponds to the claimed version
  in the action's repository — never copy SHAs from untrusted sources.
- Changing permissions can break release jobs; note which job needs
  which scope instead of blanket-removing write access.
