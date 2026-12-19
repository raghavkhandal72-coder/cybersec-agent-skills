# GitHub Actions hardening checklist

- [ ] Every `uses:` pinned to a full 40-char commit SHA + version comment
- [ ] Dependabot/Renovate enabled for `github-actions` ecosystem
- [ ] Top-level `permissions: { contents: read }` (or stricter)
- [ ] Write scopes granted per-job only, each justified
- [ ] No `permissions: write-all` anywhere
- [ ] No untrusted `${{ github.event.* }}` / `github.head_ref` in `run:`
      (pass via `env:`, quote variables)
- [ ] Secrets passed via `env:`, never echoed, never in `run:` text
- [ ] `pull_request_target` never checks out/executes PR head code
- [ ] No `curl | bash`; downloads checksum/signature-verified
- [ ] OIDC (`id-token: write`) trust scoped to repo + ref/environment;
      prefer OIDC over long-lived cloud keys in secrets
- [ ] Third-party actions reviewed (maintainer, release process,
      transitive actions they call) — pinning doesn't make code safe
- [ ] Self-hosted runners: ephemeral, isolated, never on public repos
      with fork PRs
- [ ] Workflow files themselves protected (CODEOWNERS on
      `.github/workflows/`, branch protection required reviews)
- [ ] `audit_workflows.py --fail-on-findings` gate in CI; SARIF uploaded
      to the Security tab for tracking

## Why tags are not pinning
`actions/checkout@v4` resolves at run time. Whoever controls the tag —
maintainer, or an attacker with their credentials — controls the code
your CI runs with your `GITHUB_TOKEN` and secrets. A commit SHA is
content-addressed and immutable.
