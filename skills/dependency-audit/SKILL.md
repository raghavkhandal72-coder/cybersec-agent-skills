---
name: dependency-audit
description: Audit dependency manifests (package.json, requirements.txt, Cargo.toml, go.mod) for supply-chain risk — wildcard/unpinned versions, git/URL dependencies, missing lockfiles, go.mod replace directives — with SARIF output. Use when reviewing a new project's supply-chain hygiene, before a release, or when a dependency looks suspicious.
---

# Dependency Audit

## Workflow
1. **Scan:**
   ```sh
   python3 scripts/scan_dependencies.py <repo>                     # JSON
   python3 scripts/scan_dependencies.py <repo> --format sarif -o deps.sarif
   python3 scripts/scan_dependencies.py <repo> --fail-on-findings  # CI gate
   ```
2. **Fix highs first:** wildcard (`*`/`latest`) versions and unpinned
   git/URL dependencies install whatever exists tomorrow — pin exact
   versions / full commit SHAs.
3. **Lock it down:** commit the lockfile (package-lock/yarn/pnpm,
   Cargo.lock for binaries, go.sum, hash-pinned requirements) and make
   CI install frozen (`npm ci`, `pip install --require-hashes`,
   `cargo build --locked`).
4. **Then check known CVEs** with the ecosystem tool — this scanner is
   offline pinning hygiene only: `pip-audit`, `npm audit`,
   `cargo audit`, `govulncheck`, plus Dependabot/Renovate for updates.
5. **Review new dependencies** before adding: maintainer, release
   cadence, install scripts, typosquat lookalikes
   (see `references/review-checklist.md`).

## Output interpretation
`deps/wildcard-version` and unpinned `deps/url-dependency` are high;
`unpinned-version`, `missing-lockfile`, `go-replace`,
`editable-install` medium; `no-hash-pin`, `path-dependency` info.
Version ranges with a committed lockfile + frozen CI installs are an
accepted pattern — downgrade those mediums with that evidence.

## Guardrails
- No network, no CVE database: never claim "no vulnerable dependencies"
  from this scan. Claim only what was checked: pinning and lockfiles.
- Don't mass-upgrade versions to silence findings; upgrade deliberately
  with tests, one ecosystem at a time.
