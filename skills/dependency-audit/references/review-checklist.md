# New-dependency review checklist

- **Identity:** exact package name (typosquat/slopsquat lookalike?),
  publisher account age, download counts vs. similar packages.
- **Maintenance:** last release, open security issues, bus factor.
- **Install-time code:** postinstall scripts, build.rs, setup.py hooks —
  read them; they run with your privileges.
- **Transitive weight:** how many new packages does it pull in?
- **Pinning:** exact version + lockfile + hashes; frozen installs in CI.
- **Updates:** Dependabot/Renovate on, security updates auto-PR'd,
  majors reviewed manually.
- **Exit plan:** can you vendor or replace it if it is abandoned or
  compromised?
