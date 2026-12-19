# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities in this
project. Instead, report privately via GitHub Security Advisories:

**https://github.com/raghavkhandal72-coder/cybersec-agent-skills/security/advisories/new**

Include what you found, how to reproduce it, and the impact. You'll get an
acknowledgement, and fixes will be credited unless you prefer otherwise.

## Scope notes

- The samples under `evals/vulnerable/` are intentionally insecure
  teaching artifacts. Their insecurity is by design and not a reportable
  vulnerability — but if one could harm someone who merely clones this
  repo (e.g. it executes on import), that *is* in scope.
- A scanner missing a detection (false negative) or flagging clean code
  (false positive) is a regular bug — please use the bug report template
  with a minimal sample.
- A script that could be tricked into executing code from the tree it
  scans, writing outside its output path, or leaking data is a security
  issue: use the advisory link above.

## Supported versions

This project is pre-1.0; security fixes land on `main`.
