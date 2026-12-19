# Nuclei template guidance

Use templates to regression-test *your* findings on in-scope assets —
not to spray the internet.

## Minimal template shape
```yaml
id: my-finding-id
info:
  name: Short descriptive name
  author: your-handle
  severity: high
  description: What it detects and why it matters.
  classification:
    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    cwe-id: CWE-862
  tags: exposure,api

http:
  - method: GET
    path:
      - "{{BaseURL}}/api/orders/1"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["\"owner_id\""]
        part: body
```

## Rules of thumb
- **Matchers must be specific.** Status 200 alone = false positives.
  Combine status + a body marker that only the vulnerable response has;
  add negative matchers for login/error pages.
- **Extractors** pull proof values (ids, versions) into the output.
- **Severity/CVSS** in `info` must match your report (score with
  `scripts/cvss.py`; verify v4.0 with the FIRST calculator).
- **Safe by default**: read-only requests, no state-changing payloads,
  rate-limit (`-rl`) against production, respect program rules.
- Validate locally: `nuclei -t template.yaml -u <in-scope-target> -debug`
  and confirm it does *not* fire on a patched/clean instance.
- Credit the original researcher in `author`/`reference` when
  templating someone else's disclosed finding.
