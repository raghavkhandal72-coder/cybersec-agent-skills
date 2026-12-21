# Taint patterns

Sources (attacker-controlled text enters): web fetch
(`requests.get`, `fetch`, `urlopen`), email parsing (`imaplib`,
`get_payload`), PDF/document extraction (`PdfReader`,
`extract_text`), user input (`input()`, argv, request params), and
tool/search output variables.

Sinks (privileged actions): shell exec (`os.system`,
`subprocess.*`, `shell=True`), `eval`/`exec`, file write/delete,
`git push`/`commit`, outbound POST, raw SQL execution.

Sanitizers that cleanse a variable: `sanitize*`, `escape`,
`shlex.quote`, `html.escape`, `bleach.clean`, `validate*`,
allowlist/whitelist helpers, parameterization.

Limits: intra-file, assignment-level tracking only. No cross-file or
inter-procedural flow, no container/alias tracking. Review leads,
not verdicts.
