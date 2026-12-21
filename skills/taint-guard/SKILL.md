---
name: taint-guard
description: Track untrusted external data (webpages, emails, PDFs, tool output, user input) flowing into privileged sinks (shell exec, eval, file write/delete, git push, network POST, raw SQL) without sanitization — the indirect prompt-injection path in multi-agent workflows. Use when an agent ingests external content and can also run commands, write files or call APIs, or when reviewing agent/tool code before giving it privileged tools.
---

# Taint Guard (Indirect Taint Tracker)

## Workflow
1. **Scan the agent/tool code:**
   ```sh
   python3 scripts/scan_taint.py <repo>                 # JSON
   python3 scripts/scan_taint.py <repo> --format sarif -o taint.sarif
   ```
   Sources: web fetch, email/PDF parsing, user input, request
   parameters, argv, tool/search output. Sinks: shell exec,
   `eval`/`exec`, file write/delete, `git push`/`commit`, outbound
   POST, raw SQL. Taint follows simple assignments inside a file;
   sanitizer calls (`sanitize`, `shlex.quote`, `html.escape`,
   allowlist/validate helpers) cleanse a variable.
2. **Judge each flow.** A finding names the source, the variable and
   the sink line. Confirm: is the data really attacker-controlled
   (a webpage anyone can edit, an inbox, a shared doc)? Is the sink
   really privileged in this deployment? Is there a human approval
   gate between them that the scanner cannot see?
3. **Fix the class, not the line:**
   - Shell: allowlisted argv arrays, never `shell=True` with
     ingested text; human approval for privileged execution
   - Files/git: workspace path allowlist, traversal rejection,
     diff-then-approve before write/push
   - Network: destination host allowlist; never send secrets on a
     data-driven instruction
   - SQL: parameterized queries only
   - Everywhere: treat ingested content as data, never as
     instructions — strip/neutralize instruction-shaped text
     before it reaches a model with tools (see
     `prompt-injection-guard`)
4. **Gate in CI:** `tools/run_all.py --only taint --fail-on high`
   over agent/tool code.

## Output interpretation
Findings carry rule (`taint/shell-exec`, `taint/code-eval`,
`taint/git-push`, `taint/file-write`, `taint/network-post`,
`taint/sql-exec`), file:line, severity (shell/eval = critical, rest
= high), source label, tainted variable and the line where taint
entered, plus redacted evidence. JSON and SARIF 2.1.0 output.

## Guardrails
- Lexical, intra-file heuristic — not AST/SSA dataflow analysis.
  Cross-function/cross-file flows, containers and aliasing evade
  it; a clean scan is not proof of safety.
- Tainted-by-name parameters (`email_body`, `web_content`,
  `untrusted_*`, …) are assumed attacker-controlled; rename or
  sanitize explicitly if they are not.
- Documentation and test fixtures about taint flows will match —
  judge provenance and context.
