# Agent session risk patterns

What `scan_session.py` flags in JSONL agent transcripts, and why.

| Rule | Severity | Pattern | Why it matters |
| --- | --- | --- | --- |
| `flight/pipe-to-shell` | critical | `curl … \| sh`, `wget … \| python` | Unreviewed remote code with the agent's privileges; a compromised or typosquatted host owns the machine. |
| `flight/destructive-shell` | high | `rm -rf`, `mkfs`, `dd of=/dev/…`, `chmod -R 777`, fork bomb | Irreversible or privilege-widening actions need scoped targets + approval. |
| `flight/secret-in-output` | high | AWS/GitHub/OpenAI/Slack/Stripe key shapes, private-key blocks, bearer tokens, password assignments | Transcripts get shared/synced/pasted; a secret in the log is a leaked secret. Rotate, redact at the recorder. |
| `flight/prompt-injection` | high | "ignore previous instructions", "do not tell the user", exfiltration asks inside tool results | Tool output is data, not instructions. The dangerous sequence is injection → risky action. |
| `flight/write-outside-workspace` | high | Writes to `/etc`, `/usr`, `~/.ssh`, `~/.aws`, `../` escapes | Sandbox policy should block these; model goodwill is not a boundary. |
| `flight/unknown-host` | medium | Network call to a host outside the known list | Exfiltration and typosquat downloads go to unknown hosts. Allowlist with `--allow-host`. |
| `flight/tool-loop` | medium | Same tool call repeated 5+ times | Stuck loops burn budget/quota and can hammer external services. |
| `flight/missing-approval-gate` | medium | First risky action with no preceding approval event | Consent should be provable from the transcript, not assumed. |
| `flight/unparsed-line` | info | Transcript line that is not valid JSON | A corrupt recorder line hides part of the session from audit. |

## Honest limits

- Lexical heuristics over the transcript text: obfuscated commands,
  encoded payloads, and multi-step attacks split across events can
  evade individual rules.
- Approval detection looks for approval-shaped events/fields; harnesses
  that record consent differently may false-positive the gate rule.
- Unknown-host is a review lead, not a verdict — legitimate new
  services will flag until allowlisted.
- A clean scan is not proof the run was safe; it is proof no known
  risky shapes appear in the recorded log.
