---
name: agent-flight-recorder
description: Audit AI agent session logs (JSONL transcripts) after a run — destructive shell commands, curl|sh pipe-to-shell, secrets leaked into tool outputs, prompt-injection markers inside tool results, unbounded tool loops, writes outside the workspace, network calls to unknown hosts, missing approval gates — with SARIF/JSON findings and redacted evidence. Use for post-incident agent review, "what did my agent actually do", or gating agent runs in CI.
---

# Agent Flight Recorder

## Workflow
1. **Scan the transcript(s):**
   ```sh
   python3 scripts/scan_session.py <session.jsonl>              # JSON
   python3 scripts/scan_session.py <logs-dir> --format sarif -o session.sarif
   python3 scripts/scan_session.py <logs-dir> --allow-host internal.example.com
   ```
   Accepts a file or a directory of `.jsonl`/`.ndjson` transcripts;
   tolerant of Claude Code / OpenAI / generic event shapes.
2. **Read the timeline around each finding.** A flagged command may be
   exactly what the user asked for — the transcript proves what ran,
   the surrounding turns prove intent. `flight/prompt-injection` in a
   tool result followed by a risky action is the pattern that matters.
3. **Act on the class, not the instance:**
   - Secret in output → rotate it; redact at the recorder, keep secrets
     in keychain/env, never in prompts or command output
   - `curl|sh` → download, inspect, pin checksum, then run
   - Write outside workspace / destructive shell → sandbox policy +
     approval gate, not model goodwill
   - Unknown host → verify destination; allowlist expected hosts
   - Tool loop → max-step cap, no-progress detection, circuit breaker
   - Missing approval gate → record explicit user approval events
     before risky actions so consent is provable from the log
4. **Guardrails in CI**: `tools/run_all.py --only flight --fail-on high`
   over archived session logs; archive transcripts redacted.

## Output interpretation
Findings carry rule, file, line (transcript line = event index),
severity, guidance, and evidence with secret-shaped values always
redacted. These are heuristic review leads over the log, not proof of
compromise. Unknown-host checks ship a small known-host list; extend
with `--allow-host` for your internal services.

## Guardrails
- Never paste raw transcript secrets into reports or chats — rotate
  first, quote redacted evidence only.
- A clean scan means no known risky shapes, not that the run was safe.
- Don't delete transcripts to "fix" findings; they are the audit trail.
