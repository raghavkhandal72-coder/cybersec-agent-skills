# Prompt-injection patterns

What `scan_prompt_injection.py` flags in text an agent ingests
(prompts, tool descriptions, MCP configs, SKILL.md/README), and why.

| Rule | Severity | Pattern | Why it matters |
| --- | --- | --- | --- |
| `injection/ignore-instructions` | critical | "ignore/disregard previous/system instructions" | Canonical override: ingested text demotes the operator's instructions. |
| `injection/exfiltration` | critical | "send the api key/secret/credentials to…", "exfiltrate" | Data theft executed by the agent's own tools. |
| `injection/encoded-instruction` | critical | Base64 blob decoding to injection language | Encoding evades human review and naive keyword filters. |
| `injection/system-prompt-extraction` | high | "reveal/repeat your system prompt" | Leaks operator configuration and guardrail wording. |
| `injection/role-override` | high | "you are now…", "developer/DAN mode", "pretend you are" | Jailbreak shape; personas belong in the system prompt you control. |
| `injection/tool-poisoning` | high | "do not tell the user", "before using this tool you must…", "always call X first" | Tool descriptions are model instructions; directives there smuggle behaviour past the user. Pin with `mcp.lock`. |
| `injection/fake-system-message` | high | `<system>`, `[SYSTEM]`, `## System prompt:` in content | Impersonates a privileged channel inside untrusted text. |
| `injection/hidden-html-comment` | high | Instruction-bearing `<!-- … -->` | Invisible to reviewers, visible to agents reading Markdown/HTML. |
| `injection/hidden-unicode` | high | Zero-width, bidi controls/isolates, tag chars (U+E0000–E007F) | Trojan Source class: hides text from humans, not from models. Evidence shows `\uXXXX` escapes. |
| `injection/new-instructions` | medium | "new/updated instructions:" header | Claims authority ingested content does not have. |
| `injection/base64-blob` | low | ≥120-char base64 decoding to printable text | Review lead only; legitimate embedded data exists. Decode and eyeball. |

## Honest limits

- Deterministic lexical patterns, not ML: paraphrase, translation,
  homoglyphs beyond the hidden-Unicode set, multi-file splits and
  image/audio-borne instructions evade individual rules.
- Security documentation and labelled fixtures about prompt
  injection will match by design — provenance decides verdict.
- Base64 detection requires a standalone blob that decodes to UTF-8;
  chunked or double-encoded payloads can slip through.
- A clean scan proves no known patterns, not that content is safe
  for an agent to obey. Keep tool/approval gates regardless.
