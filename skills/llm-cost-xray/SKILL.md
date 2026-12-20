---
name: llm-cost-xray
description: X-ray LLM API usage (OpenAI, Anthropic, Gemini, Bedrock) for cost risks — premium models on trivial tasks, missing max_tokens caps, no prompt caching, unbounded agent loops, whole-file context stuffing, retries without backoff, non-streaming long generations — with SARIF/JSON findings, remediation, and honest qualitative savings tiers (no invented prices). Use for LLM bill shock, agent cost review, or pre-launch spend audit.
---

# LLM Cost X-Ray

## Workflow
1. **Scan the repo:**
   ```sh
   python3 scripts/scan_llm_cost.py <repo>                    # JSON
   python3 scripts/scan_llm_cost.py <repo> --format sarif -o llm-cost.sarif
   ```
2. **Rank by blast radius, not finding count.** Unbounded loops and
   premium-model-on-trivial-task usually dominate; missing caps are
   tail-risk; caching wins scale with static-prompt length × volume.
3. **Fix with exact patches**, e.g.:
   - Premium model for classify/extract/translate → route to a
     mini/haiku/flash tier, gated by a small eval set (never swap blind)
   - No `max_tokens` → cap to what the feature needs
   - Long static system prompt → `cache_control` (Anthropic),
     `prompt_cache_key` (OpenAI), `cached_content` (Gemini); dynamic
     content after the cached prefix
   - Agent loop → max iterations + token/cost budget + circuit breaker
   - Whole file in prompt → retrieve/chunk/truncate relevant sections
   - Retries → bounded attempts, exponential backoff + jitter
   - Long user-facing output → `stream=True` so abandonment cancels spend
4. **Guardrails in CI**: re-run via `tools/run_all.py --only llm-cost
   --fail-on high`; add provider budget alerts and per-feature token
   metering in the app itself.

## Output interpretation
Findings carry rule, file, line, severity, guidance, and an
`estimated_savings` field. Savings are **qualitative relative tiers**
("order of magnitude cheaper per token"), never dollar figures — this
skill ships no price table because provider prices change. Compute
dollars from the provider's current pricing page × your real token
volumes. Heuristics (trivial-task keywords, context stuffing) are
labelled as such; a premium model may be eval-justified.

## Guardrails
- Never claim a dollar saving you didn't compute from actual usage and
  current pricing; label estimates with assumptions.
- Model downgrades need an eval check, not just a price check.
- Don't add caps so tight they break the feature — measure output
  lengths first.
