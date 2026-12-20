# LLM cost patterns & fixes

Savings below are relative tiers, deliberately not prices: provider
pricing changes often. Always confirm with the provider's current
pricing page and your own token volumes/bill.

| Pattern | Why it bills | Fix | Typical relative saving |
| --- | --- | --- | --- |
| Premium model on trivial task (classify/extract/translate/tag) | Premium tiers cost roughly an order of magnitude more per token than mini/haiku/flash tiers | Route by difficulty; eval-gate the downgrade | ~5-20x on that traffic |
| Missing max_tokens | Runaway/verbose generations bill per output token, unbounded | Cap per feature from measured output lengths | Bounds tail spend |
| No prompt caching on long static prefix | Full input price for the same system prompt every call | cache_control / prompt_cache_key / cached_content; dynamic content last | Cached input typically steep-discounted (provider-dependent) |
| Unbounded agent loop | Iterations × tokens with no stop condition | Max iterations + token budget + circuit breaker | Incident prevention |
| Whole-file context stuffing | Input tokens scale with file size every call | Retrieve/chunk/truncate; send relevant sections only | Often 80-99% smaller prompts |
| Retry without backoff | Hammering a 429/5xx paid API multiplies calls | Bounded attempts, exponential backoff + jitter | Avoids outage-multiplied spend |
| Non-streaming long output | Pay for full generation even if user abandons/times out | stream=True, cancel on disconnect | Tokens nobody reads |

## Process
1. Scan (script) → 2. Confirm top items against provider usage
dashboard (tokens by model/feature) → 3. Patch with before/after
estimate + assumptions + eval check for model swaps → 4. Budget alerts
+ CI scan (`--only llm-cost --fail-on high`) so leaks don't regress.
