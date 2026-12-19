---
name: finops-killer
description: Audit Terraform, Docker, Kubernetes, and application code for cloud and LLM cost leaks — NAT gateways, gp2 volumes, oversized instances, provisioned capacity, premium LLM models hardcoded for bulk work, unbounded retries, huge max_tokens — and produce SARIF or JSON findings with exact cost-saving fixes. Use for cloud bill shock, FinOps review, or LLM spend optimization.
---

# FinOps Cost-Leak Audit

## Workflow
1. **Scan the repo:**
   ```sh
   python3 scripts/scan_finops.py <repo>                    # JSON
   python3 scripts/scan_finops.py <repo> --format sarif -o finops.sarif
   ```
2. **Rank by likely money, not finding count.** Always-on hourly
   resources (NAT gateways, idle instances/EIPs, provisioned capacity)
   usually beat per-request waste — unless an LLM loop is involved,
   which can out-burn everything. Confirm with the actual bill
   (Cost Explorer / billing export) before recommending changes.
3. **Fix with exact patches**, e.g.:
   - `volume_type = "gp2"` → `"gp3"` (cheaper, tunable IOPS)
   - NAT per-AZ → VPC endpoints for AWS services + NAT only where needed
   - `billing_mode = "PROVISIONED"` → `"PAY_PER_REQUEST"` for spiky tables
   - Premium LLM model → route: cheap model default, premium on eval-proven paths; cap `max_tokens`; add iteration/token budgets and retry caps with backoff
   - `memory_size` for Lambda → tune with measured duration, not vibes
4. **Guardrails in CI**: re-run the scanner on infra PRs; add budget
   alerts and anomaly detection in the cloud account itself.

## Output interpretation
Findings carry rule, file, line, severity (qualitative), and guidance.
They are heuristics: a NAT gateway may be correct architecture, a
premium model may be eval-justified. The skill's job is to make the
cost *visible and questioned*, with a concrete alternative each time.

## Guardrails
- Never claim a dollar saving you didn't compute from the user's
  actual usage/pricing; label estimates as estimates with assumptions.
- Don't recommend deleting resources without checking dependencies
  and environment (prod vs dev) — flag, don't destroy.
- LLM model swaps need an eval check, not just a price check.
