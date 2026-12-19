# Common cost leaks & fixes

## Cloud infrastructure
| Leak | Why it bills | Fix |
| --- | --- | --- |
| NAT gateway per AZ | Hourly + per-GB processing | VPC endpoints (S3/DynamoDB free gateway endpoints), NAT only for true egress, consider NAT instance for dev |
| gp2 EBS | Priced above gp3 for same size | Migrate to gp3; set IOPS/throughput independently |
| Oversized instances | 24/7 hourly at low utilization | Right-size from utilization data; Graviton; spot for batch; schedule dev off-hours |
| Provisioned DynamoDB/throughput | Bills whether used or not | On-demand for spiky, autoscaling with sane floors for steady |
| Unattached EIPs / orphaned volumes & snapshots | Hourly/storage forever | Inventory + lifecycle policies; delete with owner sign-off |
| CloudWatch logs, no retention | Storage grows unbounded | `retention_in_days` per log group; drop debug logs in prod |
| Multi-AZ in dev/staging | Doubles DB cost | Single-AZ outside prod |
| Cross-region replication / PriceClass_All | Data transfer premiums | Scope to actual user geography |

## LLM spend
| Leak | Why it bills | Fix |
| --- | --- | --- |
| Premium model for bulk/simple tasks | 10–50x per-token price | Model routing by task; eval-gated upgrades |
| No max_tokens cap | Runaway generations | Cap per feature; stream + stop sequences |
| Agent loop, no iteration/token budget | Infinite retry burn | Max iterations, token budget, circuit breaker |
| Unbounded retries | Paid API hammering during outages | Cap + exponential backoff + jitter |
| Re-sending huge static prompts | Input tokens every call | Prompt caching; trim context; summarize history |
| No per-user/feature metering | Invisible abusers | Log tokens by feature/user; alert on anomalies |

## Process
1. Scan (script) → 2. Confirm top items against the real bill →
3. Patch with before/after cost estimate + assumptions →
4. Budget alerts + CI scan so leaks don't regress.
