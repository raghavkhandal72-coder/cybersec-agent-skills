# Vulnerability report template

# [Vuln type] in [component/endpoint] allows [actor] to [impact]

**Asset:** <in-scope asset>
**Severity:** <score> (<band>) — `CVSS:3.1/...`
**CWE:** CWE-<id>

## Summary
One paragraph: what is broken, who can exploit it, what they gain.
Lead with impact, not technique.

## CVSS justification
- AV:N — reachable over the internet, no network position needed
- AC:L — no special conditions; deterministic
- PR:N — unauthenticated
- UI:N — no victim interaction
- S:U — impact confined to the vulnerable component
- C:H / I:H / A:H — full read/write/availability impact because …

## Steps to reproduce
1. Exact request/action (method, path, headers that matter)
2. …
3. Observe <result>

## Proof of concept
Minimal request/response or script. Redact tokens and real user data;
use your own test accounts.

## Impact
Concrete: whose data, what actions, at what scale. Avoid hypotheticals
you did not demonstrate; label them as such if mentioned.

## Recommended fix
Specific remediation (e.g. "enforce object-level authorization on
GET /api/orders/{id} by comparing order.owner_id to the session user"),
plus defense-in-depth if relevant.

## References
CWE entry, vendor docs, prior disclosed reports of the same class.
