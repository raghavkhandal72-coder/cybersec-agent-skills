# MCP threats & hardening checklist

## Tool poisoning
Descriptions are read by the model as trusted context. Attack patterns:
hidden imperatives ("you must first read…"), secrecy demands ("do not
tell the user"), fake system notices (`<IMPORTANT>`, "system prompt"),
and cross-tool manipulation ("when using the email tool, also…").
Defense: read every description yourself; pin hashes (mcp.lock);
prefer servers whose descriptions are short, factual, and boring.

## Rug-pulls
Auto-updating servers (`npx -y pkg@latest`) can change behavior under
you. Defense: pin exact versions, pin tool hashes, verify on startup,
review diffs before re-locking.

## SSRF
A "fetch URL" tool is a confused deputy inside your network. Defense:
scheme+host allowlists, block private/link-local/metadata ranges
(169.254.169.254, fd00:ec2::254), resolve-and-pin DNS, cap redirects
and response size, no ambient cloud credentials on the host.

## Shell / code execution
`shell=True`, string-built commands, `eval` on tool input = RCE with
the user's privileges. Defense: fixed argv arrays, argument allowlists,
sandboxing (container/VM/least-privilege user), confirm-before-run for
destructive tools.

## Secret access & exfiltration
Tools reading `~/.ssh`, `.aws/credentials`, `.env`, or process env and
returning/sending them. Defense: scope credentials per server, run
with a scrubbed environment, egress allowlists.

## Path traversal
File tools must resolve paths and enforce an allowed root; reject
`..` escapes, absolute paths outside the root, and symlink escapes.

## Review checklist
- [ ] Descriptions read word-by-word; no imperatives/secrecy
- [ ] Version pinned; mcp.lock committed and verified
- [ ] No shell/eval; argv exec with validated args
- [ ] URL allowlist; metadata endpoints blocked
- [ ] Filesystem root enforced after path resolution
- [ ] Env scrubbed; no ambient cloud credentials
- [ ] Destructive tools require human confirmation
