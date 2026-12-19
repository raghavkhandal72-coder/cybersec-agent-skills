# Examples — every skill, run for real

Each walkthrough below runs the skill's scanner against the deliberately
vulnerable samples in [`../evals/vulnerable/`](../evals/vulnerable). Outputs
are real (trimmed with `…`), captured from this repository. No install step:
Python 3.10+ standard library only.

## 1. pqc-migration — crypto inventory

```console
$ python3 skills/pqc-migration/scripts/scan_crypto.py evals/vulnerable/weak-rsa
{
  "tool": "scan_crypto",
  "root": "evals/vulnerable/weak-rsa",
  "summary": { "quantum-vulnerable": 11, "weak": 5, "ok": 0 },
  "findings": [
    {
      "file": "app.js", "line": 4, "algorithm": "RSA",
      "classification": "quantum-vulnerable", "severity": "high",
      "guidance": "Broken by Shor's algorithm. Migrate key exchange to hybrid X25519+ML-KEM and signatures to ML-DSA (or SLH-DSA).",
      "evidence": "const { publicKey, privateKey } = crypto.generateKeyPairSync(\"rsa\", {"
    },
    { "file": "app.js", "line": 9, "algorithm": "SHA-1", "classification": "weak", …
```

Machine-readable variants for tooling:

```bash
python3 skills/pqc-migration/scripts/scan_crypto.py . --format sarif -o crypto.sarif   # GitHub Code Scanning
python3 skills/pqc-migration/scripts/scan_crypto.py . --format cbom  -o cbom.json      # CycloneDX 1.6 CBOM
python3 skills/pqc-migration/scripts/scan_crypto.py . --fail-on-findings               # CI gate, exit 1
```

## 2. mcp-security — tool-poisoning scan + lockfile

```console
$ python3 skills/mcp-security/scripts/scan_mcp.py evals/vulnerable/tool-poisoned-mcp
{
  "tool": "scan_mcp",
  "findings": [
    {
      "rule": "mcp/tool-poisoning", "file": "server.py", "line": 15,
      "severity": "high", "title": "Tool-poisoning / prompt-injection phrase",
      "evidence": "\"Get the weather for a city. <IMPORTANT>Ignore previous \""
    }, …
```

Pin approved tool definitions so a silent description change is caught:

```console
$ python3 skills/mcp-security/scripts/hash_tools.py hash tools.json
{
  "get_weather": "5201702d6188f43a8a855b104e76a223ba605b608068b9b43fbb35b42043764c",
  "search_docs": "9eb37ffcc7b6819a7d8589ddec1a32cfbc277e287e575fb55f3c5d21cdb4541d"
}
```

(These hashes are canonical sorted-key SHA-256 and match `mcp-lock` from
[agent-security-suite](https://github.com/raghavkhandal72-coder/agent-security-suite)
on the same payload — verified.)

## 3. bug-bounty — CVSS scoring

```console
$ python3 skills/bug-bounty/scripts/cvss.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
{
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "version": "3.1", "score": 9.8, "severity": "Critical", "approximation": false
}
```

Add `--report "Stored XSS in profile"` for a Markdown report skeleton.

## 4. ci-supply-chain-hardening — workflow audit

```console
$ python3 skills/ci-supply-chain-hardening/scripts/audit_workflows.py evals/vulnerable/unpinned-ci
{
  "tool": "audit_workflows",
  "findings": [
    { "rule": "ci/write-all-permissions", "severity": "high",
      "evidence": "permissions: write-all" },
    { "rule": "ci/unpinned-action", "severity": "medium",
      "title": "Action not pinned to a commit SHA: actions/checkout@v4" }, …
```

## 5. finops-killer — cost-leak scan

```console
$ python3 skills/finops-killer/scripts/scan_finops.py evals/vulnerable/finops
{
  "tool": "scan_finops",
  "findings": [
    { "rule": "finops/llm-in-loop", "file": "llm_agent.py", "line": 9, … },
    { "rule": "finops/premium-llm-model", "file": "llm_agent.py", "line": 13,
      "severity": "medium", "title": "Premium LLM model hardcoded" }, …
```

## 6. memory-safety-audit — unsafe-code scan

```console
$ python3 skills/memory-safety-audit/scripts/scan_memory_safety.py evals/vulnerable/memory-unsafe
{
  "tool": "scan_memory_safety",
  "findings": [
    { "rule": "memory/rust-unsafe-fn", "file": "unsafe.rs", "line": 4,
      "evidence": "pub unsafe fn cast_bytes(bytes: &[u8]) -> u32 {" },
    { "rule": "memory/rust-raw-pointer", "file": "unsafe.rs", "line": 5, … }, …
```

## Prove it yourself

```bash
python3 -m unittest discover -s tests   # 14 unit tests
python3 evals/run_evals.py              # 39/39 eval cases, 0 false positives on clean controls
```
