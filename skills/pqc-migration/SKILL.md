---
name: pqc-migration
description: Audit a codebase for quantum-vulnerable and weak cryptography (RSA, ECDSA, ECDH, X25519-only, DSA, DH, SHA-1, MD5, DES, RC4), build a crypto inventory / CycloneDX 1.6 CBOM, emit SARIF for GitHub Code Scanning, and plan migration to NIST post-quantum standards (ML-KEM hybrid key exchange, ML-DSA signatures). Use for PQC readiness, crypto-agility, harvest-now-decrypt-later risk, or CBOM requests in any language (Python, JS/TS, Rust, Go, Java, C/C++, Swift/Apple CryptoKit, CommonCrypto, Security.framework).
---

# PQC Migration & Crypto Inventory

## When to use
- "Are we quantum-ready?" / PQC audit / crypto inventory / CBOM request
- Finding RSA/ECDSA/X25519-only usage across a repo before a migration
- Producing SARIF so findings land in GitHub's Security tab

## Workflow
1. **Inventory first.** Run the scanner over the repo (deterministic,
   don't eyeball grep output):
   ```sh
   python3 scripts/scan_crypto.py <repo>                     # JSON findings
   python3 scripts/scan_crypto.py <repo> --format cbom -o cbom.json
   python3 scripts/scan_crypto.py <repo> --format sarif -o pqc.sarif
   ```
2. **Classify.** Findings are `quantum-vulnerable` (RSA, ECDSA, ECDH,
   X25519-only, Ed25519, DSA, DH, NIST curves), `weak` (SHA-1, MD5,
   DES/3DES, RC4), or `ok` (ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-2/3,
   ChaCha20-Poly1305, Argon2/bcrypt). The scanner is lexical: verify
   each hit is real usage, not a comment, test vector, or dead code.
3. **Prioritize by data lifetime.** Anything protecting data that must
   stay secret for years (TLS key exchange, encrypted backups, signed
   firmware) is harvest-now-decrypt-later exposed — migrate first.
   Short-lived session signatures are lower urgency.
4. **Migrate.**
   - Key exchange → **hybrid X25519 + ML-KEM-768** (FIPS 203). Hybrid
     keeps classical security if either half breaks.
   - Signatures → **ML-DSA-65** (FIPS 204); SLH-DSA (FIPS 205) where a
     conservative hash-based option is preferred.
   - Weak hashes/ciphers → SHA-256+, AES-256-GCM or ChaCha20-Poly1305.
   See `references/migration-guide.md` for per-language pointers.
5. **Crypto-agility.** Put algorithm choice behind config/negotiation,
   not hardcoded call sites, so the next swap is a config change.
6. **Re-scan and diff the CBOM** to prove the inventory shrank. Gate CI
   with `--fail-on-findings` once the backlog is clean.

## Output interpretation
- JSON: `summary` counts + `findings[]` with file, line, algorithm,
  classification, guidance, evidence.
- CBOM: CycloneDX 1.6, one `cryptographic-asset` component per
  algorithm with every occurrence as evidence.
- SARIF: upload via `github/codeql-action/upload-sarif` to populate the
  Security / Code Scanning tab.

## Guardrails
- Never invent findings: report only what the scanner emitted, with
  file:line. Flag uncertain hits as "verify".
- Don't roll custom PQC implementations; use maintained libraries and
  platform TLS stacks.
- A clean scan means "no lexical hits", not "quantum-safe" — say so.
