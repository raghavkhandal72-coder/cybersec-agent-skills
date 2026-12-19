# PQC migration guide

## Standards
- **ML-KEM** (FIPS 203, from Kyber): key encapsulation. ML-KEM-768 is
  the common default. Deploy **hybrid**: X25519 + ML-KEM-768, combine
  both shared secrets in the KDF. TLS 1.3 hybrid groups
  (e.g. X25519MLKEM768) are supported by current OpenSSL/BoringSSL,
  Go's crypto/tls, and rustls ecosystems — prefer the platform stack.
- **ML-DSA** (FIPS 204, from Dilithium): signatures. ML-DSA-65 default.
  Signatures/public keys are much larger than ECDSA — check MTU,
  certificate chain size, and storage assumptions.
- **SLH-DSA** (FIPS 205, from SPHINCS+): hash-based signatures, larger
  and slower, but conservative assumptions. Good for firmware roots.

## What breaks under Shor / Grover
- Shor: RSA, DSA, DH, ECDH, ECDSA, Ed25519, X25519 — fully broken by a
  cryptographically relevant quantum computer.
- Grover: symmetric security halves. AES-128 → ~64-bit, AES-256 →
  ~128-bit (fine). SHA-256 preimage → ~128-bit (fine).

## Per-language pointers (verify current versions before use)
- **Go**: `crypto/mlkem` (standard library), TLS hybrid key exchange
  in `crypto/tls`. Avoid hand-rolled `crypto/rsa`/`crypto/ecdsa` for
  new designs.
- **Rust**: `ml-kem` / `ml-dsa` crates (RustCrypto), `aws-lc-rs` for
  TLS hybrid groups via rustls.
- **Python**: platform TLS (OpenSSL 3.5+ hybrid groups) for transport;
  `oqs` bindings exist but treat liboqs as prototyping-grade.
- **Node/JS**: rely on the TLS stack (OpenSSL) for hybrid exchange;
  WebCrypto PQC support is still landing — check your runtime.
- **Java**: JCA providers are adding ML-KEM/ML-DSA (JDK 24+ has ML-KEM
  and ML-DSA); Bouncy Castle has had Kyber/Dilithium for years.

## Migration checklist
1. Inventory (scan_crypto.py → CBOM). Include certificates, JWT
   signing keys, SSH host keys, code-signing, and stored-data keys —
   not just source call sites.
2. Classify by secrecy lifetime and exposure (harvest-now-decrypt-later).
3. Make algorithm selection configurable (crypto-agility) before swapping.
4. Hybrid key exchange first (transport), then signatures, then
   at-rest re-encryption with AES-256 and PQ-wrapped keys.
5. Test interop and size limits (handshake bytes, cert chains, JWTs).
6. Re-scan, diff CBOM, gate CI on new quantum-vulnerable findings.
