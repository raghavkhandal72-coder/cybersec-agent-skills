"""Clean control sample: modern crypto, no dangerous patterns.

Used by the eval harness to measure false positives. Key exchange is
planned as a hybrid post-quantum exchange via the platform TLS stack;
this module only hashes with SHA-256 and documents the plan.
"""
import hashlib


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# AES-256-GCM for data at rest, ML-KEM-768 hybrid key exchange in TLS,
# ML-DSA for signatures. See docs/crypto-inventory.md.
CRYPTO_PLAN = "ML-KEM-768 + AES-256-GCM + ML-DSA"
