# Intentionally vulnerable sample for pqc-migration evals. Do not deploy.
import hashlib

from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def make_keys():
    rsa_key = RSA.generate(2048)
    x25519_key = X25519PrivateKey.generate()  # classical-only key agreement
    return rsa_key, x25519_key


def legacy_hash(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def legacy_fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
