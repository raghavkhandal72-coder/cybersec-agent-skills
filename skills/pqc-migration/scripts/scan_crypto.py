#!/usr/bin/env python3
"""Scan source code for cryptographic primitives and classify them for
post-quantum migration.

Outputs JSON findings (default), SARIF 2.1.0 (--format sarif), or a
CycloneDX 1.6 CBOM (--format cbom). Stdlib only, Python 3.10+.

This is a lexical scanner, not an AST/dataflow analysis: it finds where
algorithms are named or invoked so a human/agent can build a crypto
inventory. Treat findings as leads to verify, not proof of use.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rs", ".go",
    ".java", ".kt", ".scala", ".c", ".h", ".cpp", ".cc", ".hpp", ".rb",
    ".php", ".cs", ".swift", ".sh", ".tf", ".yaml", ".yml", ".toml", ".json",
}
SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv", "dist",
             "build", "__pycache__", "vendor", ".next"}
MAX_BYTES = 2_000_000

# (regex, algorithm, classification, primitive, guidance)
# classification: quantum-vulnerable | weak | ok
RULES: list[tuple[str, str, str, str, str]] = [
    (r"\bML[-_ ]?KEM\b|\bKyber\d*\b", "ML-KEM", "ok", "key-encapsulation",
     "NIST FIPS 203 KEM. Prefer hybrid X25519+ML-KEM during transition."),
    (r"\bML[-_ ]?DSA\b|\bDilithium\d*\b", "ML-DSA", "ok", "signature",
     "NIST FIPS 204 signature scheme."),
    (r"\bSLH[-_ ]?DSA\b|\bSPHINCS\+", "SLH-DSA", "ok", "signature",
     "NIST FIPS 205 hash-based signature scheme."),
    (r"\bRSA\b|rsa\.GenerateKey|generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa|"
     r"KeyPairGenerator\.getInstance\(\s*\"RSA\"|RsaPrivateKey|RSA_generate|"
     r"crypto\.generateKeyPair|from Crypto\.PublicKey import RSA|"
     r"RSA\.generate\s*\(", "RSA", "quantum-vulnerable", "public-key-encryption",
     "Broken by Shor's algorithm. Migrate key exchange to hybrid "
     "X25519+ML-KEM and signatures to ML-DSA (or SLH-DSA)."),
    (r"\bECDSA\b|ecdsa\.GenerateKey|SigningKey\.generate|"
     r"KeyPairGenerator\.getInstance\(\s*\"EC\"", "ECDSA",
     "quantum-vulnerable", "signature",
     "Broken by Shor's algorithm. Migrate signatures to ML-DSA."),
    (r"\bECDH\b|createECDH|ecdh\.", "ECDH", "quantum-vulnerable",
     "key-agreement",
     "Broken by Shor's algorithm. Migrate to hybrid X25519+ML-KEM."),
    (r"\bX25519\b|curve25519|X25519PrivateKey", "X25519",
     "quantum-vulnerable", "key-agreement",
     "Classical-only key agreement is quantum-vulnerable. Keep X25519 "
     "only as the classical half of a hybrid X25519+ML-KEM exchange."),
    (r"\bEd25519\b|ed25519\.", "Ed25519", "quantum-vulnerable", "signature",
     "Broken by Shor's algorithm. Migrate signatures to ML-DSA."),
    (r"(?<![A-Za-z]-)\bDSA\b|dsa\.GenerateParameters", "DSA", "quantum-vulnerable",
     "signature", "Broken by Shor's algorithm. Migrate to ML-DSA."),
    (r"DiffieHellman|\bDH\b.*(?:key|exchange)|createDiffieHellman",
     "Diffie-Hellman", "quantum-vulnerable", "key-agreement",
     "Broken by Shor's algorithm. Migrate to hybrid X25519+ML-KEM."),
    (r"secp256[kr]1|secp384r1|prime256v1|P-256|P-384|nistp256|nistp384",
     "NIST elliptic curve", "quantum-vulnerable", "key-agreement",
     "Elliptic-curve crypto is broken by Shor's algorithm. Plan hybrid "
     "X25519+ML-KEM key exchange and ML-DSA signatures."),
    (r"hashlib\.sha1|createHash\(\s*['\"]sha1|sha1\.New|Sha1|SHA-?1\b|"
     r"MessageDigest\.getInstance\(\s*\"SHA-?1\"", "SHA-1", "weak", "hash",
     "Collision-broken. Use SHA-256 or stronger (SHA-384/SHA-512/SHA-3)."),
    (r"hashlib\.md5|createHash\(\s*['\"]md5|md5\.New|Md5|MD5\b|"
     r"MessageDigest\.getInstance\(\s*\"MD5\"", "MD5", "weak", "hash",
     "Collision-broken. Use SHA-256 or stronger."),
    (r"\bDES\b|createCipheriv\(\s*['\"]des|DESede|3DES|TripleDES", "DES/3DES",
     "weak", "block-cipher", "Use AES-256-GCM or ChaCha20-Poly1305."),
    (r"\bRC4\b|ARCFOUR", "RC4", "weak", "stream-cipher",
     "Biased keystream. Use AES-256-GCM or ChaCha20-Poly1305."),
    (r"AES[-_ ]?256|aes-256|AES_256|AES256", "AES-256", "ok", "block-cipher",
     "Grover-resistant at 256-bit key size. Prefer an AEAD mode (GCM)."),
    (r"hashlib\.sha256|createHash\(\s*['\"]sha256|sha256\.|SHA-?256\b|"
     r"hashlib\.sha512|SHA-?512\b|SHA-?384\b|sha3|SHA-?3\b", "SHA-2/SHA-3",
     "ok", "hash", "Quantum-adequate at 256-bit output or above."),
    (r"ChaCha20[-_ ]?Poly1305|chacha20poly1305", "ChaCha20-Poly1305", "ok",
     "stream-cipher", "AEAD; 256-bit key is Grover-adequate."),
    (r"\bargon2\b|\bbcrypt\b|\bscrypt\b", "Password KDF", "ok",
     "key-derivation", "Memory-hard password hashing; keep parameters current."),
]
COMPILED = [(re.compile(p, re.IGNORECASE), *rest) for p, *rest in RULES]

# Apple-platform rules: applied only to .swift files (see scan()).
# (regex, algorithm, classification, primitive, guidance)
APPLE_RULES: list[tuple[str, str, str, str, str]] = [
    (r"\bCC_MD5\b|\bInsecure\.MD5\b", "MD5", "weak", "hash",
     "Collision-broken (CommonCrypto/CryptoKit Insecure). Use SHA-256+ "
     "(CryptoKit SHA256) or stronger."),
    (r"\bCC_SHA1\b|\bInsecure\.SHA1\b", "SHA-1", "weak", "hash",
     "Collision-broken (CommonCrypto/CryptoKit Insecure). Use SHA-256+."),
    (r"\bkCCAlgorithm(?:DES|3DES|RC4)\b", "DES/3DES", "weak", "block-cipher",
     "CommonCrypto DES/3DES/RC4 is broken/weak. Use AES-256-GCM "
     "(CryptoKit AES.GCM) or ChaCha20-Poly1305."),
    (r"SecKeyCreateRandomKey|kSecAttrKeyTypeRSA", "RSA",
     "quantum-vulnerable", "public-key-encryption",
     "Security.framework RSA is broken by Shor. Migrate key exchange to "
     "hybrid X25519+ML-KEM and signatures to ML-DSA when Apple APIs allow."),
    (r"kSecAttrKeyTypeEC(?:SECPrimeRandom)?", "ECDSA",
     "quantum-vulnerable", "signature",
     "Security.framework EC keys are broken by Shor. Plan ML-DSA migration."),
    (r"\bCurve25519\b", "X25519", "quantum-vulnerable", "key-agreement",
     "CryptoKit Curve25519 is classical-only: quantum-vulnerable. Keep only "
     "as the classical half of a hybrid X25519+ML-KEM exchange."),
    (r"\bP256\b|\bP384\b|\bP521\b", "NIST elliptic curve",
     "quantum-vulnerable", "key-agreement",
     "CryptoKit NIST curves are broken by Shor. Plan hybrid X25519+ML-KEM "
     "key exchange and ML-DSA signatures."),
]
COMPILED_APPLE = [(re.compile(p, re.IGNORECASE), *rest) for p, *rest in APPLE_RULES]

SEVERITY = {"quantum-vulnerable": "high", "weak": "medium", "ok": "info"}


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in EXTENSIONS:
            yield path


def scan(root: Path) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, int, str]] = set()
    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        try:
            rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        except ValueError:
            rel = path.as_posix()
        for lineno, line in enumerate(lines, 1):
            rules = COMPILED + COMPILED_APPLE if path.suffix.lower() == ".swift" else COMPILED
            for regex, algorithm, classification, primitive, guidance in rules:
                if not regex.search(line):
                    continue
                key = (rel, lineno, algorithm)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "file": rel,
                    "line": lineno,
                    "algorithm": algorithm,
                    "classification": classification,
                    "severity": SEVERITY[classification],
                    "primitive": primitive,
                    "guidance": guidance,
                    "evidence": line.strip()[:200],
                })
    return findings


def to_sarif(findings: list[dict]) -> dict:
    rules, seen = [], set()
    for f in findings:
        rule_id = "crypto/" + f["algorithm"].lower().replace(" ", "-").replace("/", "-")
        f["_rule"] = rule_id
        if rule_id not in seen:
            seen.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": f["algorithm"].replace(" ", "").replace("/", ""),
                "shortDescription": {"text": f"{f['algorithm']} usage "
                                     f"({f['classification']})"},
                "fullDescription": {"text": f["guidance"]},
                "defaultConfiguration": {
                    "level": {"high": "error", "medium": "warning",
                              "info": "note"}[f["severity"]]},
            })
    results = [{
        "ruleId": f["_rule"],
        "level": {"high": "error", "medium": "warning", "info": "note"}[f["severity"]],
        "message": {"text": f"{f['algorithm']} ({f['classification']}): {f['guidance']}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f["file"]},
            "region": {"startLine": f["line"], "snippet": {"text": f["evidence"]}},
        }}],
    } for f in findings]
    for f in findings:
        f.pop("_rule", None)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pqc-migration/scan_crypto",
                                "version": "0.1.0", "rules": rules}},
            "results": results,
        }],
    }


def to_cbom(findings: list[dict]) -> dict:
    """CycloneDX 1.6 Cryptography Bill of Materials, one component per
    algorithm with every occurrence as evidence."""
    by_algo: dict[str, list[dict]] = {}
    for f in findings:
        by_algo.setdefault(f["algorithm"], []).append(f)
    components = []
    for algorithm, items in sorted(by_algo.items()):
        first = items[0]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": "crypto-" + algorithm.lower().replace(" ", "-").replace("/", "-"),
            "name": algorithm,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": first["primitive"],
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                },
            },
            "evidence": {"occurrences": [
                {"location": f"{i['file']}:{i['line']}"} for i in items]},
            "properties": [
                {"name": "pqc:classification", "value": first["classification"]},
                {"name": "pqc:occurrences", "value": str(len(items))},
                {"name": "pqc:migration-guidance", "value": first["guidance"]},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"tools": [{"vendor": "cybersec-agent-skills",
                                "name": "scan_crypto", "version": "0.1.0"}]},
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", default=".",
                        help="file or directory to scan (default: .)")
    parser.add_argument("--format", choices=["json", "sarif", "cbom"],
                        default="json")
    parser.add_argument("--output", "-o", help="write report to this file")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit 1 if any quantum-vulnerable/weak finding")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    findings = scan(root)
    if args.format == "sarif":
        report: object = to_sarif(findings)
    elif args.format == "cbom":
        report = to_cbom(findings)
    else:
        summary = {c: sum(1 for f in findings if f["classification"] == c)
                   for c in ("quantum-vulnerable", "weak", "ok")}
        report = {"tool": "scan_crypto", "root": str(root),
                  "summary": summary, "findings": findings}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.fail_on_findings and any(
            f["classification"] != "ok" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
