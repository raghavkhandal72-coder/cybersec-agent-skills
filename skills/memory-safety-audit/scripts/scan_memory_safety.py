#!/usr/bin/env python3
"""Memory-safety audit heuristics for C/C++, Rust, and Swift: dangerous
libc functions, unbounded copies, format-string shapes, possible
use-after-free, Rust `unsafe` surface, and Swift unsafe pointers /
force-unwrap crash shapes (.swift files only). JSON or SARIF 2.1.0 output.
Stdlib only, Python 3.10+.

Lexical heuristics to focus a human/agent review — not a substitute
for ASan/UBSan, Miri, or a real static analyzer.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

C_EXTS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}
RUST_EXTS = {".rs"}
SWIFT_EXTS = {".swift"}
SKIP_DIRS = {".git", "node_modules", "target", "vendor", "build"}
MAX_BYTES = 2_000_000

C_RULES = [
    ("memory/gets", r"\bgets\s*\(", "high", "gets() — unbounded input",
     "gets() cannot be used safely. Use fgets() with an explicit size."),
    ("memory/strcpy", r"\b(?:strcpy|strcat|sprintf|vsprintf)\s*\(", "high",
     "Unbounded string copy/format",
     "Use snprintf/strlcpy-style bounded variants and check truncation."),
    ("memory/scanf-unbounded", r"\bscanf\s*\(\s*\"%s|\bsscanf\s*\([^,]+,\s*\"%s",
     "high", "Unbounded %s scanf",
     "Add a field width (%255s) matching the destination buffer."),
    ("memory/memcpy", r"\bmemcpy\s*\(", "medium", "memcpy (verify length)",
     "Verify the length is bounded by both source and destination sizes; "
     "watch integer overflow in size computations."),
    ("memory/alloca", r"\balloca\s*\(", "medium", "alloca (stack exhaustion)",
     "alloca with attacker-influenced size can smash the stack. "
     "Heap-allocate with a checked size."),
    ("memory/format-string",
     r"\bprintf\s*\(\s*[a-zA-Z_]\w*\s*\)|\bfprintf\s*\([^,]+,\s*[a-zA-Z_]\w*\s*\)",
     "high", "Possible format-string vulnerability",
     "Never pass a variable as the format string: use printf(\"%s\", s)."),
    ("memory/unchecked-malloc",
     r"=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\(",
     "info", "Allocation (verify NULL check)",
     "Check the result for NULL before dereferencing; check size "
     "multiplication for overflow (prefer calloc for arrays)."),
    ("memory/raw-new-array", r"\bnew\s+\w+\s*\[", "info",
     "Raw new[] (verify delete[])",
     "Prefer std::vector/std::unique_ptr; new[] must pair with delete[]."),
]
RUST_RULES = [
    ("memory/rust-unsafe-block", r"\bunsafe\s*\{", "medium", "unsafe block",
     "Audit every unsafe block: document the invariant with a SAFETY "
     "comment and keep the block as small as possible."),
    ("memory/rust-unsafe-fn", r"\bunsafe\s+(?:extern\s+\"C\"\s+)?fn\b", "medium",
     "unsafe fn",
     "Document caller obligations in a # Safety section; prefer a safe "
     "wrapper that upholds the invariant."),
    ("memory/rust-transmute", r"\btransmute\s*(?:::|<|\()", "high",
     "mem::transmute",
     "transmute bypasses type/lifetime checks. Prefer safe conversions "
     "(From/TryFrom, bytemuck, zerocopy) unless proven necessary."),
    ("memory/rust-raw-pointer", r"\*const\s|\*mut\s|\.as_ptr\(\)|\.as_mut_ptr\(\)",
     "info", "Raw pointer use",
     "Verify provenance, alignment, aliasing, and lifetime of every "
     "raw-pointer dereference."),
    ("memory/rust-unchecked", r"get_unchecked|unwrap_unchecked|from_utf8_unchecked",
     "medium", "Unchecked operation",
     "Unchecked variants are UB if the precondition is violated; prove "
     "it or use the checked version."),
    ("memory/rust-ffi", r"extern\s+\"C\"|#\[no_mangle\]", "info", "FFI boundary",
     "Validate pointers/lengths at the FFI boundary; never unwind across it."),
]

SWIFT_RULES = [
    ("memory/swift-unsafe-pointer",
     r"\bUnsafe(?:Mutable)?(?:Raw)?(?:Buffer)?Pointer\b|\bUnsafeMutableRawBufferPointer\b",
     "medium", "Swift unsafe pointer",
     "Unsafe pointers bypass Swift memory safety: verify bounds, alignment, "
     "initialization and lifetime; prefer Array/Data/span-style safe APIs."),
    ("memory/swift-with-unsafe-bytes", r"\bwithUnsafe(?:Mutable)?Bytes\b",
     "info", "withUnsafeBytes (verify pointer does not escape)",
     "The buffer pointer is only valid inside the closure. Never store or "
     "return it, and verify the byte count before reading."),
    ("memory/swift-force-unwrap",
     r"(?:[A-Za-z_]\w*|\]|\))(?<!as)(?<!try)!(?![=])",
     "info", "Force unwrap (crash on nil; verify context)",
     "Force unwrap traps on nil — a DoS/crash risk on untrusted or "
     "security-path input. Prefer guard let / if let / ?? with a safe default. "
     "Context matters: a proven-non-nil literal is fine."),
    ("memory/swift-force-cast-try", r"\bas!\s|\btry!\s",
     "info", "Force cast / force try (crash on mismatch; verify context)",
     "as!/try! trap on type or error mismatch. Prefer as?/do-catch on "
     "untrusted or security-path input."),
    ("memory/swift-unmanaged-unretained", r"\bpassUnretained\b|\.takeUnretainedValue\(\)",
     "medium", "Unmanaged passUnretained (use-after-free risk)",
     "passUnretained does not retain: the object can be deallocated while "
     "the pointer is in use. Prefer passRetained with balanced release, "
     "or document the lifetime guarantee."),
]

COMPILED_C = [(r, re.compile(p), s, t, g) for r, p, s, t, g in C_RULES]
COMPILED_RUST = [(r, re.compile(p), s, t, g) for r, p, s, t, g in RUST_RULES]
COMPILED_SWIFT = [(r, re.compile(p), s, t, g) for r, p, s, t, g in SWIFT_RULES]
FREE_RE = re.compile(r"\bfree\s*\(\s*([a-zA-Z_]\w*)\s*\)")


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in C_EXTS | RUST_EXTS | SWIFT_EXTS:
            yield path


def scan_file(path: Path, rel: str) -> list[dict]:
    try:
        if path.stat().st_size > MAX_BYTES:
            return []
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    suffix = path.suffix.lower()
    rules = (COMPILED_RUST if suffix in RUST_EXTS
             else COMPILED_SWIFT if suffix in SWIFT_EXTS else COMPILED_C)
    findings = []
    freed: dict[str, int] = {}
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        for rule_id, regex, severity, title, guidance in rules:
            if regex.search(line):
                findings.append({
                    "rule": rule_id, "file": rel, "line": lineno,
                    "severity": severity, "title": title,
                    "guidance": guidance, "evidence": stripped[:200],
                })
        if suffix in SWIFT_EXTS or suffix in RUST_EXTS:
            continue
        # Crude use-after-free: a freed variable named again later in the
        # same file without an intervening reassignment on that line.
        for var, freed_line in list(freed.items()):
            if re.search(rf"\b{re.escape(var)}\b", line):
                if re.search(rf"\b{re.escape(var)}\s*=[^=]", line):
                    del freed[var]
                else:
                    findings.append({
                        "rule": "memory/possible-use-after-free",
                        "file": rel, "line": lineno, "severity": "high",
                        "title": f"Possible use-after-free of '{var}'",
                        "guidance": f"'{var}' was freed at line {freed_line} "
                                    "and is referenced again. Verify ownership "
                                    "or set the pointer to NULL after free.",
                        "evidence": stripped[:200],
                    })
                    del freed[var]  # report once per free
        match = FREE_RE.search(line)
        if match:
            freed[match.group(1)] = lineno
    return findings


def scan(root: Path) -> list[dict]:
    findings = []
    for path in iter_files(root):
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        findings.extend(scan_file(path, rel))
    return findings


def to_sarif(findings: list[dict]) -> dict:
    level = {"high": "error", "medium": "warning", "info": "note"}
    rules, seen = [], set()
    for f in findings:
        if f["rule"] not in seen:
            seen.add(f["rule"])
            rules.append({
                "id": f["rule"],
                "name": f["rule"].split("/")[-1].replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["guidance"]},
                "defaultConfiguration": {"level": level[f["severity"]]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "memory-safety-audit/scan_memory_safety",
                                "version": "0.1.0", "rules": rules}},
            "results": [{
                "ruleId": f["rule"], "level": level[f["severity"]],
                "message": {"text": f"{f['title']}: {f['guidance']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["line"],
                               "snippet": {"text": f["evidence"]}},
                }}],
            } for f in findings],
        }],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--format", choices=["json", "sarif"], default="json")
    parser.add_argument("--output", "-o")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit 1 if any high-severity finding")
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    findings = scan(root)
    report: object = to_sarif(findings) if args.format == "sarif" else {
        "tool": "scan_memory_safety", "root": str(root), "findings": findings}
    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.fail_on_findings and any(f["severity"] == "high" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
