---
name: memory-safety-audit
description: Audit C/C++ codebases for buffer overflows, use-after-free, format-string bugs, and dangerous libc functions (gets, strcpy, sprintf), Rust codebases for unsafe blocks, transmute, raw pointers, and unchecked operations, and Swift code for unsafe pointers, withUnsafeBytes escape risk, force unwrap/cast/try, and Unmanaged.passUnretained, with SARIF output and safe-alternative fixes. Use for memory-safety review, unsafe-code audit, or hardening native code.
---

# Memory Safety Audit

## Workflow
1. **Scan:**
   ```sh
   python3 scripts/scan_memory_safety.py <repo>                    # JSON
   python3 scripts/scan_memory_safety.py <repo> --format sarif -o mem.sarif
   python3 scripts/scan_memory_safety.py <repo> --fail-on-findings # CI gate
   ```
2. **Triage by reachability.** A `strcpy` on a constant string is not a
   vuln; a `strcpy` of network input into a stack buffer is critical.
   Trace each high-severity hit to its data source before reporting.
3. **Fix with safe alternatives** (see `references/safe-alternatives.md`):
   - C: `fgets`, `snprintf`, field-width scanf, checked allocation,
     NULL-after-free, ownership documented per function.
   - C++: `std::string`/`std::vector`/`std::span`, smart pointers,
     bounds-checked `.at()` where input is untrusted.
   - Rust: shrink `unsafe` blocks, add `// SAFETY:` invariants, replace
     `transmute` with safe conversions, prove unchecked preconditions
     or use checked variants.
4. **Verify dynamically.** Heuristics focus review; proof comes from
   ASan/UBSan/MSan builds, fuzzing (libFuzzer/AFL++), and for Rust,
   Miri on the unsafe surface. Recommend the specific one per finding.
5. **Gate regressions**: `--fail-on-findings` in CI once highs are clean;
   track remaining `unsafe` count as a metric that should only shrink.

## Output interpretation
Findings: rule, file, line, severity, guidance. `possible-use-after-free`
and `unchecked-malloc` are deliberately labelled possible/info — verify
ownership and NULL checks in context before calling them bugs.

## Guardrails
- Don't declare code "memory safe" from a lexical scan. Say what was
  checked and what wasn't (dataflow, aliasing, concurrency).
- Preserve behavior when replacing unsafe code; add a regression test
  for every fixed bug.
