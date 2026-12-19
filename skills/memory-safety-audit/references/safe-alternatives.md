# Safe alternatives

## C
| Dangerous | Use instead |
| --- | --- |
| `gets(buf)` | `fgets(buf, sizeof buf, stdin)` + strip newline |
| `strcpy/strcat` | `snprintf(dst, sizeof dst, "%s", src)`; check return for truncation |
| `sprintf` | `snprintf` with explicit size |
| `scanf("%s")` | `scanf("%255s")` matching buffer, or `fgets` + parse |
| `printf(user_input)` | `printf("%s", user_input)` |
| `malloc(n * sizeof(T))` unchecked | `calloc(n, sizeof(T))` (overflow-checked) + NULL check |
| `free(p); use(p)` | `free(p); p = NULL;` and single-owner discipline |
| `alloca(user_size)` | Heap allocation with validated size cap |

## C++
- `std::string`, `std::vector`, `std::array`, `std::span` over raw buffers
- `std::unique_ptr`/`shared_ptr` over `new`/`delete`; `make_unique`
- `.at()` or explicit bounds checks on untrusted indices
- RAII for every resource; rule of zero/five

## Rust
- Every `unsafe` block gets a `// SAFETY:` comment stating the invariant
  and why it holds at that call site.
- `transmute` → `From`/`TryFrom`, `to_ne_bytes`/`from_ne_bytes`,
  `bytemuck`/`zerocopy` for byte casting.
- Raw pointers → references/slices with lifetimes wherever possible;
  if FFI, validate null/length/alignment at the boundary.
- `get_unchecked`/`unwrap_unchecked` → checked versions unless a
  benchmark proves the need and the precondition is locally provable.
- Run Miri (`cargo miri test`) over unsafe-heavy modules; fuzz parsers
  with `cargo-fuzz`.

## Verification toolbox
- C/C++: `-fsanitize=address,undefined` in CI, libFuzzer targets for
  parsers, clang-tidy `bugprone-*`/`cert-*` checks.
- Rust: `cargo clippy` (incl. `undocumented_unsafe_blocks`), Miri,
  `cargo-fuzz`, `cargo-geiger` to inventory unsafe in dependencies.
