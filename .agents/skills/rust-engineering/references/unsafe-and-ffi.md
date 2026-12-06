# Unsafe Rust, FFI, Miri, and Kani Auditing

Use this reference whenever code contains `unsafe`, raw pointers, custom allocators, or C/C++ FFI (`-sys`) bindings.

## 1. Containment and Documentation Rules

- **Isolate `unsafe` into pure leaf crates:** Keep `#![forbid(unsafe_code)]` (or workspace `unsafe_code = "forbid"`) on normal vertical slices. Place required `unsafe` memory or pointer logic into a tiny, I/O-free leaf crate (overriding to `unsafe_code = "deny"` locally) so Miri can execute it cleanly without unsupported OS syscalls.
- **One unsafe operation per block:** Keep `clippy::multiple_unsafe_ops_per_block` active so every individual operation has an explicit invariant justification.
- **Mandatory `// SAFETY:` comments:** Every `unsafe` block must explain why every precondition of the called unsafe operation holds at that exact point in the program (not just restating what the code does).
- **Complete `# Safety` contracts on `unsafe fn`:** Document every invariant the caller must uphold (alignment, validity, aliasing, lifetime, thread-safety, drop order) so any caller following the docs cannot trigger UB.

## 2. Modern Pointer and Layout Hygiene (Rust 1.96-1.100.1)

- Use `Layout::for_value_raw`, `mem::size_of_val_raw`, `mem::align_of_val_raw`, and `Vec::into_parts`/`Vec::from_parts` (`NonNull<T>`, Rust 1.99+) for raw-pointer layout queries and vector decomposition, and use stabilized `extern "C"` variadic definitions (Rust 1.99+) or `extern "custom"` (Rust 1.100+) when exporting C variadic or custom-ABI APIs.
- Never round-trip un-leak pointers created with `Box::leak` back into `Box::from_raw`; use `Box::into_non_null` or `Box::into_raw` when ownership will later be reclaimed.
- Moving a dropped `ManuallyDrop<Box<T>>` is guaranteed safe (Rust 1.98+), `core::mem::DropGuard` with `DropGuard::dismiss(guard)` (Rust 1.100+) should replace ad-hoc rollback drop structs, and `core::mem::conjure_zst` (Rust 1.100+) should be used instead of `transmute_copy`/`zeroed` for inhabited ZSTs.
- Use Edition 2024 `unsafe extern` blocks and `#[unsafe(no_mangle)]` / `#[unsafe(link_section = ...)]` attributes, and heed Rust 1.100 layout/drop safety lints (`aligned_fields_in_packed` deny-by-default for `repr(C, align)` inside `repr(C, packed)`, `repeated_reprs`, and `drop_in_place` diagnostics in `dropping_copy_types`/`dropping_references`/`undropped_manually_drops`).

## 3. Dual-Pass Unsafe Audit Protocol

When auditing `unsafe` or FFI code, do not stop at the first defect. Explicitly verify all three objectives:

1. **Safe-Wrapper Soundness (UB):** Attempt to trigger UB using only safe public APIs via adversarial inputs, aliasing arguments, zero-sized types (ZSTs), integer overflow, multi-threaded races, or panicking user implementations of `Drop`, `Clone`, `Deref`, `Hash`, or `Ord`.
2. **Unsafe Contract Completeness:** Audit every `pub unsafe fn` to verify whether a caller who satisfies every documented `# Safety` requirement can still trigger UB.
3. **Mandatory Evidence Gate:** Confirm every suspected UB finding with a minimal reproducer running under Miri or sanitizers (ASan, UBSan, TSan, BorrowSanitizer) before classifying it as confirmed.

## 4. Miri and Kani Verification

- **Miri (dynamic UB interpreter):**
  - Run both Stacked Borrows and Tree Borrows:
    `cargo +nightly miri nextest run -p <unsafe-crate>`
    `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p <unsafe-crate>`
  - Because Miri only inspects executed paths, write deterministic unit tests covering every branch, boundary condition, drop path, and unwind/panic path inside the `unsafe` module.
  - Cross-endianness checks can run directly under Miri (for example, `--target mips64-unknown-linux-gnuabi64`) without installing extra toolchains.
  - Operational caveat: `cargo miri nextest run` isolates each test in its own process (3-4x faster in parallel, though `-j1` or massive suites add per-process overhead, and isolation cannot detect cross-test data races on shared global statics). Run `cargo miri test` when testing global state.
- **Kani (bounded model checking for critical kernels):**
  - Use Kani (`#[kani::proof]`) for high-stakes parsers, checked arithmetic, or unsafe data-structure invariants to prove panic-freedom and postconditions across all valid inputs.
  - Respect Kani's boundaries: sequential execution only (no threads or async), no mutual recursion, bounded unwinding for loops and user-guaranteed termination for recursion, and audit every `kani::assume` to ensure proofs are not vacuous.
