---
name: rust-engineering
description: Write, refactor, review, and audit production Rust code (Edition 2024, Rust 1.100.1+) optimized for AI coding agents and human reviewers. Use when creating or editing .rs files, Cargo.toml, or clippy.toml; designing vertical slices, types, or error handling; adding tracing logs or metrics; writing async Tokio code; fixing borrow-checker or lifetime issues; auditing unsafe or FFI code; or running clippy, nextest, Miri, cargo-mutants, and cargo-deny.
license: MIT
compatibility: Requires Rust toolchain (Edition 2024 / rustc 1.85+, optimized for 1.100.1+), clippy, and rustfmt. Optional tools include rust-analyzer LSP/MCP, rust-docs-mcp, cargo-nextest, cargo-mutants, cargo-deny, miri, and kani.
metadata:
  standard: agentskills-v1
  rust-baseline: "1.100.1"
  edition: "2024"
---

# Rust Engineering

A modular, machine-first engineering workflow for writing, reviewing, and auditing production Rust (Edition 2024, Rust 1.100.1+). It shifts enforceable guardrails into the compiler, hooks, and verification tools while focusing agent reasoning on architecture, ownership, observability, concurrency, and soundness.

## When to Use

- Creating, editing, or refactoring any Rust crate, module, or `Cargo.toml` workspace
- Resolving borrow-checker, lifetime, or trait-bound errors without reflexive `.clone()` shortcuts
- Designing public APIs, Newtypes, state machines, error types, `tracing` instrumentation, or `metrics`
- Writing or reviewing async Tokio services, tasks, locks, or `tokio::select!` loops
- Auditing `unsafe` blocks, raw pointers, or FFI bindings with Miri or Kani
- Reviewing Rust PRs or building verification suites with `nextest`, `proptest`, `insta`, and `cargo-mutants`

## 1. Non-Negotiable Invariants (Apply Across Every Edit)

1. **Machine First, Every Edit:** Run formatting, Clippy, and tests before finishing any task or starting a code review. Anything Clippy catches is a build failure, not a review comment. If a check cannot run (offline environment or missing Miri/nightly), state the skipped check explicitly.
2. **Never Silently Suppress Lints:** Never add bare `#[allow(...)]`. When a suppression is genuinely required, use `#[expect(lint, reason = "...")]` so stale suppressions fail CI automatically. Use `#[allow(..., reason = "...")]` only inside macros or `cfg`-gated paths where `#[expect]` cannot be satisfied in all configurations.
3. **Verify Types and APIs Instead of Guessing:** When `rust-analyzer` (LSP/MCP) or `rust-docs-mcp` is available, query hover types, definitions, references, diagnostics, and pinned crate docs (`search_items_preview`) before writing code against unfamiliar traits or feature-gated APIs.
4. **No Production Panics on External Input; Panic on Broken Invariants:** Never use `.unwrap()`, `.expect()`, or unchecked indexing (`slice[i]`, `&s[a..b]`) on untrusted input in production code; return `Result` or `Option`. Conversely, detected internal programming bugs should panic with a clear message naming the violated invariant rather than masking the bug as a recoverable `Err`.
5. **No Reflexive `.clone()`:** Treat any `.clone()` added to appease the borrow checker as a design smell. Restructure lifetimes, split struct fields, accept borrowed slices (`&str`, `&[T]`, `&Path`), or use `Cow<'_, T>` first.
6. **Document Magic Constants and `unsafe`:** Every hardcoded production magic number needs a comment stating why it was chosen and what breaks if it changes. Every `unsafe` block needs a `// SAFETY:` comment proving all preconditions (one unsafe op per block), and every `unsafe fn` needs a complete `# Safety` doc section.
7. **No Tautological Tests or Test Weakening:** Never assert a constant against its own literal, mirror implementation internals, delete assertions, relax tolerances, or add `#[ignore]` to make CI pass.
8. **Safe Telemetry and Bounded Metrics:** Never use `println!` in production code (outside CLI stdout contracts). Default to `#[instrument(skip_all, fields(...))]` so secrets and large payloads never leak, emit at least one event inside every span, never hold `.enter()` or `.entered()` across `.await`, log critical errors once at their boundary with structured fields, and never put unbounded IDs (`user_id`, `request_id`, raw URLs) into metric labels.
9. **Gatekeep Dependencies:** Never add a crate to `Cargo.toml` without explicit human approval, and check whether Rust 1.85-1.100.1 `std`/`core` already provides the feature.

## 2. Three-Phase Vertical-Slice Workflow

### Phase 1: Spec and Contract Design

1. Organize workspace crates by business capability (vertical slices) rather than technical layers, keeping domain logic synchronous (Sans-IO core) and files cohesive (150-400 lines).
2. Encode domain invariants in types first: Newtypes for IDs and validated values, `enum` state machines or typestates for transitions, and "Parse, Don't Validate" constructors at slice boundaries.
3. Write a module-level `//!` doc block stating purpose, invariants, side effects, and dependencies.
4. Write behavioral tests against the public slice contract in `tests/` (naive reference model + `proptest` invariants for core logic, `insta` snapshots for structured outputs/errors, `#[tokio::test(start_paused = true)]` for async timing).
5. When designing a new public slice contract, present the types, signatures, and failing spec tests for human approval before implementing.

### Phase 2: Implementation and Verification Loop

1. Treat approved spec tests as read-only during implementation.
2. Navigate semantically via `rust-analyzer` hover, references, and live diagnostics before invoking full Cargo builds.
3. Keep `pub` surfaces narrow (default to private or `pub(crate)`) and apply the AHA principle (do not extract shared helpers until the same domain rule repeats across 3+ slices).
4. Run the tiered verification gate after edits using `scripts/verify-rust.sh <crate-name>` (or the Cargo commands in Section 3).

### Phase 3: `unsafe` and Soundness Audit (Only When Required)

1. Isolate `unsafe` logic into a dedicated, I/O-free leaf crate (overriding workspace `unsafe_code = "forbid"` to `"deny"` in that crate only).
2. Document every `unsafe` block with `// SAFETY:` and every `unsafe fn` with `# Safety`.
3. Write branch-complete deterministic tests covering edge cases, drop paths, and panic/unwind paths, then run Miri under both Stacked Borrows and Tree Borrows.

## 3. Machine-First Verification Gate

Run checks in escalating order (prefer `scripts/verify-rust.sh <crate-name> [--mutants] [--miri] [--deny]`) and report exact pass/fail outcomes:

1. **Tier 1 (Every Edit):**
   `cargo fmt --all -- --check`
   `cargo clippy -p <crate> --all-targets --all-features -- -D warnings`
2. **Tier 2 (Behavioral + Doctests):**
   `cargo nextest run -p <crate> --all-features` (fallback: `cargo test -p <crate> --all-features`)
   `cargo test -p <crate> --doc --all-features` (mandatory when using `nextest`, which skips doctests)
3. **Tier 3 (Non-Trivial Logic / Async Diffs):**
   Save `git diff HEAD > /tmp/pr.diff` and run:
   `cargo mutants --package <crate> --in-diff /tmp/pr.diff --test-tool nextest --cap-lints=true`
4. **Tier 4 (Any `unsafe`, FFI, or `Cargo.toml` Change):**
   `cargo +nightly miri nextest run -p <crate>` (or `cargo +nightly miri test -p <crate>` when testing cross-test shared state), `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p <crate>`, and `cargo deny check`.

## 4. Modern Rust Idioms (Edition 2024 and Rust 1.85-1.100.1)

Prefer stabilized language and standard-library features over legacy patterns and micro-crates when MSRV permits:

- **Edition 2024 Baseline:** Default new crates to `edition = "2024"` and virtual workspaces to `resolver = "3"`. Use `unsafe extern` blocks, `#[unsafe(...)]` attributes, and `+ use<..>` for precise `impl Trait` lifetime capture. Pin `1.100.1` (not `1.100.0`, which had an `Iterator` type-inference regression fixed in `1.100.1`).
- **Control Flow and `cfg`:** Flatten nested conditionals with `let` chains (1.88) and `if let` match guards (1.95; note guards do not count toward match exhaustiveness). Replace `cfg-if` with `std::cfg_select!` (1.95) and use `cfg(true)` / `cfg(false)` (1.88).
- **Stdlib Over Micro-Crates:** Use `<int>::format_into(&mut NumBuffer)` (1.98) instead of `itoa` on hot paths; `assert_matches!` and `core::range::*` (1.96); `core::mem::DropGuard` with `DropGuard::dismiss(guard)` (1.100) instead of `scopeguard`; `!` directly (1.100; `Infallible` is an alias); `std::alloc::Allocator` with `Vec::new_in`/`Box::new_in` (1.100); `std::sync::OnceLock`/`LazyLock` instead of `once_cell`/`lazy_static`; and `algebraic_*` float methods (1.98) only where reassociation is acceptable.
- **Unsafe Pointer and FFI Hygiene:** Use `Layout::for_value_raw`, `mem::size_of_val_raw`, `mem::align_of_val_raw`, and `Vec::into_parts`/`Vec::from_parts` (1.99); use `core::mem::conjure_zst` (1.100) for inhabited ZSTs and `extern "custom"` (1.100) for custom calling conventions. Never round-trip un-leak pointers from `Box::leak`; use `Box::into_non_null` or `Box::into_raw`.
- **Cargo Hygiene:** Rely on native `cargo::unused_dependencies` (1.100; warn by default for unused non-dev deps), `CARGO_BUILD_WARNINGS=deny` or `[build] warnings = "deny"` with `--keep-going` (1.97; preserves caches unlike `RUSTFLAGS=-Dwarnings`) on pinned CI toolchains, `global-min-publish-age = "3 days"` in `.cargo/config.toml` (1.100), and note `cargo install` now defaults to `--locked` (1.100).

## 5. Library vs. Application Branching

Identify whether the target crate is a library or an application before writing APIs or telemetry:

| Concern | Library Crate | Application Binary |
| :--- | :--- | :--- |
| **Error Types** | Canonical structured error structs/enums (`thiserror` v2, `Error + Display + Debug`) with `From` impls; never expose `anyhow` or foreign types; keep `Err` compact (`result_large_err`). | Single unified error crate (`anyhow`) with lazy `.with_context(\|\| ...)`; do not mix multiple app error crates. |
| **Logging & Metrics** | Emit `tracing` events/spans and `metrics` facade calls (`describe_*!`) with zero hot-loop overhead; never initialize global subscribers or exporters. | Initialize `tracing` subscriber, `WorkerGuard`, OTel batch exporters (lockstep versions), and metrics recorder early in `main()`; shut down cleanly on exit. |
| **Async Runtime** | Never spin up a Tokio runtime (`Runtime::new()`, `#[tokio::main]`). Keep core logic Sans-IO. | Own the Tokio runtime in `main()`; never use deprecated `async-std`. |
| **API & Performance** | Minimal visibility; single visible path per item (no preludes or glob re-exports); additive features only (opt-in `std`, never `no-std`). | Concrete types over needless generics; consider `mimalloc` and deployment `target-cpu` in `.cargo/config.toml`. |

## 6. Reference Routing (Load Only What You Need)

Read the relevant reference file in `references/` before editing specialized areas:

| Task or Trigger | Reference File |
| :--- | :--- |
| Vertical slices, `.clone()` smells, ownership ladder, Newtypes, typestates, public API design | `references/ownership-and-api.md` |
| `thiserror`/`anyhow`, `result_large_err`, `tracing`, `#[instrument]`, OpenTelemetry, `metrics` cardinality | `references/errors-and-observability.md` |
| `async fn`, Tokio tasks, `Mutex`, `tokio::select!`, cancel safety, `JoinSet`, `turmoil` DST | `references/async-tokio.md` |
| `unsafe` blocks, raw pointers, FFI wrappers, Crustify audit protocol, Miri, Kani proofs | `references/unsafe-and-ffi.md` |
| Spec-first tests, `proptest-state-machine`, `insta`, `cargo-nextest`, `cargo-mutants`, `cargo-deny` | `references/testing-and-verification.md` |
| `[workspace.lints]`, `clippy.toml`, `.cargo/config.toml`, lifecycle hooks, LSP and MCP setup | `references/lints-and-cargo.md` |

## 7. Two-Pass PR Review and Unsafe Audit Protocol

When reviewing a Rust PR, run the Machine-First gate first, then perform two distinct passes:

1. **Spec Pass:** Verify every stated requirement, boundary condition, and error case is met without scope creep.
2. **Standards Pass:** Inspect in priority order: (a) Correctness and Soundness, (b) Error Handling and Observability, (c) API Surface and Ownership, (d) Idiom and Clarity, (e) Docs and Tests.

When auditing `unsafe` or FFI code, explicitly verify all three objectives and do not stop at the first bug:

1. **Safe-Wrapper UB:** Check whether any safe call sequence, aliasing pattern, panicking user closure (`Drop`/`Clone`/`Deref`), or concurrent access can trigger UB.
2. **Incomplete `unsafe fn` Contracts:** Check whether a caller can satisfy every documented `# Safety` clause and still trigger UB.
3. **Evidence Gate:** Confirm suspected UB with a minimal reproducer under Miri or sanitizers (ASan/UBSan/TSan/BorrowSanitizer) before reporting it as confirmed.

## Gotchas

- `cargo nextest run` does not execute doctests; always follow it with `cargo test --doc`.
- `cargo mutants --in-diff` only mutates changed production code; a diff that weakens or deletes tests runs zero mutants and exits cleanly.
- `[workspace.lints]` has zero effect on member crates unless each member's `Cargo.toml` includes `[lints] workspace = true`.
- `clippy.toml` test relaxations (`allow-unwrap-in-tests`) can still miss workspace-member `tests/` integration helpers (Clippy Issue #13981); use narrow file-level `#![expect(..., reason = "...")]` there instead of weakening workspace lints.
- Dropping a Tokio `JoinHandle` detaches the task instead of canceling it; use `JoinSet` or `CancellationToken`.
