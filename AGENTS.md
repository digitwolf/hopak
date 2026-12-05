# Repository Engineering Rules (Hopak — Rust)

> **Mandatory Skill Rule:** Every agent, subagent, and swarm worker MUST read and follow `/rust-engineering` (`.agents/skills/rust-engineering/SKILL.md`) — alongside `.claude/skills/rust-dev/SKILL.md` — for **all** Rust implementation, refactoring, debugging, review, manifest, and FFI tasks (see `.agents/rules/rust-engineering.md`).

`DESIGN.md` is the authoritative specification for Hopak; see `CLAUDE.md` and `docs/architecture.md` for workspace layout, iOS build steps, and operational runbooks.

## Architecture
- **Four-ring crate boundary (enforced by `.claude/skills/rust-dev/scripts/check-layers.py`):**
  - **Ring 0 (pure kernel):** `hopak-proto`, `hopak-trust`, `hopak-policy` (`trust` and `policy` depend on `proto` only).
  - **Ring 1 (sans-IO core):** `hopak-core` (`WgBackend` port, netmap builder, differ, `DeviceSync`).
  - **Ring 2 (adapters):** `hopak-kernel`, `hopak-host`, `hopak-quinn`, `hopak-engine`.
  - **Ring 3 (composition & binaries):** `hopak-coord`, `hopak-ffi`, `hopak-sim`, `hopakd`, `hopak`.
  - Within each crate and capability boundary, keep modules cohesive (150–400 lines) and dependencies pointing strictly inward.
- **AHA principle:** Do not extract shared helpers until the same *domain rule* is duplicated across 3+ call sites/modules. Centralize wire schemas (`hopak-proto`) and domain newtypes; allow small local glue where clearer.
- **Narrow `pub` surface:** Default items to private or `pub(crate)`. Expose ports as traits in `hopak-core` consumed via generics (`B: WgBackend`), never `Box<dyn WgBackend>`.
- **Sans-IO inner crates:** Rings 0 and 1 never open sockets or files, read clocks, spawn threads/tasks, or draw OS randomness (enforced by per-crate `clippy.toml` and `check-layers.py`). Isolate `async` I/O to outer adapters and binaries using **Tokio** (never spin up a runtime inside a library crate; never use `async-std`).

## Hard Bans
- **No unapproved dependencies:** Never add a crate to `Cargo.toml` without explicit human approval, licence verification (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `0BSD`, `Zlib`, `Unicode-3.0`, `NCSA`; `MPL-2.0` for `gotatun`/`cbindgen` only), and `cargo deny check`.
- **No production panics (`panic = "abort"`):** Never use `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, or unchecked indexing in non-test code.
- **No bare `#[allow(...)]`:** Use `#[expect(lint, reason = "...")]` on the narrowest item when a suppression is genuinely required (`#[allow(..., reason = "...")]` only where `cfg`/macro expansion prevents `#[expect]` from firing in all targets).
- **No reflexive `.clone()`:** Do not add `.clone()` to appease the borrow checker; scope borrows, split struct fields, or accept borrowed slices (`&str`, `&[T]`, `&Path`) first.
- **No test weakening:** Never delete assertions, relax tolerances, write tautological tests, or add `#[ignore]` to make CI pass (`#[cfg_attr(miri, ignore)]` is used only for foreign OS calls Miri cannot execute).
- **No production `println!`, secret leaks, or unbounded telemetry:** Secrets wipe on drop (`zeroize`) and redact `Debug` to short fingerprints. Use structured `tracing` events (`#[instrument(skip_all, fields(...))]`, never holding span guards across `.await`) and bounded metric labels.

## Tooling & Verification
- **Use LSP/MCP before grepping:** Query `rust-analyzer` (hover, definition, references, diagnostics) and `rust-docs-mcp` (when installed) instead of guessing signatures.
- **Mandatory exit gates:**
  - Per-crate loop: `./.agents/skills/rust-engineering/scripts/verify-rust.sh <crate-name>`
  - Full workspace & MSRV `1.95` gate: `.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv` (add `--miri <crate>` when touching crates with `unsafe` code).
- **Skills:** Activate both `rust-engineering` (`.agents/skills/rust-engineering/SKILL.md`) and `rust-dev` (`.claude/skills/rust-dev/SKILL.md`) when writing, refactoring, reviewing, or auditing Rust code in this repository.
