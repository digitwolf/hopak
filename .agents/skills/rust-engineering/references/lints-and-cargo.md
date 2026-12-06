# Workspace Lints, Lifecycle Hooks, and Tooling Setup

Use this reference when configuring `Cargo.toml`, `clippy.toml`, `.cargo/config.toml`, lifecycle hooks, or LSP/MCP servers.

## 1. Root `Cargo.toml` Workspace Lints Template

Every member crate must include `[lints] workspace = true` in its `Cargo.toml` for workspace lints to take effect. Enforce inheritance in CI using nightly `missing_lints_inheritance` or `cargo-workspace-lints` on stable.

```toml
[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
edition = "2024"
rust-version = "1.100.1"              # Prefer 1.100.1+ over 1.100.0 (fixes Iterator inference regression)

[workspace.lints.rust]
unsafe_code = "forbid"                # Override to "deny" ONLY in isolated unsafe leaf crates
unsafe_op_in_unsafe_fn = "deny"
missing_debug_implementations = "warn"
redundant_imports = "warn"
redundant_lifetimes = "warn"
trivial_numeric_casts = "warn"
unused_lifetimes = "warn"

[workspace.lints.cargo]
unused_dependencies = "warn"          # Native in Rust 1.100+ (warn by default for non-dev deps; set "deny" in strict CI)

[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
pedantic = { level = "warn", priority = -1 }
perf = { level = "deny", priority = -1 }

# High-noise pedantic exceptions
missing_errors_doc = "allow"
missing_panics_doc = "allow"
must_use_candidate = "allow"

# Anti-cheating agent guardrails
allow_attributes = "warn"
allow_attributes_without_reason = "warn"

# Panic, silent-failure, error-size, and logging guards
unwrap_used = "deny"
expect_used = "warn"
unwrap_in_result = "warn"
panic_in_result_fn = "warn"
indexing_slicing = "warn"
string_slice = "warn"
panic = "warn"
todo = "warn"
dbg_macro = "warn"
print_stdout = "warn"
print_stderr = "warn"
let_underscore_future = "deny"
let_underscore_must_use = "deny"
unused_result_ok = "warn"
map_err_ignore = "warn"
assertions_on_result_states = "warn"
result_large_err = "warn"

# Borrow-checker shortcut and async hygiene guards
redundant_clone = "deny"
clone_on_ref_ptr = "deny"
needless_collect = "deny"
large_enum_variant = "deny"
unused_async = "deny"
await_holding_lock = "deny"
await_holding_refcell_ref = "deny"
await_holding_invalid_type = "deny"
large_futures = "warn"

# Unsafe and numeric guards
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "warn"
unnecessary_safety_comment = "warn"
unnecessary_safety_doc = "warn"
cast_possible_truncation = "warn"
cast_sign_loss = "warn"
```

## 2. Companion `clippy.toml`, `.cargo/config.toml`, and `rust-toolchain.toml`

```toml
# clippy.toml (workspace root)
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
allow-indexing-slicing-in-tests = true
allow-dbg-in-tests = true
allow-print-in-tests = true

await-holding-invalid-types = [
  "tracing::span::Entered",
  "tracing::span::EnteredSpan",
]

disallowed-methods = [
  { path = "std::option::Option::map_or", reason = "prefer `map(..).unwrap_or(..)` for legibility" },
]

disallowed-macros = [
  { path = "std::println", reason = "use structured tracing events in production code", replacement = "tracing::info" },
]
```

Known Clippy caveats to handle cleanly without weakening workspace lints:

- **Clippy Issue #13981:** `allow-*-in-tests` may still miss helper files under `crates/*/tests/` in workspace members. Use a narrow file-level `#![expect(..., reason = "workspace member integration test")]` there.
- **Clippy Issue #14145:** `unwrap_err` edge cases under `allow-unwrap-in-tests` may require a targeted `#[expect(clippy::unwrap_used, reason = "test assertion")]`.
- **Clippy Issue #15885:** `clippy::unused_async` can fire falsely when the sole `.await` sits behind a non-default `#[cfg(feature = "...")]`.
- **Pinned CI toolchains:** Always pin `rust-toolchain.toml` (for example `1.100.1`, avoiding `1.100.0` due to its `Iterator` inference regression) when denying warnings (`-D warnings`, `CARGO_BUILD_WARNINGS=deny`, or `[build] warnings = "deny"` with `--keep-going`) so newly added Clippy lints do not break unrelated PRs.

```toml
# .cargo/config.toml
[build]
# warnings = "deny"  # Enable in CI or set CARGO_BUILD_WARNINGS=deny (Rust 1.97+; avoids cache invalidation from RUSTFLAGS=-Dwarnings)

[registry]
global-min-publish-age = "3 days"
```

Note: `global-min-publish-age` (Rust 1.100+) does not hold back versions lacking registry `pubtime` timestamps and is ignored by `cargo install` (note that `cargo install` defaults to `--locked` in Rust 1.100+). Override urgently with `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update <crate> --precise <version>`.

```toml
# rust-toolchain.toml
[toolchain]
channel = "1.100.1"
components = ["rustfmt", "clippy", "rust-analyzer", "rust-src"]
```

## 3. Deterministic Lifecycle Hooks (Antigravity, Claude Code, and Gemini CLI)

Move formatting and compaction reminders out of prompts into deterministic lifecycle hooks using the bundled scripts in `scripts/`: `scripts/agy-post-edit-rust.sh` and `scripts/agy-session-start.sh` for Antigravity, `scripts/post-edit-rust.sh` for Claude Code, and `scripts/gemini-post-edit-rust.sh` for Gemini CLI.

## 4. Live `rust-analyzer` LSP and Feature-Aware Docs MCP Wiring

- **Install toolchain component:** `rustup component add rust-analyzer`
- **Claude Code native LSP plugin:** `/plugin install rust-analyzer-lsp@claude-plugins-official`
- **Cross-agent MCP servers:** `cargo install r3bl-rust-analyzer-mcp-server rust-docs-mcp` (note: `rust-docs-mcp` requires a nightly toolchain matching its `rustdoc-types` JSON format; verify with `rust-docs-mcp doctor`).
