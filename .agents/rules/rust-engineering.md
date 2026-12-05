---
trigger: always_on
description: Require using the /rust-engineering skill for every Rust implementation, refactoring, review, or audit task.
---

# Mandatory `/rust-engineering` Skill for All Rust Tasks

You MUST read and follow the `rust-engineering` skill (`.agents/skills/rust-engineering/SKILL.md`) before making any Rust code, manifest, or lint changes in this repository.

## Scope
This rule applies unconditionally to every agent, subagent, and swarm worker performing any Rust task, including:
- Creating, editing, refactoring, or debugging any `.rs` file (production, tests, benchmarks, spikes, or `ios/spoke-engine`).
- Modifying `Cargo.toml`, `Cargo.lock`, `clippy.toml`, `rustfmt.toml`, `deny.toml`, or `.cargo/config.toml`.
- Designing traits, types, error handling, async Tokio code, `unsafe` blocks, or C FFI (`hopak-ffi`, `ios/spoke-engine`).
- Reviewing, auditing, or verifying Rust pull requests and commits.

## Required Workflow
1. **Load first:** Read `.agents/skills/rust-engineering/SKILL.md` (alongside `.claude/skills/rust-dev/SKILL.md` for Hopak-specific gates) and load the relevant `references/*.md` files for the task (`ownership-and-api.md`, `errors-and-observability.md`, `async-tokio.md`, `unsafe-and-ffi.md`, `testing-and-verification.md`, `lints-and-cargo.md`).
2. **Enforce standards:** Follow every hard rule in `/rust-engineering` and `AGENTS.md` (four-ring sans-IO boundaries, zero production panics, no bare `#[allow(...)]`, no reflexive `.clone()`, `zeroize` + redacted `Debug` for secrets, no unapproved dependencies, MSRV `1.95`).
3. **Verify before reporting done:** Run `./.agents/skills/rust-engineering/scripts/verify-rust.sh <crate>` during iteration and `.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv` (plus `--miri` on crates with `unsafe`/FFI and `cargo deny check`) before finishing.
4. **Delegation:** When spawning subagents or swarm workers for Rust work, explicitly instruct them in their prompt/brief to read and follow `.agents/skills/rust-engineering/SKILL.md`.
