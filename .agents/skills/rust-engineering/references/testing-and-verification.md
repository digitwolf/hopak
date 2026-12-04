# Testing, Executable Specs, and Verification

Use this reference when authoring tests, preventing tautological suites, or running mutation and supply-chain checks.

## 1. Spec-First Discipline and Anti-Tautology Rules

- **Separate spec authoring from implementation:** Define public types, signatures, and failing behavioral tests first. Treat test files as read-only while implementing production logic.
- **Forbid test weakening:** Never delete assertions, widen tolerances, mock away real behavior, or add `#[ignore]` to turn CI green.
- **Eliminate tautological tests:** Never assert a constant against its own literal or duplicate the production algorithm inside the test. Every test must assert observable behavior, invariants, or error contracts at the slice boundary.
- **Keep tests hermetic:** Test public crate contracts in `tests/` against lightweight in-memory fakes or per-test ephemeral databases (such as SQLite in-memory or isolated schemas) rather than mock-heavy internal traits or shared mutable environments.

## 2. The Executable Rust Spec Stack

Layer four native Rust primitives instead of prose BDD DSLs:

1. **Structural Spec (`rustc`):** Newtypes, Enums, and Typestates that make illegal states unrepresentable.
2. **Contract Spec (`kani` / doc-tests):** Formal proofs for critical kernels and executable `///` examples verified by `cargo test --doc`.
3. **Behavioral Model (`proptest` / `proptest-state-machine`):** For stateful systems, parsers, ledgers, or serializers, write a dead-simple naive in-memory `ReferenceStateMachine` oracle and let `proptest` drive randomized command sequences against both the naive model and the production implementation, checking `check_invariants` after every transition.
4. **Concrete Spec (`insta` snapshots + table-driven tests):** Use `insta` for structured error messages, rendered payloads, and query plans so human reviewers audit concise `.snap` diffs instead of verbose assertion boilerplate.

## 3. Execution Tools and Operational Caveats

- **`cargo-nextest` + Doctests:**
  - Use `cargo nextest run -p <crate> --all-features` for fast, per-process isolated test runs with clean failure output.
  - Always follow with `cargo test -p <crate> --doc --all-features`, because `nextest` does not run doctests.
- **Mutation Testing (`cargo-mutants`):**
  - Save the diff to a file and run diff-scoped mutation testing on non-trivial changes:
    `git diff HEAD > /tmp/pr.diff && cargo mutants --package <crate> --in-diff /tmp/pr.diff --test-tool nextest --cap-lints=true`
  - Exit codes: `0` = all viable mutants caught, `2` = missed mutants (test gap), `3` = timeout, `4` = baseline failure.
  - Caveats: `--in-diff` only mutates changed production code; a diff that only edits or weakens tests runs zero mutants and exits cleanly, and edits in one file can silently reduce coverage elsewhere. Always pass `--cap-lints=true` in warning-denied repos so viable mutants are not discarded as uncompilable.
- **Supply-Chain Hygiene (`cargo-deny`):**
  - Run `cargo deny check` whenever `Cargo.toml` or `Cargo.lock` changes to enforce license allowlists, banned crates, security advisories, and trusted registry sources.
