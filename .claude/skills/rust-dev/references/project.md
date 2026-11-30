# Project facts: crates, status, environment

The toolchain, gate, clippy and Cargo facts here were checked on this machine on 2026-11-27, when the workspace
was scaffolded and this skill was written; the std panics are std's documented behaviour. All of it goes stale:
when a fact changes because of your work (a crate created, a tool installed, a dependency added), update it in
the same change.

## Contents
- Crate map and status
- Where the design says what
- Panics that no lint can see
- Toolchain and tools
- The gate and its scripts
- Clippy and MSRV facts
- Cargo, as of 1.100
- Cross-compilation
- Working alongside other agents
- Repository rules

## Crate map and status

| Ring | Package | Holds (DESIGN.md section 12.1) | Status |
|---|---|---|---|
| 0 | `wgmesh-proto` | shared types, address plan, prost messages, codecs, the validated model of the signed objects | implemented; links `prost`, `sha2`, `thiserror`, `zeroize`; builds with `prost-build` |
| 0 | `wgmesh-trust` | keys, `Signed<T>` and `Verified<T>`, derivations, sealed files, `TrustState` with the roster, record, enrolment, spoke and freshness rules | implemented; adds `ed25519-dalek`, `x25519-dalek`, `hkdf`, `argon2`, `chacha20poly1305` |
| 0 | `wgmesh-policy` | parse, compile, policy tests, reachability diff | implemented; adds `toml` (features `parse` and `std`, no serde) |
| 1 | `wgmesh-core` | sans-IO: backend trait and types, netmap and differ, path manager, control client, DNS codec | first part: backend contract, netmap, differ, candidate sanitiser. No path manager, control client or DNS codec yet |
| 2 | `wgmesh-kernel` | kernel backend over netlink; Linux only | implemented: `KernelBackend` on its own generic netlink socket, the link over `rtnetlink`, the device MTU from `DeviceSpec`; namespace tests in `tests/netns.rs`, run by `tests/run-netns.sh` inside `unshare -Urn` (C1 to C5, not part of the gate) |
| 2 | `wgmesh-host` | Linux links, routes, sysctls, nft text and pin elements, resolvectl, link monitor | M1 part: `HostState::from_netmap`, `LinuxHost::apply` (links up, addresses, routes under protocol 87, table `inet wgmesh` through `nft -f -`), the doctor's checks and the values of `setup --ufw --nm`; namespace tests by `netns-test.sh`. No sysctl writes, pins, DNS or link monitor yet |
| 2 | `wgmesh-engine` | userspace node: GotaTun backend, transports, nesting, pins, filter, smoltcp | not created |
| 3 | `wgmesh-coord` | coordinator: store, admin and agent sockets, distribution; its daemon is the bin target `wgmesh-coord` | M1 part: SQLite store, both sockets, `Update` pushes, `init`, unit file. No control stream or listener hand-over (M2), no `backup` or `restore` (M5); adds `rusqlite`, `tokio`, `tracing`, `tracing-subscriber` |
| 3 | `wgmesh-ffi` | static library with the C ABI | not created |
| 3 | `wgmesh-sim` | deterministic simulator | not created |
| 3 | `wgmeshd` under `bin/` | the agent: driver, cache, spoke keys, local socket, coordinator stream; library and bin target, unit file in `systemd/` | M1: the hub with stock spokes; adds `clap`, `getrandom`, `serde_json`; a fuzz package `fuzz/` (`cache`); the example `stock-phone` stands in for the stock app in `tests/m1-netns.sh` |
| 3 | `wgmesh` under `bin/` | the command line: `admin init`, `spoke add \| renew \| rm \| ls`, `revoke`, `status`, `doctor`, `setup` | M1; adds `anyhow`, `qrcode`, `rustix` (termios only); its admin-sequence tests run a real agent and coordinator without root |

- All four test with `proptest`. `wgmesh-proto`, `wgmesh-trust` and `wgmesh-policy` each have a `fuzz/` package
  outside the workspace, and so does `bin/wgmeshd` (ten targets, type-checked on stable, never run: ISSUES #4).
  The gate passes on the workspace.
- `tests/m1-netns.sh` runs milestone 1's exit criteria 1 to 4 end to end inside `unshare -Urn` (an unprivileged
  user and network namespace, a nested one for the stock phone): coordinator, agent, `admin init`, `spoke add`,
  a kernel WireGuard phone, `kill -9`, a restart from the cache, `spoke rm` and a forged row. It is not part of
  the gate. `ios/` and the namespace rig `tests/netns` of section 14 do not exist yet. Parts are created when a
  milestone needs them, not before (`CLAUDE.md`).
- The coordinator's binary is a bin target of `crates/wgmesh-coord`, not a second package (DESIGN.md section 12.1).
- A dependency that points outward is a design error. Move the shared type inward or invert with a port owned by
  the inner crate; `scripts/check-layers.py` checks the rule and references/architecture.md explains it.

## Where the design says what

- Trust boundaries 2.2; keys 3.1; signed objects and the roster and record rules 3.2; join token 3.3 and 3.4.
- Control transport and framing 4.2; sync 4.3; the agent's cache 4.4; the coordinator's store 4.5; admin 4.6.
- Backend contract and `WgBackend` 5.2; the engine's packet flow 5.5.
- Candidates and sanitisation 6.2; in-band messages 6.3; pins 6.4; the path state machine and its timers 6.6;
  network change, sleep and wake 6.8.
- Addresses 7.1; policy compilation 8.2; enforcement 8.3; stock spokes 9.
- Linux agent, units and privileges 11.1; iOS app, extension and C ABI 11.2.
- Workspace 12.1; core interfaces and driver rules 12.2; dependencies and licences 12.3; threads, errors,
  logging 12.4. Wire formats 13. Test plan 14. Spikes 16.1 and milestones 16.2. Decision log 18.
- Background on the crates: `research/02-rust-dataplane.md` (kernel and userspace WireGuard from Rust),
  `research/04-control-plane-security.md` §7 (a coordinator in Rust), `research/05-platforms-os-integration.md`
  §6 (sharing one core across platforms).
- A point tagged `[assumption: Sn]` is unverified until spike Sn has run. Do not build on it as a fact.

## Panics that no lint can see

Release builds abort on panic, and the lint wall only covers our own code. Audit for these whenever the code
touches their area.
- **std:**
  - `Instant + Duration` and `SystemTime + Duration` panic on overflow, so use `checked_add`.
  - `Duration::from_secs_f64` panics on negative, NaN or overflowing input, so use `try_from_secs_f64`.
  - `Vec::with_capacity(n)` with an untrusted `n` can abort on allocation, so cap `n`.
  - `copy_from_slice` panics when the lengths differ, and `split_at` when the index is past the end; check the
    length first, or use `split_at_checked` and `split_first_chunk`.
  - `&s[a..b]` panics off a char boundary. Division by a number from the wire panics on zero.
  - `RefCell` double borrows panic.
  - Integer overflow panics in `dev` builds (`overflow-checks = true`) and wraps silently in release; on wire
    numbers neither is acceptable, so use `checked_*`.
- **Tokio** (concurrency.md §8): `block_on` or `blocking_*` on a runtime thread, `spawn` or a timer outside a
  runtime, `block_in_place` on a current-thread runtime, paused time on a multi-thread runtime, and a `select!`
  whose branches are all disabled with no `else`.
- **Dependencies:** when you add one that parses untrusted bytes or sits on the packet path (smoltcp, gotatun,
  the netlink crates), look for indexing, `assert!` and allocation sized from a length it read, validate the
  input before the crate sees it where you can, and record what you found. The audits of prost 0.14, toml 1.2
  and the cryptographic crates (ed25519-dalek, x25519-dalek, hkdf, argon2, chacha20poly1305), read on
  2026-11-27, are the dated notes under ISSUES #5. The points that shape code: prost builds a nested message
  that runs past its parent before it reports the overrun, and a repeated field can cost 40 to 68 times its
  wire size in memory, so counts are taken on the encoded form and payloads are decoded only after their
  signature is verified; `VerifyingKey::from_bytes` accepts non-canonical point encodings, so `wgmesh-trust`
  re-encodes and compares; toml's error keeps a copy of the whole input, so `wgmesh-policy` drops it.

## Toolchain and tools

- `rust-toolchain.toml` is `channel = "stable"` with rustfmt, clippy and rust-analyzer. Stable is rustc 1.100.1
  (2026-11-25) with cargo 1.100.1, clippy 0.1.100, rustfmt 1.11.0 and rust-analyzer 1.100.1. A new stable reaches
  the gate as soon as rustup updates. A cargo command here can make rustup fetch a newer stable or a missing
  component, which changes the toolchain for the user's other projects too: mention it if you see it happen.
- The `1.95` toolchain (rustc 1.95.0) is installed with the minimal profile for `gate.sh --msrv`. It can build and
  nothing else: no clippy, no rustfmt.
- Workspace: `rust-version = "1.95"`, edition 2024, resolver 3. `rustfmt.toml`: `max_width = 110`. The root
  `clippy.toml` holds only `doc-valid-idents` (WireGuard, GotaTun). Each of the four sans-IO crates has a
  `clippy.toml` of its own, which replaces the root file for that crate: it repeats `doc-valid-idents` and adds
  the `disallowed-methods` and `disallowed-types` lists that enforce the sans-IO rule (architecture.md §3). A
  product name added to one list is added to all five; the ring check fails otherwise.
- Installed: cargo-deny 0.22.2; `protoc` (libprotoc 36.1), which the build of `wgmesh-proto` runs (section 11.1); Python
  3.14 (`check-targets.py` and `check-layers.py` need 3.11 or later).
- Not installed: a nightly toolchain, Miri and cargo-fuzz (ISSUES #4); cargo-nextest (the gate uses `cargo test`);
  cbindgen; any profiler (`perf`, `samply`); `tcpdump` and `iperf3`, which the namespace rig needs (section 14).
- Do not install any of them yourself. Toolchains and Cargo tools are per user, not per project, so say what you
  need and why.
- `cargo` and `rustup` were on `PATH` in the shell this was checked from, and the gate adds Cargo's bin directory
  to `PATH` itself.
- The `LSP` tool (rust-analyzer) gives hover, definition, references and call hierarchy. It has not been exercised
  against this workspace yet, and it discovers a Cargo workspace only when it starts.
- The post-edit hook of the `rust-dev` agent was tested by piping hook payloads into `lint-edit.py`, not through a
  live hook.
- There is no CI. Section 14 plans hosted CI for unit, property and simulator tests, fuzz smoke runs, cargo-deny and
  the heap gate. Whoever builds it must treat a SKIP line of the gate as a failure or install the tools.
- Other agents' uncommitted edits share the tree, so review your own change with `git diff -- <your files>`, not
  the whole diff.

## The gate and its scripts

`.claude/skills/rust-dev/scripts/gate.sh` gates the repository it lives in and works from any directory.

| Step | Command | Scope |
|---|---|---|
| declared targets have sources | `python3 check-targets.py` | whole workspace, always |
| crate rings, and the sans-IO crates' `clippy.toml` | `python3 check-layers.py` | whole workspace, always |
| rustfmt | `cargo fmt … -- --check` | the named crates, or all |
| clippy | `cargo clippy … --all-targets -- -D warnings` | the named crates, or all |
| tests | `cargo test … --lib --bins --tests` | the named crates, or all |
| doctests | `cargo test … --doc` | the named crates, or all |
| rustdoc | `cargo doc … --no-deps` with `RUSTDOCFLAGS="-D warnings"` | the named crates, or all |
| cargo-deny | `cargo deny check` | whole workspace, always |
| MSRV, with `--msrv` | `cargo +1.95 check … --all-targets`, the version read from `rust-version` | the named crates, or all |
| Miri, with `--miri` | `cargo +nightly miri test -p <crate>` per crate, tree borrows and strict provenance | the named crates; with none, every crate that does not forbid unsafe code |

- No crate names, or `--workspace`, means every crate. With `--workspace`, crate names only choose the Miri
  targets. `-h` prints the usage.
- Output is one PASS, FAIL or SKIP line per step. A FAIL is followed by the step's output, or by its first errors
  and last 20 lines when that is long. The last line counts what passed, failed and was skipped.
- Exit status: 0 when no step failed, 1 when one did, 2 for an unknown flag or a crate name that is not a
  workspace member. **A SKIP does not change the exit status and is not a pass.**
- SKIP cases: cargo-deny not installed; the `rust-version` toolchain not installed; nightly or its Miri component
  not installed; `--miri` when every crate forbids unsafe code; doctests when only binary packages were chosen.
  Each line carries its reason and, for a missing tool, the install command. rustfmt and clippy cannot be skipped.
- Today: `gate.sh --workspace --msrv` prints nine PASS lines. Adding `--miri` adds
  `SKIP  miri (every workspace crate forbids unsafe code: nothing to run)`.
- The gate never installs anything, does not pass `--locked`, and does not run `lint-edit.py`. Its cargo-deny step
  fetches the advisory database, so it needs the network; its behaviour offline has not been tested.
- `check-targets.py [WORKSPACE_DIR]` and `check-layers.py [WORKSPACE_DIR]` can be run alone; both default to this
  repository. architecture.md §2 lists what the ring check rejects.
- `lint-edit.py FILE...` prints every finding and exits 1 only if one is at error level, meaning the gate would
  reject it. A note is a project convention, and most notes have no lint behind them. As the agent's hook it
  reads the edit from standard input, checks only the new text, and exits 2 on any finding. It is a set of
  regular expressions, not a compiler: it flags a constant index into a fixed-size array, which clippy accepts,
  and it accepts a `// SAFETY:` comment up to three lines above the block. When it and the gate disagree, the
  gate is right.
- The notes are the only automatic check of some rules. Nothing in the gate sees a derived `Debug` on a secret,
  a bare `[u8; 32]` in a signature, a decode before a verify, or an unbounded queue. Those rest on the notes
  and on review. The sans-IO rule is different: the gate's clippy step rejects std's clocks, sockets, files and
  threads in the four inner crates through their `clippy.toml` (architecture.md §3).
- The gate builds with default features for the host target only. Code behind a feature that is off by default
  (`portmapper`, section 12.3) or behind another target's `cfg` is not compiled by it: run the extra
  `cargo clippy` with that feature yourself and report it.
- A file's crate is read from its path (`crates/<name>/` or `bin/<name>/`), so the sans-IO, unsafe and
  crate-doc checks apply only to files in the workspace layout.

A new stable can fail the gate in code nobody touched, through new lints and deprecations under `-D warnings`.
Nothing fails today. idioms.md §9 lists the kinds seen on 1.100.1. When it happens, fix the failures in files your
task touches, quote the rest in your report, and carry on.

## Clippy and MSRV facts

Checked on 1.100.1 with this workspace's lint wall:
- `indexing_slicing` rejects `buf[0]`, `arr[n]` and `&buf[1..]`. It accepts a constant index into a fixed-size
  array. `&buf[..]` fails `redundant_slicing` instead.
- `assert_is_empty` rejects `assert!(v.is_empty())` and `assert!(!v.is_empty())` for `Vec`, slices and `String`,
  and accepts them for `HashMap`, `BTreeMap` and `VecDeque`, and with a message.
- `print_stdout` fires in unit tests and integration tests, not in `build.rs`. A binary passes with
  `#![expect(clippy::print_stdout, reason = "…")]` at its crate root.
- `unwrap_used` and `indexing_slicing` do fire in `build.rs`, so a build script returns a `Result` from `main`.
- `missing_docs` wants a crate doc on every crate root, not only `lib.rs`: a file in `tests/`, `benches/`,
  `examples/` or `src/bin`, a `main.rs` or a `build.rs` without a leading `//!` line fails with "missing
  documentation for the crate". `unreachable_pub` rejects `pub` items in `tests/common/mod.rs`; use `pub(crate)`.
- Pedantic is on. Seen so far: `doc_markdown` (hence `clippy.toml`), `many_single_char_names`,
  `cast_possible_truncation`, `items_after_test_module`, `unused_async_trait_impl`, `manual_assert_eq` and
  `manual_assert` (an `if` whose body is only a `panic!`, in tests too); and from the default set
  `type_complexity`, for a nested tuple in a `Result<Option<…>>`.
- Compiles on 1.100.1 and fails on 1.95: `assert_matches!`, `#[std::derive]`, the `!` type outside `-> !`, and the
  std APIs in the second table of idioms.md §1. Clippy reports only the std APIs; the `--msrv` step catches all.
- `fetch_update` on atomics is deprecated on 1.100.1; `try_update` and `update` exist on 1.95.
- A `Backtrace` field in a thiserror 2.0.21 enum fails on stable with E0658.

## Cargo, as of 1.100

- **Manifest warnings.** `cargo::unused_workspace_dependencies` and `cargo::unused_dependencies` warn by default.
  Today every cargo command on stable prints one `unused workspace dependency` warning, for `wgmesh-core`, until
  a member inherits the entry. It does not fail the gate
  and the entry stays. A dependency listed in a crate and not used in its code draws `unused dependency`, so
  declare a dependency in the change that uses it. Cargo 1.95 prints neither.
- **Member patterns.** A `members` pattern that matches nothing is an error; `"bin/*"` joined `members` with
  `bin/wgmeshd` and `bin/wgmesh`.
- **Targets without files.** A `[[test]]`, `[[bench]]` or `[[example]]` entry with no `path` and no file makes
  every build command fail for the whole workspace, even `cargo check -p <another crate>`. A `[[bin]]` with no
  file makes `cargo metadata` fail too. `check-targets.py` catches both, and an entry whose explicit `path` is
  missing. A manifest target entry lands in the same change as its file.
- **Lockfile.** `Cargo.lock` is version 4, is read by Cargo 1.95, and belongs in git. The gate does not pass
  `--locked`, so a new dependency updates it. A manifest edit that you revert leaves its trace in the lockfile
  until the next cargo run rewrites it: check `git status` and `git diff Cargo.lock` before handing back. Package
  builds use `--locked` (section 11.1).
- **Feature unification.** Under `--all-targets` Cargo builds a library with its dev-dependencies' features, so
  code that needs a dev-only feature (tokio's `test-util`) compiles there and fails in a plain build.
- **Internal crates** are named in `[workspace.dependencies]` with a path and a version; the version is what lets
  cargo-deny's `wildcards = "deny"` pass. A member adds `wgmesh-proto.workspace = true` when its code needs it.
- **cargo-deny** (`deny.toml`): the allow-list is MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Zlib,
  Unicode-3.0 and NCSA, with MPL-2.0 as a per-crate exception for `gotatun` and `cbindgen`. Unknown registries and
  git sources are denied, yanked crates are denied, duplicate versions warn. A crate available only under another
  licence fails; allowing one is a design change with a decision-log row. An ignored advisory names its reason,
  an expiry date and its `ISSUES.md` item. The dependency set of the four inner crates passes; cargo-deny warns
  about two crates duplicated under build scripts and proc-macros (`hashbrown`, `syn`), which the lockfile cannot
  unify, and about licences and exceptions no dependency uses yet. The trees of gotatun, tokio, rusqlite and
  the netlink crates have not been through it.
- `cargo +1.95 check` shares `target/` with stable without trouble.

## Cross-compilation

Nothing has been cross-built. `rustup target list --installed` shows only the host target, so no iOS target is
installed for the current toolchain. The iOS build recipe is in section 11.2 and is unproven until spike S4.
`wgmesh-kernel` and `wgmesh-host` are Linux-only, and the crates built for Apple targets (`wgmesh-engine`,
`wgmesh-ffi`) must never depend on them or on the netlink crates; `check-layers.py` enforces that.

## Working alongside other agents

- Several agents may build and edit the workspace at once. Cargo serialises on the target-dir lock ("Blocking
  waiting for file lock"), which is normal, so wait for it.
- Declare manifest targets and create their files in the same change.
- Keep changes inside the crates your task names. For anything shared (`wgmesh-proto`, the root `Cargo.toml`,
  `Cargo.lock`, `deny.toml`, `clippy.toml`, the `RING` table), make the smallest change that works and say so in
  the report, because it rebuilds or re-gates everyone.
- Do not "fix" compile errors in files another agent is editing. Report them.
- Do not commit. The main session reviews and commits.

## Repository rules

- `DESIGN.md` is the source of truth. A decision that changes is changed there, with a row in its decision log
  (section 18). Open cross-crate problems go in `ISSUES.md`, in the form that file describes. No TODO comments.
- No personal data anywhere in the repository: no real names, e-mail addresses, hostnames, public IP addresses,
  device identifiers or home-directory paths. Example addresses come from 192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24 and 2001:db8::/32.
- Never commit keys, PSKs or join tokens.
- Never use `sudo`, never run `interim-star/*.sh`, and never change this machine's network or firewall
  configuration.
- No GPL, LGPL or AGPL code, and MPL-2.0 for `gotatun` and `cbindgen` only.
