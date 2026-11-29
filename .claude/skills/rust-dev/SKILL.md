---
name: rust-dev
description: "Production Rust for the wgmesh workspace (crates/*: wgmesh-proto, wgmesh-trust, wgmesh-policy and wgmesh-core today; the other crates and the binaries later). Carries the project rules that override everyday Rust habits (panic = abort with a no-panic lint wall, MSRV 1.95 on edition 2024, newtypes for ids, keys and times, secrets that wipe themselves and cannot be logged, verify before decode, bounded handling of untrusted input, sans-IO inner crates, one Tokio model per process, crate rings with ports and adapters, thiserror errors that keep their cause chain, a hand-written C ABI), modern idioms, style beyond rustfmt, unsafe/FFI hygiene, testing, and a scripted gate. Use it whenever you write, fix, refactor or review any .rs file or Cargo.toml in this repo, add a crate or dependency, chase a rustc or clippy error, touch async, unsafe or FFI code, or write Rust tests or fuzz targets, even for a one-line fix, because the lint wall and panic policy reject code that is fine elsewhere."
paths:
  - "**/*.rs"
  - "**/Cargo.toml"
---

# Rust development for wgmesh

wgmesh is a managed WireGuard mesh VPN. Its Linux agent runs as root and edits the host's interfaces, routes and
firewall table. Its engine runs inside an iOS network extension. Both act on signed state that arrives over the
network. The bar is code a senior Rust reviewer merges without comments: explicit, panic-free, tested and
idiomatic for Rust 2024, and unmoved by hostile input. The rules come first. Each gives its reason and, where one
exists, its escape hatch, so you can apply its intent to cases it does not name.

Status on 2026-11-28: the four inner crates are implemented as far as they need no I/O: `wgmesh-proto` (shared types, address plan,
wire schemas and codecs, the validated model of the signed objects), `wgmesh-trust` (keys, signatures, sealed
files, `TrustState` with the roster, record, enrolment, spoke and freshness rules), `wgmesh-policy` (parser,
compiler, test runner, reachability difference) and the first part of `wgmesh-core` (backend contract, netmap,
differ, candidate sanitiser). Nothing runs yet: there is no path manager, control client or DNS codec, no adapter
crate, no daemon, no command line and no iOS code. Every other crate and type named
below is planned in `DESIGN.md`, the source of truth, and is created when a milestone needs it.

## Project rules

1. **Panics abort, and panicking is a lint error in non-test code.** Release builds use `panic = "abort"`: a panic
   is a bug, and neither a root agent nor a network extension may run on with half-updated state.
   - The workspace denies `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented` and `dbg_macro`, and warns
     on `indexing_slicing`, which the gate turns into an error. Return `Result`. Use `.get()`, `let … else`,
     `checked_*`, `split_first_chunk` and iterators.
   - Destructors do not run on a release panic, and `catch_unwind` contains nothing. Durable state is
     crash-consistent: the agent's cache is written to a temporary name, synced and renamed, with the previous
     generation kept (DESIGN.md section 4.4); the coordinator writes SQLite in transactions (section 4.5); kernel
     sessions outlive the agent, which reconciles against the live device when it starts (sections 4.4 and 5.2).
   - Nothing received from the network may end a daemon (section 12.4). Decoders return errors, rejected objects
     are counted and logged, and decoders are fuzzed.
   - Panics the lint wall cannot see still abort: std and Tokio misuse (project.md, concurrency.md §8).
2. **Tests may panic.** A failing test should point at its line.
   - Unit tests are exempted by the `#![cfg_attr(test, allow(clippy::unwrap_used, …))]` block every `lib.rs`
     carries. An integration test file is a crate of its own: it opens with a `//!` line that says what it
     covers, then `#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]`.
     Without the `//!` line the gate fails with "missing documentation for the crate" (testing.md).
   - `todo!`, `unimplemented!`, `dbg!` and `println!` stay rejected in tests.
   - Prefer `expect("what should be there")` to a bare `unwrap()`, and `-> TestResult` with `?` for fallible
     chains.
3. **Target 1.95 on edition 2024.** `rust-toolchain.toml` follows `stable` (1.100.1 on 2026-11-27). Clippy's
   `incompatible_msrv` flags newer std APIs, but not macros or syntax: `assert_matches!`, `#[std::derive]` and the
   `!` type outside `-> !` pass clippy and fail on 1.95. `gate.sh --msrv` builds with the installed 1.95 toolchain
   and catches everything. Anything newer needs an agreed minimum-version bump, so ask rather than raise
   `rust-version`. Prefer the modern forms in references/idioms.md §1; its second table lists what waits for a
   bump.
4. **Silence a lint only where it is wrong, with a reason.** Write
   `#[expect(clippy::cast_possible_truncation, reason = "value < 2^16 by the length check above")]` on the smallest
   item. `expect` goes stale loudly, and `allow` does not, so `allow` is only for lints that may or may not fire, as
   in the test blocks. Fix the code first: `.clone()`, `unwrap` or `#[allow]` added to go green hides the defect.
5. **Unsafe code is rare and audited.** Every crate carries `#![forbid(unsafe_code)]`. The exceptions are
   `wgmesh-ffi` (the C ABI for iOS) and, where a system call truly needs it, `wgmesh-host` and `wgmesh-kernel`, each
   with the reason written in its `lib.rs`. Every unsafe block needs a `// SAFETY:` comment naming its invariants,
   every `unsafe fn` a `# Safety` section, and Miri must pass. Soundness never depends on the panic strategy,
   because tests and dev builds unwind. No crate holds unsafe code today, and Miri is not installed (ISSUES #4).
   Read references/unsafe-ffi.md first.
6. **Errors are typed and keep their cause** (references/api-and-errors.md has the checked patterns).
   - One `thiserror` enum per crate or failure domain, in `error.rs`. Variants say what failed for the caller and
     carry named context (node ids, serials, paths, expected versus found). Pin `Error + Send + Sync + 'static` in
     a const block.
   - A cause goes in `source()` or in the message, never both. No `{0}` or `{source}` in the `#[error]` of a variant
     that wraps one, or a chained report prints it twice. Text that leaves the process (a `tracing` field, `status`
     output, the C ABI's log callback) renders the whole chain, because `to_string()` and `%e` print only the top
     layer.
   - `#[from]` only for a lower layer's domain error that means one thing at this layer. `io`, `prost`, `rusqlite`,
     `toml` and `serde_json` errors go in `#[source]` beside context fields, converted with `map_err(|source| …)`.
   - Never flatten a cause into a `String`; the one exception is `WgError::Other(String)`, which DESIGN.md section
     5.2 defines. A dependency's error hides behind `#[source] source: BoxError`, and an error that must be
     `Clone` holds `Arc<E>`. `Box<dyn Error>`, `Result<_, String>` and `anyhow` are never a library's whole
     error; `anyhow` is for the binaries.
   - An error raised by hostile input says what was wrong with it. It never carries the payload or a secret.
   - Per-datagram and per-packet decoders return small `Copy` errors. Clippy's `result_large_err` fails the gate
     past 128 bytes.
   - An error enum that another workspace crate matches is not `#[non_exhaustive]`, which would force a `_ =>` arm
     that hides the next failure. At the C ABI, one exhaustive mapping per core error picks the `int32_t` code by
     variant, never by parsing text.
7. **Ids, keys and times are newtypes, and secret types cannot leak.**
   - `NodeId`, `MeshId`, `KeyId`, `WgPublicKey`, `WgSecretKey`, `Psk`, `Serial`, `RecordSeq`, and separate types
     for monotonic and wall-clock time. A bare `[u8; 32]`, `u16` or `u64` in a public signature where one of these
     is meant is a bug: two keys, or a serial and a sequence number, swap without a compile error. Validate once
     where the value enters, then carry the type. DESIGN.md section 12.1 names each type and its home crate:
     public-data types in `wgmesh-proto`, secrets in `wgmesh-trust`, `Mono` and `Seed` in `wgmesh-core`.
   - A secret (a WireGuard or signing private key, a PSK, a join token, an invite seed) wipes itself on drop with
     `zeroize`, and writes `Debug` by hand so that it prints a short fingerprint, never the value. It has no
     `Copy`, `Display`, `PartialEq`, `Hash` or serde derive.
   - Secrets are never logged, never put in an error message, and never read from the argument list, where the
     sudo log and `/proc` would expose them (section 3.4). The daemons never load the authority key (section 4.6).
8. **Everything from outside is hostile until checked.** That covers the network, files (cache, configuration,
   token), the C ABI and command input.
   - Verify, then decode: a `Signed` object's signature is checked before its payload is parsed (sections 3.2 and
     12.2).
   - Signed payload bytes are stored and forwarded exactly as received. Never decode and re-encode on that path:
     prost drops unknown fields, so a newer writer's data would vanish (sections 3.2 and 13.2).
   - Bound before you allocate or wait: 256 KiB per control frame (section 4.2), 512 bytes per in-band datagram
     (section 13.4), eight candidates per peer (section 6.2), 64 peers and 2048 flows in the engine (section
     11.2). A length read from the wire is compared with its limit before a buffer is sized.
   - A decoder is a pure function of its bytes, so it can be property-tested and fuzzed. Arithmetic on wire
     numbers uses `checked_*` and `try_from`.
   - Membership, policy and keys come only from a verified roster or record. The coordinator and relays are
     trusted for availability, nothing else (section 2.2).
9. **The inner crates are sans-IO.** `wgmesh-proto`, `wgmesh-trust`, `wgmesh-policy` and `wgmesh-core` never open
   a socket or a file, read a clock, spawn a thread or task, or draw randomness, and they do not depend on tokio.
   Monotonic time, wall-clock time and seeds are function inputs; results are values and actions for a driver to
   execute (section 12.2). The agent, the iOS engine and the deterministic simulator then run the same code, and
   every rule about time is tested with chosen times. There is no escape hatch inside these crates: I/O belongs to
   an adapter or a driver further out. Three things check it. `check-layers.py` checks their dependencies. Each
   of the four carries a `clippy.toml` that makes clippy, and so the gate, reject std's clocks, sockets, files and
   threads, in their tests too (read fixtures with `include_bytes!`). `lint-edit.py` notes the calls as you type.
10. **Concurrency follows one model per process** (section 12.4; references/concurrency.md).
    - The agent runs one current-thread Tokio runtime and is never on the packet path. The coordinator runs Tokio
      with a task per session and SQLite on `spawn_blocking`. The iOS engine runs one runtime with two workers,
      shared with GotaTun.
    - No `#[tokio::main]`, `Runtime::new` or runtime builder in a library crate. A binary's `main` builds the
      runtime, and `wgmesh-ffi` builds the engine's. Other crates take a `Handle` or need none.
    - One task owns each state machine and is its only writer: it feeds one event, executes the returned actions
      in order, then takes the next event.
    - Never block a runtime thread; the agent has exactly one. SQLite and file syncs go to `spawn_blocking`, and
      every wait for another component sits under a timeout.
    - Queues are bounded, with the overflow policy written down. The engine's transports never await: they
      try-send and drop when full (section 5.5). Every `interval` sets `MissedTickBehavior::Skip`, or `Delay` for
      pacing.
    - A lock guards plain data briefly (`std::sync::Mutex`) and is never held across `.await` or a call out,
      such as a callback into Swift or a send that can wait.
    - Tokio misuse panics, so it aborts: no `block_on` or `blocking_*` on a runtime thread, no `block_in_place`,
      no timer or `spawn` outside a runtime, and a `select!` always has a branch that cannot be disabled.
11. **The crate graph is the architecture** (references/architecture.md).
    - Rings: 0 kernel (`wgmesh-proto`, `wgmesh-trust`, `wgmesh-policy`), 1 use cases and their ports
      (`wgmesh-core`), 2 adapters that own a platform or framework (`wgmesh-kernel`, `wgmesh-host`,
      `wgmesh-engine`), 3 composition and delivery (`wgmesh-coord`, `wgmesh-ffi`, `wgmesh-sim` and the binaries).
      A normal dependency points to the same or an inner ring. In ring 0, trust and policy may depend on proto and
      not on each other. `scripts/check-layers.py` checks it, and a new crate needs a line in its `RING` table.
    - The crate with the policy owns the port (a trait); an outer crate implements it. `WgBackend` (section 5.2)
      is the model: defined in `wgmesh-core`, implemented by the kernel backend and the engine, used through
      generics and never as a trait object. Only composition roots name concrete adapters.
    - Add a trait only for two real implementations now, or to invert an outward crate edge. Inside the core,
      prefer events in and actions out: a clock or a random source is a value there, not a trait. Port methods
      have no stub defaults, and port errors are enums the caller can act on.
12. **Style beyond rustfmt** (references/style.md). `cargo fmt` and clippy own layout; you own what they skip.
    - `///` docs go before attributes. Comments are full sentences, on their own line where possible, wrapped at
      110 columns, because rustfmt never wraps comments, string literals or `#[error]` text.
    - Imports in three groups (std, external including `wgmesh_*`, then `crate`/`super`), uppercase hex, qualified
      enum variants, `r#type` rather than `typ`.
    - Cargo.toml by hand: `[package]` first, a new dependency at its sorted position under its licence comment.
13. **Observable, not noisy.** Log with `tracing` and structured fields. `println!` fails the gate in libraries
    and tests; a binary that prints command output opts out once, at its crate root, with
    `#![expect(clippy::print_stdout, reason = "…")]`. A rejected object is a counter and a log line, not an exit.
    Node ids and key ids are fine as fields; keys, PSKs and tokens are not.
14. **Dependencies are a liability.**
    - Prefer std or a crate already in the workspace, with `.workspace = true`. The change that first needs an
      external crate adds it to `[workspace.dependencies]` with a minimum version, `default-features = false` where
      possible, and a comment giving its licence and purpose. DESIGN.md section 12.3 lists the planned crates; one
      outside that list is a design change, so say so.
    - Allowed licences are MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Zlib, Unicode-3.0 and NCSA, with
      MPL-2.0 for `gotatun` and `cbindgen` only. Never GPL, LGPL or AGPL. The gate runs `cargo deny check`.
    - Tokio features stay minimal: never `full`, and `rt-multi-thread` only in ring 3.
    - A `[[bench]]`, `[[bin]]`, `[[test]]` or `[[example]]` entry lands together with its file, or Cargo breaks for
      every agent. `"bin/*"` joins `members` in the change that creates the first package under `bin/`.
    - Remove what your change leaves unused; Cargo 1.100 warns on it (project.md). `Cargo.lock` belongs in git, so
      check `git status` and `git diff Cargo.lock` before you hand back.
15. **Docs are part of the API, and decisions live in DESIGN.md.** Every public item is documented (`missing_docs`
    is on). `lib.rs` opens with the crate's purpose, the DESIGN.md sections that govern it and its guarantees.
    Every other file Cargo compiles as a crate (`main.rs`, each file in `src/bin`, `tests/`, `benches/` and
    `examples/`, and `build.rs`) opens with a `//!` line too, or the gate fails.
    Cite the design (`DESIGN.md section 6.4`) where behaviour is a decision. A decision that changes is changed in
    DESIGN.md with a row in its decision log (section 18); an open cross-crate problem goes in `ISSUES.md`. No
    TODO comments.
16. **The machine and the repository are not yours to change.** Never use `sudo`, never run `interim-star/*.sh`,
    never change this machine's network or firewall configuration, and do not install toolchains or tools without
    asking. No personal data in the repository: no real names, e-mail addresses, hostnames, public IP addresses,
    device identifiers or home-directory paths, and example addresses from the documentation ranges
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). Do not commit: the main session reviews and
    commits.

## Workflow

1. **Orient.** Read the DESIGN.md section the task names, the crate's `lib.rs` docs, the module and its tests,
   and match their patterns. Use the `LSP` tool (rust-analyzer) for definitions, references and types. Start each
   Bash command with `cd <repository root> && …`: the shell does not keep its directory between calls.
2. **Design the seam first.** Decide which ring the code belongs in, then write the public types, the error enum,
   the signatures and the tests that pin behaviour, then the bodies. Make the smallest change that does the job. Do
   not refactor unrelated code or add abstractions and checks for cases the types already rule out.
3. **Implement in small steps.** Use `cargo check -p <crate>` for fast loops. Run
   `python3 .claude/skills/rust-dev/scripts/lint-edit.py <files>`; the `rust-dev` agent runs it after each edit.
4. **Run the gate until it passes**, fixing causes and never silencing:
   ```sh
   .claude/skills/rust-dev/scripts/gate.sh <crates you touched>   # while you work
   .claude/skills/rust-dev/scripts/gate.sh --workspace            # after API or manifest changes, before handing back
   .claude/skills/rust-dev/scripts/gate.sh --msrv <crates>        # final run: also build with the 1.95 toolchain
   .claude/skills/rust-dev/scripts/gate.sh --miri <crate>         # crates with unsafe code
   ```
   The steps are: declared targets have files, crate rings, rustfmt, clippy with `-D warnings`, tests, doctests,
   rustdoc and cargo-deny. Each prints PASS, FAIL or SKIP. SKIP means the step did not run, so it is not a pass
   (project.md lists the cases). A new or changed decoder also gets a fuzz run,
   `cd crates/<crate> && cargo +nightly fuzz run <target> -- -max_total_time=60`, once nightly and cargo-fuzz are
   installed (ISSUES #4); until then say that it was not run.
5. **Review** every file you changed against the checklist, as a strict reviewer would. When reviewing someone
   else's code, run the gate and `lint-edit.py` on the changed files, then walk the rules, the table and the
   checklist against every changed line: catch-all arms, decode before verify, re-encoded payloads, unbounded
   lengths and queues, a clock or socket in a sans-IO crate, blocking on a runtime thread, locks held across
   calls or `.await`, echoed or flattened errors, outward dependencies, bare key bytes, a secret that can be
   printed. Report correctness problems and rule violations, not style the tools already enforce.
6. **Report**: what changed and why; the gate lines, with failures quoted verbatim; design deviations and where you
   recorded them; what is unverified. If the gate fails in a crate you did not touch, quote it and carry on.

## Write this, not that

| Write | Not | Why |
|---|---|---|
| `fn f(name: &str, xs: &[T], p: impl AsRef<Path>)` | `&String`, `&Vec<T>`, `&PathBuf` | Borrow in parameters and own in fields |
| Scope the borrow, split fields, `mem::take`, `get_disjoint_mut` | `.clone()` until borrowck stops complaining | The clone hides an ownership design problem |
| `enum PeerPath { Relayed { via: NodeId }, Direct { endpoint: SocketAddr } }`, validated newtypes | `bool` flags, paired `Option`s, `pub` fields | Invalid states cannot be represented |
| Exhaustive `match` on our enums | `_ =>` catch-alls, `#[non_exhaustive]` on internal errors | A new variant must fail to compile, not stay silent |
| `u16::try_from(x)?`, `serial.checked_add(1)`, iterators | `as` casts, `+` on wire numbers, index loops | Truncation, overflow and bounds become explicit |
| `Upsert { key: WgPublicKey, psk: Option<Psk> }` | `key: [u8; 32], psk: Option<[u8; 32]>` | Two arrays swap silently, and only a type can wipe the secret one |
| `#[error("reading cache generation {path}")] Read { path, source }` | `#[error("i/o: {0}")] Io(#[from] io::Error)` | Context says which file, and the chain prints the cause once |
| `error = %chain(&e)` | `%e`, `e.to_string()`, `map_err(\|e\| X(e.to_string()))` | The root cause reaches the log |
| Verify the `Signed`, then decode; store and forward the bytes as received | Decode, look, then verify; re-encode before storing | Unverified data never reaches logic, and unknown fields survive |
| `if len > MAX_FRAME { return Err(…) }` before the buffer grows | `vec![0; len]` with a length from the wire | The peer chooses `len` |
| `fn step(&mut self, now: Mono, ev: Event) -> Vec<Action>` | `Instant::now()`, a socket or `tokio::spawn` inside the core | The simulator and both platforms drive the same code |
| `BTreeMap`, or sorted iteration, where order reaches an output | Iterating a `HashMap` in a sans-IO crate | Its hasher is seeded per process, so a simulator seed stops reproducing |
| One task that owns the state machine; bounded `mpsc`; `try_send` on packet paths | `Arc<Mutex<T>>` through every signature, `unbounded_channel` | One writer, no lock-order puzzles, and overload is a decision |
| `spawn_blocking` for SQLite and file syncs | Blocking calls on a runtime thread | The agent has one thread: timers and the watchdog ping stall with it |
| Buffers reused per packet, per datagram and per `step`; counters logged on a timer | `format!`, a log line or an allocation per packet or tick | The extension's memory limit and the 2 ms ticks of a hold (performance.md); measure before claiming speed |
| A port in `wgmesh-core`, its impl in the adapter crate, used as `B: WgBackend` | The core depending on `wgmesh-kernel`; `Box<dyn WgBackend>`; a trait per struct for mocking | Dependencies point inward, and indirection must pay for itself |
| `assert_eq!(ids, [])`, `assert!(names.is_empty(), "{names:?}")`, `assert!(matches!(e, E::X { .. }), "{e:?}")` in tests | `assert!(v.is_empty())`, `assert_matches!` | The failure prints the value; clippy rejects the bare form, and the macro is newer than 1.95 |
| `atomic.try_update(set, fetch, \|v\| …)`, `atomic.update(…)` | `fetch_update` | Deprecated on 1.100, so `-D warnings` fails; `try_update` takes the same arguments |

references/idioms.md has the full catalogue: the modern features up to 1.95 with their versions, and what waits
for a bump.

## Checklist before you report

- [ ] No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `dbg!`, `println!` or indexing in non-test code.
      Every new suppression is an `#[expect]` with a true reason.
- [ ] Public items are documented, and every crate root opens with `//!`. Errors carry context, hold their
      cause once, and reach the logs as a whole chain. No `Box<dyn Error>`, `Result<_, String>` or stringified
      causes in APIs.
- [ ] Ids, keys and times are newtypes. No secret can be printed, compared or copied by a derive, and none
      appears in a log field, an error or a fixture.
- [ ] Untrusted input is verified before it is decoded, bounded before it is buffered, and never re-encoded on
      the way to storage or to a peer.
- [ ] No clock, socket, file, thread, task or random source in the four sans-IO crates; time and seeds are
      parameters.
- [ ] Nothing newer than the 1.95 minimum: the final gate run used `--msrv`.
- [ ] No lock is held across `.await` or a call out. Queues are bounded. Tasks are tracked and stopped, intervals
      set `Skip` or `Delay`, and nothing blocks a runtime thread. Shutdown is tested.
- [ ] No dependency points outward (`check-layers.py`). Every new trait meets the port rule in rule 11.
- [ ] Comments, imports and Cargo.toml follow references/style.md. No line over 110 columns.
- [ ] Hot paths (per packet, per datagram, per `step`) gained no allocation, clone or wait without a measured
      reason.
- [ ] You proved the tests bite: you broke the code in two or three ways that matter (dropped a signature or
      bounds check, flipped a serial comparison, skipped the final sync), saw a test fail each time, then restored
      it.
- [ ] New behaviour has a test that fails without it: property tests for acceptance rules and codecs, test
      vectors for wire formats, a fuzz target for every decoder, paused-time tests for drivers, a simulator seed
      for a connectivity fix.
- [ ] Unsafe code has a SAFETY comment on every block and a Miri run. New dependencies pass `cargo deny`.
- [ ] Every SKIP line of the gate is quoted in the report. Changed decisions and interfaces are in DESIGN.md with
      a decision-log row. Gaps are in ISSUES.md, never in TODO comments. Nothing is committed.

## References

| File | Read when |
|---|---|
| `references/idioms.md` | Writing or reviewing non-trivial code: modern features up to 1.95 (and what waits for a bump), before/after pairs, anti-patterns |
| `references/api-and-errors.md` | Public types, newtypes and secret types, traits, error enums and their `thiserror` patterns, wire-format and untrusted-input rules, docs |
| `references/architecture.md` | Which crate code belongs in, new crates or dependencies, the sans-IO rule, ports and adapters, the composition roots |
| `references/concurrency.md` | Tokio, the driver loop, queues, locks, blocking work, shutdown, timers and the core's clock |
| `references/style.md` | Comments, doc comments, imports, naming, Cargo.toml: the Style Guide parts rustfmt does not do |
| `references/unsafe-ffi.md` | Any `unsafe`, `extern`, raw pointer, `Send`/`Sync` impl, or change to the C ABI in `wgmesh-ffi` |
| `references/testing.md` | Tests, error-path tests, time as an input, paused-time async tests, property tests, test vectors, the simulator, the namespace rig, fuzzing |
| `references/performance.md` | The engine's packet path and memory limits, per-datagram code, anything that runs every tick |
| `references/project.md` | Crate map and status, panics no lint sees, toolchain, gate and Cargo facts, what is installed, sharing the workspace |
