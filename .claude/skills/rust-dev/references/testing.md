# Testing, fuzzing and verification

The gate runs every test of the crates you name on every run. Tests are how the next agent learns what the code
promises, so name and structure them to be read. `DESIGN.md` section 14 is the test plan; this file is how to
write its Rust parts.

Status 2026-11-28: each of the four inner crates has unit, integration and property tests (`proptest` is a
dev-dependency of all four), and `crates/wgmesh-core/tests/end_to_end.rs` runs the four together without I/O.
Nine fuzz targets exist in three `fuzz/` packages outside the workspace; none has been run, because nightly and
cargo-fuzz are not installed (ISSUES #4). The simulator crate and the namespace rig are still to be created.
Fixture keys are made once per test binary (`crates/wgmesh-trust/tests/common/mod.rs`): an unoptimised Ed25519
key derivation takes about 5 ms, and signing and verifying a state of six members about 60 ms. The datagram
test, the error-path assertions, the paused-time driver test and the property test below ran in a scratch
workspace under this lint wall, with proptest 1.12.0 and tokio 1.54.1; the `build_netmap` test is a sketch.

## Contents
- Layout and style
- Error paths
- Prove the tests bite
- Time and randomness are inputs
- Async drivers and paused time
- Property tests (`proptest`)
- Test vectors
- The simulator (`wgmesh-sim`)
- The namespace rig, and what needs root
- Fuzzing (`cargo fuzz`, nightly)
- Inject failures through seams, not OS tricks
- Doctests, test data, flaky tests

## Layout and style

- Unit tests for private helpers go in `#[cfg(test)] mod tests` at the bottom of the module. Behaviour of the public
  API goes in `tests/*.rs` integration tests. Shared fixtures go in `tests/common/mod.rs`.
- Each file directly under `tests/` is compiled as a crate of its own, and the lint wall applies to it
  (checked on 1.100.1):
  ```rust
  //! Roster acceptance through the public API.
  #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

  mod common;
  ```
  - The `//!` line is required: without it `missing_docs` fails the gate with "missing documentation for the
    crate". The same holds for `build.rs`, `main.rs` and every file in `src/bin`, `benches/` and `examples/`.
    `lint-edit.py` reports such a file when it is written.
  - Items in `tests/common/mod.rs` are `pub(crate)`, because `unreachable_pub` rejects `pub` there. A fixture
    that one test file does not use is dead code in that file's crate, so the module opens with
    `#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]`.
- Names are sentences about behaviour: `rejects_a_roster_with_a_lower_serial`,
  `a_bad_signature_is_rejected_before_the_payload_is_decoded`, `an_expired_spoke_gets_no_peer_entry`. They should
  not be `test_parse` or `test1`.
- Tests fail by panicking, which reports the file and line, so the lint wall is relaxed for test code only:
  - Unit tests are covered by the `#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used,
    clippy::panic, clippy::indexing_slicing))]` block in every crate's `lib.rs`. A new crate copies it.
  - An integration test file carries its own
    `#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]`, after its
    `//!` line. Without it, `unwrap()` there fails clippy.
  - `println!`, `dbg!`, `todo!` and `unimplemented!` fail the gate in tests as well. So does
    `if cond { panic!(…) }` (clippy's pedantic `manual_assert`): write `assert!(!cond, …)`.
  - Prefer `expect("fixture has two members")` over a bare `unwrap()`, so a failure says what broke.
- When a test is a chain of fallible calls, returning `TestResult` with `?` reads better:
  ```rust
  type TestResult = Result<(), Box<dyn std::error::Error>>;

  #[test]
  fn splits_a_probe_datagram() -> TestResult {
      let (kind, body) = split_datagram(&[1, 1, 0, 0, 0x09])?;
      assert_eq!(kind, InBandType::Probe);
      assert_eq!(body, [0x09]);
      Ok(())
  }
  ```
- Test the error paths. A decoder test suite that only feeds valid input has not tested the decoder. Cover
  truncation, a length over the limit, a wrong version, an unknown type, a bad signature and a replayed serial.
- Assert so that the failure shows the value:
  - Write `assert_eq!(a, b)`, not `assert!(a == b)` (clippy's pedantic `manual_assert_eq`).
  - For emptiness write `assert_eq!(ids, [])` or `assert_eq!(name, "")`, and `assert_ne!` for non-empty. Clippy's
    pedantic `assert_is_empty` rejects a bare `assert!(v.is_empty())` on `Vec`, slices and `String`.
  - A message that prints the value also passes the lint: `assert!(names.is_empty(), "{names:?}")`. Use it for
    maps, sets and our own types too. The lint skips `HashMap`, `BTreeMap` and `VecDeque`, but their failures
    still need the value.
- Fixtures use made-up names, addresses from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24, 2001:db8::/32) and keys generated for the test. A key, PSK or token that ever configured a
  device is never committed, and `.gitignore` already refuses `*.key`, `*.psk` and `*.pem`.

## Error paths

Every public function that returns `Result` has a test for each way it fails that a caller can act on.
- `assert_matches!` is newer than the 1.95 minimum, and clippy does not check macros against it (`gate.sh --msrv`
  does). Write `assert!(matches!(err, RosterError::Rollback { .. }), "{err:?}")`. The `..` keeps the test from
  breaking when a context field is added.
- Bind fields with `let CacheError::Read { path, .. } = err else { panic!("{err:?}") };`.
- `assert_eq!` only on small leaf errors that derive `PartialEq`.
- Pin the top message exactly (`err.to_string()`) and the rendered chain with `chain` (api-and-errors.md §7). Find
  a cause by type with `sources(&err).find_map(|e| e.downcast_ref::<io::Error>())`. An `Arc<io::Error>` source
  does not downcast to `io::Error`, so match the variant and read the field instead.
- Test that an error holds no secret: format it with `{err}` and `{err:?}` and assert that the key bytes are
  absent.
```rust
let err = load(path.clone()).unwrap_err();
assert!(matches!(err, CacheError::Read { .. }), "{err:?}");
assert_eq!(err.to_string(), "reading cache generation /nonexistent/cache.bin");
let io = sources(&err).find_map(|e| e.downcast_ref::<io::Error>());
assert_eq!(io.map(io::Error::kind), Some(io::ErrorKind::NotFound));
```

## Prove the tests bite

Passing tests prove little until you have seen them fail.
- After writing the tests, break the implementation on purpose in the ways that would hurt a user: skip the
  signature check, flip the serial comparison, drop a bounds check, decode before verifying, forget the final
  sync, accept a candidate inside the mesh prefix. Confirm that a test fails for each break, then restore the
  code.
- If nothing fails, the test suite has a hole. Add the missing test.
- Report the mutants you tried. It is the cheapest evidence that the tests protect the behaviour.

## Time and randomness are inputs

The sans-IO crates take monotonic time, wall-clock time and seeds as arguments (architecture.md §3), so their
tests need no runtime, no sleeping and no mock:
```rust
#[test]
fn a_spoke_past_its_not_after_gets_no_peer_entry() {
    let state = state_with_spoke(not_after(1_800_000_000));
    let (before, _) = build_netmap(&state, HUB, &psks(), wall(1_799_999_999)).unwrap();
    let (after, _) = build_netmap(&state, HUB, &psks(), wall(1_800_000_000)).unwrap();
    assert!(before.has_peer(SPOKE) && !after.has_peer(SPOKE));
}
```
(A sketch against `build_netmap` of section 12.2; the helpers are the test's own. `crates/wgmesh-core/tests` has
the real ones.)
- Test both sides of every boundary: one second before an expiry and at it, a serial step of 2^32 and one more.
- A state machine test is a list of `(now, event)` pairs and the exact actions each step returns. Assert the whole
  `Vec<Action>`, in order.
- Use fixed seeds, written in the test. The same seed gives the same run, or the code is not deterministic: check
  that it does not iterate a `HashMap` into its output.

## Async drivers and paused time

- Test a driver by spawning its `run(..)` on `#[tokio::test(start_paused = true)]` and driving it with
  `time::sleep` (the clock auto-advances when every task is idle) or `time::advance`. No real waits and no
  `thread::sleep`.
  ```rust
  #[tokio::test(start_paused = true)]
  async fn the_driver_ticks_once_a_second_in_virtual_time() {
      let (events, inbox) = mpsc::channel(8);
      let (stop, stopped) = watch::channel(false);
      let task = tokio::spawn(run(Core::default(), ModelBackend::default(), inbox, stopped, test_clock()));

      events.send(Event::InBand(vec![7; 32])).await.unwrap();
      tokio::time::sleep(Duration::from_millis(10_500)).await;
      stop.send(true).unwrap();

      let core = task.await.unwrap().unwrap();
      assert_eq!((core.ticks, core.peers_seen), (10, 1));
  }

  /// A clock that follows Tokio's, so it pauses and advances with the test.
  fn test_clock() -> impl Fn() -> Mono + Send + 'static {
      let started = tokio::time::Instant::now();
      move || Mono(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
  }
  ```
- Paused time needs the current-thread runtime, which `#[tokio::test]` uses by default; it panics on a multi-thread
  runtime. A running `spawn_blocking` holds back auto-advance. Code under test measures time with
  `tokio::time::Instant` or an injected clock, because std `Instant` keeps running while the test clock is paused.
- Time-outs are tested in virtual time: a call to a peer that never answers must fail with the time-out error
  after exactly the limit, with no real wait.
- `.await` every `JoinHandle` and assert it is `Ok`. A panicking task is otherwise silent.
- Test shutdown: after `stop`, the task returns, and what it returns is the state you expect. Test the other exit
  too, every sender dropped.
- Put tokio's `test-util` feature in `[dev-dependencies]` only.

## Property tests (`proptest`)

Section 14 names the invariants. Each is a property over an input space, not one hand-picked case:
- Roster acceptance: a lower or equal serial never replaces a roster; a jump above 2^32 is rejected; equal serials
  resolve by rank and then by intersection; an authority change needs the first key; an unknown format keeps the
  last roster.
- Invite and spoke expiry, with wall time as an input. Node record rules.
- The admin CLI's re-encoding guard: a payload with unknown fields is never silently rewritten.
- Policy compilation, and the netmap differ: no address is on two peers at any point of the emitted sequence.
- Every codec: decode after encode is the identity, and arbitrary bytes decode or fail without a panic:
  ```rust
  proptest! {
      #[test]
      fn any_bytes_decode_or_fail_without_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
          match split_datagram(&bytes) {
              Ok((_, body)) => prop_assert_eq!(body.len() + 4, bytes.len()),
              Err(InBandError::TooLong { len }) => prop_assert!(len > MAX_DATAGRAM),
              Err(InBandError::Truncated { got }) => prop_assert!(got < 4),
              Err(InBandError::Version { .. } | InBandError::UnknownType { .. }) => {}
          }
      }
  }
  ```
- Constrain strategies to the valid domain and add the edge cases explicitly (serial 0 and `u64::MAX`, an empty
  roster, the last id of a /24).
- rustfmt does not format the body of `proptest!`, so keep those lines within 110 columns by hand.
- Commit `proptest-regressions/` files. They are the minimal failing cases found so far.

## Test vectors

Every construction of section 13.1 has a test vector: the signing input, verification, the roster hash, sealed
files, `psk_commit` and the invite keys.
- A vector is bytes in the repository with a comment saying what produced it. It pins the wire format: a change
  that makes a vector fail is a format change, which needs DESIGN.md and its decision log, not a new vector.
- Where a second implementation exists (a reference tool, an RFC's published vectors), take the expected bytes
  from it and cite it. A vector produced by the code under test only guards against later change.
- Keys in vectors are generated from a constant seed that the test shows. They are test data, and the comment says
  so.

## The simulator (`wgmesh-sim`)

Planned for M3 (section 16.2): N path managers, modelled NATs, one virtual clock and one seed, so that every
connectivity bug is a reproducible seed (section 14).
- The simulator drives the same `PathManager` the agent does. Nothing in the core may behave differently because
  it is simulated; if a test needs a hook, the hook is an event or an input.
- Its model backend is specified, and the simulator's own tests assert the list that section 14 gives, the same
  list the rig checks on real backends. Change the model only together with that list.
- A failing seed becomes a named regression test that runs that seed. Never fix a failure by changing the seed.
- One run uses one thread, virtual time and seeded randomness only. A seed that does not reproduce is a
  determinism bug in the core (a `HashMap` order, a clock read) and is fixed before the scenario is.

## The namespace rig, and what needs root

Section 14's namespace rig (`tests/netns`), the interoperability rig and the differential filter tests run real
kernels' WireGuard, `ip netns`, nftables and `tc`. They need root, so:
- **They are not part of the gate, and an agent never runs them.** Creating a namespace, an interface or a
  firewall rule changes this machine's network configuration, which the project rules forbid, and `sudo` is not
  yours to use. The rig runs on the development machine before every tag (section 14), and that run is the
  owner's.
- You may write and review rig cases. Report them as unverified, and say which contract row (C1 to C7) or exit
  criterion each one covers.
- Keep root-only tests out of `cargo test`'s default set. A test that needs root or a kernel module is
  `#[ignore = "needs root: run by the namespace rig"]`, or lives outside the workspace's test targets, so that the
  gate neither fails nor silently passes on it.
- Everything that can be checked without root is checked without it: the same contract cases run against the
  simulator's model backend, and rule logic is tested in the sans-IO crates.

## Fuzzing (`cargo fuzz`, nightly)

Section 14 asks for fuzzing of the token, `Signed`, roster, control, in-band and DNS decoders. Under
`panic = "abort"` a decoder that panics on a crafted datagram is a remote crash of a root daemon, so a fuzz crash
is a release blocker.
- A decoder lands with a fuzz target in `crates/<crate>/fuzz/fuzz_targets/<target>.rs` and a committed corpus in
  `crates/<crate>/fuzz/corpus/<target>/`. The fuzz directory is its own package outside the workspace, which is
  why the gate and cargo-deny do not see it; `lint-edit.py` treats files under `fuzz/` as test code.
- The fuzz package's `Cargo.toml` needs an empty `[workspace]` table. Without it every cargo command in that
  directory fails with "current package believes it's in a workspace when it's not" (checked with Cargo
  1.100.1; the root `members` pattern does not match the directory, so the workspace itself is unaffected). The
  package then has its own `Cargo.lock` and `target/`, which the root `.gitignore` does not cover: ignore
  `target/` and `artifacts/` in the fuzz directory.
- A target asserts properties beyond "does not crash": whatever decodes must re-encode to bytes that decode to the
  same value, and limits hold.
- After changing a decoder, run `cd crates/<crate> && cargo +nightly fuzz run <target> -- -max_total_time=60`. A
  crash leaves a reproducer in `fuzz/artifacts/<target>/`. Turn it into a regression test and fix the decoder.
- **Today that run is impossible**: nightly and cargo-fuzz are not installed, and no fuzz package has been built in
  this repository, so the layout above is the intended one, not a proven one (ISSUES #4). Until then write the
  target anyway, report the run as not done, and cover the same ground on stable with the arbitrary-bytes
  property test above, which the gate does run.

## Inject failures through seams, not OS tricks

- Use the real type with in-memory inputs first: a byte slice for a stream, the model backend for `WgBackend`, a
  `Vec` as a sink.
- When a failure cannot be produced that way, fake the disk or the network behind the port that already exists,
  or a small closure: a writer that fails or writes short, a backend that answers `Busy`.
- `/dev/full`, FIFOs and `/proc` tricks are Linux-only. Keep them as `#[cfg(target_os = "linux")]` extras, never as
  the only coverage of a failure path.
- State, runtime and configuration directories are settable in the agent (section 11.1). A test gives each case
  its own temporary directory, never `/var/lib` or `/run`. The `tempfile` crate is not among the planned
  dependencies of section 12.3, so adding it is a dependency decision to state in your report.

## Doctests, test data, flaky tests

- Doctests are part of the gate (`cargo test --doc`). Examples must compile and run. Use `no_run` for file or
  network access and `ignore` never. A doc example that cannot run should become a test.
- Tests never download and never open a socket beyond loopback.
- A flaky test is a bug to fix, not to retry. Usual causes are wall-clock sleeps, real-time waits in async tests
  (use paused time), scheduling assumptions, an unbiased `select!` whose branch order the test assumes, shared
  temp paths, `HashMap` iteration order in assertions, and environment variables.
- The memory gates of section 11.2 (8 MiB idle heap with 64 peers on Linux, 30 MiB on the device) are tests of the
  engine and its app. performance.md says what they need.
