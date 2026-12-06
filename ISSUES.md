# Issues

Open problems that the change which found them could not close: a defect in a crate outside the task, a gap
between the code and `DESIGN.md`, a gate step that fails for a reason outside the task, a dependency that has
to be replaced. The code carries no to-do comments; an item here takes their place.

What does not belong here:

- A problem inside the crate being changed. Fix it in that change.
- A changed design decision. It goes in `DESIGN.md`, with a row in its decision log (section 18).
- Unverified design points. They are the spikes of `DESIGN.md` section 16.1.

## Numbering

Items are numbered from 1 in the order they are added. A number is never reused and items are never
renumbered, so a reference such as `ISSUES #3` in a commit message, a code comment or `deny.toml` stays valid.

Each item is a heading `## #N Title` followed by:

- the date it was found and the crates it touches;
- what is wrong, and the command or test that shows it;
- what a fix needs.

A closed item keeps its heading and gains a last line `Closed YYYY-MM-DD:` with what closed it.

## Items

## #1 Type names differ between DESIGN.md and the working agreement, and no crate is named as their home

- Found 2026-11-27. Touches `hopak-proto`, `hopak-trust`, `hopak-policy` and `hopak-core`.
- The rust-dev skill (rule 7) and `lint-edit.py` name the domain newtypes `NodeId`, `MeshId`, `KeyId`,
  `WgPublicKey`, `WgSecretKey`, `Psk`, `Serial` and `RecordSeq`, plus explicit monotonic and wall-clock time
  types. `DESIGN.md` writes the public key as `WgPub` (section 5.2) and monotonic time as `Mono` (section
  12.2), passes wall-clock time as `SystemTime` (section 12.2) and the path manager's seed as a bare
  `[u8; 32]` (section 12.2), and names no `MeshId`, `KeyId`, `Serial`, `RecordSeq` or `WgSecretKey` type.
  `grep -n -e WgPub -e 'Mono\b' -e SystemTime -e 'seed: \[u8; 32\]' DESIGN.md` shows the lines.
- Also open: which crate defines each type, and how a secret's `Debug` fingerprint is computed. Section 12.1
  lists no types. `compile(roster, me: NodeId)` in section 8.2 puts `NodeId` in `hopak-proto`, the only
  Hopak crate `hopak-policy` may depend on, while section 5.2 says the backend's types live in
  `hopak-core`. Section 12.4 says only that `Debug` prints a fingerprint.
- A fix needs the owner's choice of one name per type, written into `DESIGN.md` sections 5.2, 12.1 and 12.2
  with a decision-log row, and then the same names in the skill and in `lint-edit.py`. Until then new code
  uses the skill's names, and the change that first defines a type states its home crate in its report.

Closed 2026-11-27: the names and homes are decided in `DESIGN.md` section 12.1 ("Shared types and their homes") and
decision-log row 30; sections 5.2 and 12.2 use them, and the skill's rule 7 points there. (2026-11-28: the
paragraph stands in section 12.1, not 12.2 as this line and row 30 first said; the code and row 30 now cite
12.1, and the skill's rule 7 still says 12.2, see #5.)

## #2 Two packages would be named `hopak-coord`

- Found 2026-11-27. Touches the coordinator library and the coordinator binary, neither of which exists yet.
- `DESIGN.md` section 12.1 lists `hopak-coord` under `crates/` and again under `bin/`. Cargo refuses a
  workspace with two packages of one name: a scratch workspace with `crates/hopak-coord` and
  `bin/hopak-coord` makes `cargo metadata` fail with "two packages named `hopak-coord` in this workspace".
  `check-layers.py` assigns rings by package name, so the binary's ring depends on the answer as well.
- A fix needs a decision before the coordinator binary is created: another package name for the binary, or a
  `[[bin]]` target inside the library package. Then section 12.1 and the `RING` table in `check-layers.py`
  are brought into line.

Closed 2026-11-27: the coordinator's binary is a bin target of `crates/hopak-coord` (`DESIGN.md` section 12.1,
decision-log row 31). The `RING` table already lists one `hopak-coord` package.

## #3 The decision log does not record the engineering rules the workspace enforces

- Found 2026-11-27. Touches every crate.
- The root `Cargo.toml`, `deny.toml`, the `clippy.toml` files, `gate.sh`, `check-layers.py` and
  `lint-edit.py` enforce rules that `DESIGN.md` section 18 (28 rows) does not list:
  - `panic = "abort"` in release builds and the clippy wall that denies panicking code outside tests;
  - edition 2024 with a 1.95 minimum on a stable toolchain;
  - the four crate rings and the ring given to each crate;
  - the crates that rings 0 and 1 may not link (`FRAMEWORKS` in `check-layers.py`), and the std clocks,
    sockets, files and threads their own code may not use (the `clippy.toml` in each of the four crates);
    section 12.2 says only that core and trust code reads no clock and takes randomness as an input;
  - `hopak-ffi` as the crate that builds the iOS engine's Tokio runtime: section 12.4 gives the engine one
    runtime with two workers and does not say which crate builds it, `check-layers.py` allows tokio's
    `rt-multi-thread` feature in ring 3 only, and `lint-edit.py` accepts runtime construction in
    `hopak-ffi`;
  - `hopak-ffi` never depending on `hopak-kernel`, `hopak-host` or the netlink crates: section 12.1 says
    it of the engine only.
- A fix needs the owner's confirmation of each and a row in section 18, because `DESIGN.md` is the source of
  truth and `CLAUDE.md` asks for a row when a decision is made.

Closed 2026-11-27: recorded as decision-log row 29. The rules are the working agreement the owner asked to be
used for this project.

## #4 Miri and fuzz runs cannot happen on this machine yet

- Found 2026-11-27. Touches every crate that will decode untrusted bytes (first `hopak-proto`) and every
  crate that will hold unsafe code (first `hopak-ffi`).
- No nightly toolchain, no Miri and no cargo-fuzz are installed: `rustup toolchain list` has no `nightly`
  entry, and `command -v cargo-fuzz` finds nothing. So `gate.sh --miri <crate>` prints SKIP for a crate with
  unsafe code, and the fuzz run the rust-dev skill asks for after a decoder change cannot be started. Nothing
  needs either today: every crate forbids unsafe code and no decoder exists. The fuzz layout the skill
  describes (`crates/<crate>/fuzz/`, a package outside the workspace) has never been built here.
- A fix needs the owner's go-ahead to install them, because toolchains and Cargo tools are shared by every
  project of this user: `rustup toolchain install nightly --profile minimal --component miri` and
  `cargo install cargo-fuzz --locked`. Then one real `gate.sh --miri` run and one real fuzz run prove both
  paths, and the status notes in the skill's `references/testing.md` and `references/project.md` are updated.
- 2026-11-27: the layout now exists once. `crates/hopak-proto/fuzz` holds four targets (`frame`, `inband`,
  `signed`, `token`) and a seed corpus that the crate's tests decode. `cargo check` of that package passes
  on stable 1.100.1; no target has been run.
- 2026-11-27: `crates/hopak-policy/fuzz` holds one more target, `policy`, with three seeds that the crate's
  tests parse and compile. `cargo check` of that package passes on stable 1.100.1; the target has not been
  run.
- 2026-11-27: `crates/hopak-trust/fuzz` holds two targets, `signed` (the way from the bytes of a `Signed`
  to a verified object) and `seal` (the reader of sealed files), with seeds that the crate's tests pin.
  `cargo check` of that package passes on stable 1.100.1; neither target has been run.
- 2026-11-27: `crates/hopak-trust/fuzz` holds a third target, `state`: a sequence of envelopes is offered
  to a `TrustState` as rosters, node records and freshness statements, and the state must keep its serial,
  show no trace of an object it did not take, and be rebuilt from what it saves. Two seeds, which
  `crates/hopak-trust/tests/state.rs` pins. `cargo check` of the package passes on stable 1.100.1; the
  target has not been run.
- 2026-11-28, from the integration review: the three fuzz packages hold nine targets (`frame`, `inband`,
  `signed`, `token` and `model` in `hopak-proto`; `signed`, `seal` and `state` in `hopak-trust`; `policy`
  in `hopak-policy`). The gate does not see them, so they were checked by hand against the four crates as
  they now stand together: `cargo check --offline` passes in each `fuzz/` directory on stable 1.100.1, in a
  scratch copy of the tree. No target has been run for a second, and Miri has not been run.
- 2026-11-29: `bin/hopakd/fuzz` holds a tenth target, `cache`, the reader of the agent's cache (`DESIGN.md`
  section 4.4), with one seed made from the crate's test fixtures. `cargo check` of the package passes on
  stable 1.100.1; the target has not been run. `bin/hopakd/tests/cache.rs` covers the same ground with two
  property tests over arbitrary bytes.
- 2026-12-05: the Miri half is resolved — `nightly` with Miri is installed and passes on `hopak-host` and
  `hopak-ffi` (`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p hopak-ffi`).
  19 fuzz targets now exist across seven `fuzz/` packages (`hopak-proto`: 5, `hopak-trust`: 3, `hopak-policy`: 1,
  `hopak-core`: 2, `hopak-host`: 3, `hopak-coord`: 1, `bin/hopakd`: 4).

Closed 2026-12-05: `cargo-fuzz` 0.13.2 is installed beside `nightly` + Miri. After updating three fuzz targets
for row 170's CRL additions (`hopak-proto/fuzz/fuzz_targets/frame.rs` for `Msg::SubmitCrl` and `Update.crls`,
`hopak-trust/fuzz/fuzz_targets/state.rs` and `hopak-coord/fuzz/fuzz_targets/handshake.rs` for `Batch.crls`),
all 19 fuzz targets across all 7 packages ran under `cargo +nightly fuzz run` (`-max_total_time=10` each,
14,951,388 total executions under ASan + libFuzzer) with 0 failures and 0 crashes. Miri passes on `hopak-host`
and `hopak-ffi` under `-Zmiri-tree-borrows -Zmiri-strict-provenance`.


## #5 The project notes still describe a workspace without code

- Found 2026-11-27. Touches `CLAUDE.md` and the rust-dev skill (`SKILL.md`, `references/project.md`,
  `references/testing.md`, `references/api-and-errors.md`, `references/idioms.md`).
- They say that the four crates are skeletons with no types, tests or dependencies, that `proptest` is not a
  dependency yet, that no dependency has been audited, and that none of the Hopak types is defined.
  `hopak-proto` now has its types, codecs and tests, and links `prost`, `sha2`, `thiserror` and `zeroize`,
  with `prost-build` at build time and `proptest` for tests. The change that did this was limited to the
  crate, `DESIGN.md` and this file, so the notes were left as they were. `grep -n skeleton CLAUDE.md
  .claude/skills/rust-dev/SKILL.md .claude/skills/rust-dev/references/project.md` shows the lines.
- `references/project.md` asks for the audit of a dependency that parses untrusted bytes to be recorded
  there. For prost 0.14.6 (`encoding.rs`, `encoding/varint.rs`, `message.rs`), read on 2026-11-27:
  - A length-delimited field (`bytes`, `string`, a nested message, a packed list) is compared with what is
    left of the input before anything is copied, so no allocation is sized by a length from the wire beyond
    the input itself.
  - Nested messages and skipped groups stop at a depth of 100. Unknown fields are skipped and not kept.
  - The only `assert!` and unchecked indexing on the decode path are in `decode_varint_slice`, behind the
    length test of its one caller.
  - The length of a nested message is compared with what is left of the whole input, not with what is left
    of the message around it. A nested message that runs past its parent is therefore built from the bytes
    that follow the parent, and the overrun is reported only afterwards (`merge_loop`). A count taken on the
    encoded form must count such a field by its key; `hopak-proto` does so for the objects of an `Update`.
  - A repeated message field grows by one element per occurrence, and an empty element is 2 bytes on the
    wire. Memory can therefore exceed the input many times: 40 times for `Signed`, 68 for `Member`. That is
    why `hopak-proto` counts the objects of an `Update` before decoding (`DESIGN.md` sections 4.2 and 13.3)
    and why payloads are decoded only after their signature is verified.
  - With the generated code: lints apply to it as to any other code, and it passes the whole wall as long as
    every schema item has a comment; `skip_debug` is the only prost-build option in use, for `Token`.
- A fix needs those notes brought up to date by whoever owns them: the crate map and status, the dependency
  facts above, `proptest` and the fuzz package as existing, and the statements that no type is defined yet.
- 2026-11-27: `hopak-proto` now also holds the validated model of the signed objects (`Roster`,
  `NodeRecord`, `Redemption`, `FreshnessStmt`, `JoinToken`) and a fifth fuzz target, `model`. The notes
  describe none of it, and `references/api-and-errors.md` §10 still sketches the verified wrapper as holding
  a decoded value where it would now hold a validated one.
- 2026-11-27: `hopak-policy` now has its parser, compiler, test runner and reachability difference, and links
  `toml` 1.2 with the features `parse` and `std` only, without serde. The notes describe none of it. For
  the dependency audit that `references/project.md` asks for, what a reading of toml 1.2.3 (`src/de`) and
  toml_parser 1.1.7 found:
  - Nesting of arrays and inline tables stops at a depth of 80; the `unbounded` feature, which lifts that,
    is off.
  - The parser's error keeps a copy of the whole input, and its `Display` indexes into that copy and calls
    `expect`. `hopak-policy` drops the copy (`TomlError`) and prints the error's message alone, so neither
    the policy text nor that code path leaves the crate.
  - The parsers hold `unwrap`, `expect` and `unreachable!` behind invariants of their own: seven places in
    `toml/src/de/parser`, about ten in `toml_parser`. They were not followed one by one. A policy text
    reaches a node only inside a roster whose signature was verified, its length is checked first, and
    `Policy::parse` runs under property tests with arbitrary text, strings of TOML tokens and damaged
    policies.
- 2026-11-27: `hopak-trust` now has its secret types, `Signed<T>` and `Verified<T>`, the hello signature,
  the derivations and the sealed files, and links `ed25519-dalek` 3.0.0, `x25519-dalek` 3.0.0, `hkdf`
  0.13.0, `argon2` 0.6.0 and `chacha20poly1305` 0.11.0, all without their default features. The notes
  describe none of it; `references/api-and-errors.md` still shows `Psk::from_bytes` taking the array by
  value, where the crate takes a reference so that no copy is left behind. What was read in those crates on
  2026-11-27, for `references/project.md`:
  - None of them links `getrandom` or `rand` with these features. `x25519-dalek` links `rand_core` 0.10
    for its trait alone. `cpufeatures`, which `sha2` already brought in, links `libc` on targets other than
    x86 to ask the kernel for CPU features; it is the one operating-system crate in the graph. The build
    script of `curve25519-dalek` adds `rustc_version` and `semver` at build time.
  - `ed25519-dalek`: forbids unsafe code. `Signer::sign` wraps `try_sign` in an `expect`, and `try_sign`
    returns `Ok` on every path, so signing cannot panic. `verify_strict` refuses a key or an `R` of small
    order and compares the recomputed `R` byte for byte. `VerifyingKey::from_bytes` follows ZIP-215, so it
    takes a non-canonical encoding of a point; such a key has a key id of its own. Since the review of
    that code `hopak-trust` refuses such a key itself, by encoding the point again and comparing
    (`KeyError::NotCanonical`, `DESIGN.md` section 13.1 and decision-log row 47). `SigningKey` wipes
    itself only with the `zeroize` feature, which `hopak-trust` asserts at compile time.
  - `hkdf`: `expand` fails only for more than 255 blocks; its inner `expect` calls cannot fire below that.
  - `argon2`: holds unsafe code (the AVX2 compression, its memory views, its allocation). It takes its
    memory with `alloc_zeroed` and returns `OutOfMemory` for a null pointer. Under Linux overcommit a large
    request can succeed and the process be killed when the pages are touched, which is why `hopak-trust`
    bounds the parameters a file's header may ask for.
  - `chacha20poly1305`: checks the tag in constant time before it decrypts, so a refused file leaves
    ciphertext in the buffer. It refuses a message of 256 GiB or more. The cipher wipes its key only with
    the `zeroize` feature, asserted at compile time.
  - `x25519-dalek`: the function `x25519` takes the private key by value and clamps it; the copy on the
    callee's stack is not wiped.
- 2026-11-27: `hopak-trust` now also holds the acceptance rules: `TrustState` with its `apply_` functions,
  the rejection enums, `Anchor`, and the standing and freshness questions (`DESIGN.md` section 12.1, "The
  state"). The notes describe none of it. `references/testing.md` could name
  `crates/hopak-trust/tests/common/mod.rs` as the place where fixture keys are made once for each test
  binary: an unoptimised Ed25519 key derivation takes about 5 ms, and a fixture roster names five keys.
- 2026-11-28: `hopak-core` now has its first part: `Mono` and `Seed`, the backend contract (`WgBackend`
  with its types), the netmap with `build_netmap` and `NetmapBuilder`, the differ (`diff`, `prune`), the
  candidate sanitiser and `IpNet`. It links the three inner crates and `thiserror`, and `proptest` for its
  tests. The notes still call the crate a skeleton, and `references/architecture.md` and
  `references/testing.md` still sketch `build_netmap` with a bare roster and no error. For
  `references/testing.md`: a state of six members costs about 60 ms to sign and verify in an unoptimised
  build, so the property tests of `crates/hopak-core/tests/properties.rs` build one state for each case
  and look at it from two nodes and several times.
- 2026-11-28, from the integration review: `README.md` and the crate-level docs now say what exists and
  what does not. `CLAUDE.md` and the files under `.claude/` are as they were. The review ran as a step of a
  workflow, and the rules of that session do not let a workflow's task text authorise a change to
  `CLAUDE.md` or to agent configuration; the owner or the main session has to make these edits. What is
  false in them today, and what would be true:
  - `CLAUDE.md`, "What this is": "four skeleton crates ... that hold crate docs and no code; nothing is
    implemented yet". True: the four inner crates are implemented as far as they need no I/O:
    `hopak-proto` (shared types, address plan, wire schemas and codecs, the validated model),
    `hopak-trust` (keys, signatures, sealed files, `TrustState` with the roster, record, enrolment, spoke
    and freshness rules), `hopak-policy` (parser, compiler, test runner, reachability difference) and the
    first part of `hopak-core` (backend contract, netmap, differ, candidate sanitiser). Nothing runs yet:
    no path manager, control client or DNS codec, no adapter crate, no daemon, no command line, no iOS
    code.
  - `CLAUDE.md`, "Layout": "Only the four skeletons exist". True: the four sans-IO crates exist; each of
    `hopak-proto`, `hopak-trust` and `hopak-policy` has a `fuzz/` package outside the workspace.
  - `SKILL.md`, the status paragraph after the introduction: the same sentence as in `CLAUDE.md`, and the
    same replacement. Its rule 7 and `references/api-and-errors.md` (twice) and `references/architecture.md`
    (once) cite `DESIGN.md` section 12.2 for the types' homes and for the fingerprint; the paragraph
    "Shared types and their homes" stands in section 12.1.
  - `references/project.md`, "Crate map and status": the four rows say "skeleton", and the line below
    says that they have no dependencies, no types and no tests. True: the status of the list above;
    `hopak-proto` links `prost`, `sha2`, `thiserror` and `zeroize` and builds with `prost-build`;
    `hopak-trust` adds `ed25519-dalek`, `x25519-dalek`, `hkdf`, `argon2` and `chacha20poly1305`;
    `hopak-policy` adds `toml`; `hopak-core` links the three and `thiserror`; all four test with
    `proptest`.
  - `references/project.md`, "Panics that no lint can see": "none is linked yet, so none has been
    audited". True: the audits of prost, toml and the cryptographic crates are the notes above in this
    item, and belong there.
  - `references/project.md`, "Cargo, as of 1.100": "four `unused workspace dependency` warnings". True:
    one, for `hopak-core`, which no member inherits. "The real dependency set has not been through
    [cargo-deny] yet". True: it passes, with warnings for two duplicated crates that only build scripts
    and proc-macros use (`hashbrown` 0.15 and 0.17 under `prost-build`, `syn` 2 and 3), which the
    lockfile cannot unify, and for the licences and exceptions no dependency uses yet.
  - `references/project.md`, "Toolchain and tools": `protoc` is no longer something `prost-build` "will
    need"; the build of `hopak-proto` runs it.
  - `references/testing.md`, the status paragraph: "the workspace has no tests ... `proptest` is not a
    dependency yet ... every fuzz target [is] still to be created". True: every crate has unit,
    integration and property tests, `crates/hopak-core/tests/end_to_end.rs` runs the four together,
    nine fuzz targets exist and none has been run (#4). Its `build_netmap` sketch and the one in
    `references/architecture.md` section 3 take a bare roster; the function takes a `TrustState` and a
    map of preshared keys and returns a `Result` (`DESIGN.md` section 12.2).
  - `references/architecture.md`, the introduction: "only the four inner crates exist, as empty
    skeletons". `references/api-and-errors.md` and `references/idioms.md`: "none is defined yet" of the
    Hopak types, and "the four skeleton crates show the form". True: the types exist as section 12.1
    lists them. `Psk::from_bytes` takes `&[u8; 32]`, and the verified wrapper holds a validated object,
    the signer's key and the signature, where the sketches show an array by value and a decoded value.
- 2026-11-28, for the prost audit above: the review of 2026-11-27 left two lists of the control stream
  uncounted and a `Signed` in an envelope unbounded. `hopak-proto` now counts `Heads.record_seqs` and
  `Presence.online` on the encoded frame (at most 65,534 each) and holds every `Signed` of an envelope to
  131,200 bytes, by its stated length before decoding and by its encoded length after, because prost merges
  two copies of a field that holds one message into one longer than either (`DESIGN.md` sections 4.2 and
  13.3, decision-log row 63). The census reads a nested message from its start to the end of the frame, as
  prost does, and a packed list counts the varint that starts inside it and ends past it. prost-build no
  longer generates `Token`: `src/wire.rs` writes it by hand, without `Clone` and `PartialEq` and with a
  `Debug` that shows nothing of the seed (row 65), so `skip_debug` is no longer in use and `extern_path` is.

Closed 2026-11-28: the main session brought `CLAUDE.md`, `SKILL.md` and the skill's references up to date
(status, crate map, citations of section 12.1, the `build_netmap` sketches). The dependency audits stay
in this item, and `references/project.md` points here for them.

- 2026-11-29: `hopak-kernel` links `netlink-packet-wireguard` 0.5.1, `netlink-packet-core` 0.9.0,
  `netlink-packet-generic` 0.5.0, `netlink-sys` 0.9.0 and `rtnetlink` 0.24.0, which bring `netlink-proto`
  0.14.1, `netlink-packet-route` 0.34.0, `nix` 0.31 and the `futures` crates. What a reading of them found:
  - `netlink-packet-wireguard` indexes without a length check in one place: an allowed address whose
    `WGALLOWEDIP_A_CIDR_MASK` has an empty payload panics (`payload[0]`). Its socket-address parser asserts a
    length its caller has matched, and every `emit` unwraps writes into a buffer it sized itself. The backend
    parses only what the kernel sends: its socket is connected to the kernel, so no process can send to it.
  - Its message types derive `Debug`, `Clone` and `PartialEq` over the private key and the preshared keys,
    held as plain `[u8; 32]`, so formatting a message prints them. The backend formats none and wipes every
    one it builds or parses.
  - `netlink-proto` logs every message with `{:?}` at trace level through `log`, and the bytes of a datagram it
    cannot decode at error level. Only `rtnetlink`'s link messages pass through it here, and they hold no
    secret; this is why `nl-wireguard`, which sends WireGuard messages through it, is not linked
    (`DESIGN.md` decision-log row 82).
  - `netlink-proto` queues on unbounded channels inside; the backend drives one `rtnetlink` connection per
    request and drops it, so nothing piles up.
  - `TokioSocket::from_raw_fd` unwraps, and the backend does not call it. Registering a socket outside a Tokio
    runtime, or on one without I/O, panics inside Tokio: `KernelBackend::open` refuses outside a runtime, and
    the runtime having I/O and time is the caller's contract.
  - `rtnetlink` enables `nix`'s `fs`, `mount`, `sched` and `signal` for its namespace helpers, which the
    backend does not use.

## #6 Two points of the control protocol that the schemas could not settle

- Found 2026-11-27. Touches `hopak-trust`, `hopak-core` and `hopak-coord`.
- The hello signature. `DESIGN.md` section 4.2 signs `(coordinator node_id, client node_id, nonce_s, nonce_c,
  binding)` as kind 5, and section 13.1 says that the signing input ends with "the payload". The byte
  encoding of that tuple is not written down anywhere, so two implementations could not agree on it.
  `hopak-proto` carries only the result, `Auth{sig}`.
- Freshness statements have no head. `Heads` is `roster_serial, roster_hash, record_seqs[]` (section 4.2), so
  neither side of a stream can tell from the heads which freshness statements the other lacks. Section 4.3
  has the server track what each session holds; peer sync has no such memory.
- A fix needs both written into `DESIGN.md` before the control client and the coordinator are built: a fixed
  layout for the hello's signed bytes with a test vector (section 13.1), and either a head for freshness
  statements, which would be a new field of `Heads`, or the rule by which they are sent without one.
- 2026-11-27: the hello half is settled. `DESIGN.md` section 13.1 gives the 100 signed bytes and section
  4.2 the order of the two keys in the binding (decision-log row 44); `hopak-trust` builds them as
  `HelloAuth` and pins a vector in `tests/vectors.rs`. The head for freshness statements is still open.
- 2026-11-29, `hopak-core`: the control client (`hopak_core::control`, decision-log row 102) sends no
  freshness statement, because nothing in the heads says which ones the server lacks; it hands on those the
  server sends. The rule for sending them is still to be written before milestone 5.

## #7 The join token's `authority_pub` has no stated meaning

- Found 2026-11-27. Touches `hopak-proto` (a schema comment), `hopak-trust`, and the join path in
  `hopak-core` and the `hopak` command line.
- `DESIGN.md` section 3.3 lists `authority_pub` among the token's fields and section 13.1 gives its encoding.
  No section says which authority key it is when the roster lists several, nor what the newcomer checks with
  it: `roster_hash` already pins the first roster the newcomer accepts, and every later roster is judged by
  the `authorities` of the one before it (section 3.2). The schema comment in
  `crates/hopak-proto/proto/hopak/v1/objects.proto` said "the first authority's", which the design does
  not say; it now says only what section 3.3 does. `grep -n authority_pub DESIGN.md` shows the three places.
- A fix needs one sentence in section 3.3: which key `invite` writes into the token (the first in rank, or
  the signer of the roster that holds the invite) and what the newcomer checks with it (that the pinned
  roster lists it, or that the pinned roster was signed by it). The validation of a token in `hopak-trust`
  then implements that rule and no other.
- 2026-11-27: `JoinToken` in `hopak-proto` now checks a token's structure (`DESIGN.md` section 13.2). Of
  `authority_pub` it checks the form alone, a known type byte and the length; the rule asked for here is
  still unwritten and stays with `hopak-trust`.

Closed 2026-11-27: `DESIGN.md` section 3.3 now says that `authority_pub` is the key that signed the pinned
roster and that the joiner verifies the roster against it before reading it (decision-log row 48).
`hopak-trust` implements that as `Anchor::PinnedRoster`, built by `Anchor::from_token`. What is left is for
the admin tool: `invite` must write the key it signed the invite's roster with, and hand the coordinator that
envelope and no other signature of the same payload.

## #8 Sections 8.2 and 12.2 take a `Roster` without saying whether it is verified

- Found 2026-11-27. Touches `hopak-trust`, `hopak-policy` and `hopak-core`.
- `DESIGN.md` section 12.1 now gives a signed object three forms, and `hopak-proto` defines `Roster`,
  `NodeRecord` and `FreshnessStmt` as the validated one, which is no proof of a signature. Section 12.2 still
  writes `build_netmap(roster: &Roster, records: &Records, fresh: &[FreshnessStmt], …)` with those bare
  names, and neither it nor section 3.2 names the verified wrapper or says what `Records` holds.
  `hopak-policy` may not depend on `hopak-trust`, so `compile(roster: &Roster, …)` of section 8.2 can only
  take the bare type; `hopak-core` can take the wrapper. `grep -n 'roster: &Roster' DESIGN.md` shows both
  signatures.
- A fix needs `hopak-trust` to name the wrapper when it builds `Signed<T>::verify`, and section 12.2 to
  write `build_netmap`, `Records` and whatever else acts on an object's authority against that wrapper.
- 2026-11-27: the wrapper has its name, `Verified<T>` in `hopak-trust`, and section 12.1 says what it
  holds. Section 12.2 still writes `build_netmap` and `Records` with the bare types; that half waits for
  the crate that builds them.
- 2026-11-27: `hopak-trust` now has one type for what `build_netmap` reads: `TrustState` holds the verified
  roster, the records and the freshness statements, and answers what depends on them (`peer_standing`,
  `spoke_standing`, `freshness`, `next_expiry`); section 12.1 describes it. The signature in section 12.2
  still lists a bare `Roster`, `Records` and `&[FreshnessStmt]`. It can become
  `build_netmap(state: &TrustState, me: NodeId, wall_now: WallTime)` when `hopak-core` builds it; a bare
  `Roster` no longer needs to cross that boundary, and there is no `Records` type.

Closed 2026-11-28: section 12.2 writes `build_netmap(state: &TrustState, me, psks, wall_now)` (decision-log
row 55), and `hopak-core` builds it so. The policy compiler is handed the roster out of the state's
`Verified<Roster>` inside the builder, the one place that calls it for a node.

## #9 Three roster rules that one roster cannot show

- Found 2026-11-27. Touches `hopak-trust`, `hopak-core` and the `hopak` command line.
- The validation in `hopak-proto` judges one object at a time (`DESIGN.md` section 13.2). Three rules that
  the design states or implies need more than that, and no section gives them a home:
  - **Ids across rosters.** Sections 3.6 and 7.1 say a `node_id` is never reused. Inside one roster that
    is checked: a tombstoned id is never live. Nothing says whether a node refuses a successor roster that
    drops a tombstone or issues its id again, or whether only the admin tool keeps the rule.
  - **Freshness in `enforce` mode.** Section 10.3 wants "quorum at least 2, or the coordinator host's
    statement excluded". `Params` has no field for the exclusion, so validation accepts `enforce` with a
    quorum of 1; it also accepts a quorum above the number of witnesses, under which no node is ever fresh.
  - **An invite with the coordinator role.** A roster has at most one coordinator among its members, and an
    invite may still carry the role. The member entry that replaces it would then make the roster invalid,
    which `confirm` has to find before it signs.
- A fix needs one sentence for each in `DESIGN.md` (sections 3.2, 10.3 and 3.4), then the checks where they
  belong: succession in `hopak-trust`, the other two in the admin tool, or in the validation of
  `hopak-proto` if the owner wants every node to refuse such a roster.
- 2026-11-27, with the acceptance rules of `hopak-trust`:
  - **Ids across rosters** are not judged by a node. A node that refused a successor for dropping a
    tombstone or reusing an id would refuse or accept one roster depending on which roster it happened to
    hold, and two nodes would then disagree for good about a roster the owner signed; the step bound exists
    so that no signed roster freezes a node. The rule stays with the admin tool unless the owner decides
    otherwise.
  - **`enforce` with a quorum of 1** is now defined at every node: the coordinator host's statement does not
    count (`DESIGN.md` section 10.3, decision-log row 53). The admin tool still has to refuse a quorum above
    the number of witnesses that can count, under which a node is fresh only for the limit after
    `issued_at`.
  - **An invite with the coordinator role** is untouched: `TrustState::verify_redemption` does not look at
    the invite's roles.

## #10 A node record's validity and sequence number have no ceiling

- Found 2026-11-27, in the review of the validated model. Touches `hopak-proto` (a structural rule, if the
  owner wants one) and `hopak-trust` (the record rules).
- `DESIGN.md` section 3.2 says that a record's `not_after` is 90 days after issue and that its `seq` is the
  larger of the issue time and the last `seq` plus one. Both say what an honest agent writes; no section
  says what a receiver refuses. `NodeRecord::from_payload` accepts any `not_after` later than `issued_at`
  and any `seq` (section 13.2): the base record of `crates/hopak-proto/tests/common/mod.rs` with `seq` and
  `not_after` set to 2^64 - 1 is valid.
- So one record written under a clock fault, or with a copied identity key, outlives every later one. "An
  old record dies at `not_after`" (section 10.3) bounds nothing for it, no later record of that node can
  have a higher `seq`, and no roster can raise `min_record_seq` above it. The roster's serial has its 2^32
  step bound for this very reason (section 3.2). The way out today is to revoke the member and let it join
  again under a new node id.
- A fix needs the owner's decision on two bounds: a longest validity, `not_after - issued_at`, which would be
  a structural rule of section 13.2 checked in `hopak-proto`; and a limit on `seq` or `issued_at` against
  the receiver's wall clock or against the record that is replaced, which would be a record rule of section
  3.2 checked in `hopak-trust`.
- 2026-11-27: `hopak-trust` takes a record whatever its dates say, because no acceptance rule reads the
  clock (`DESIGN.md` section 3.2, decision-log row 51); the ceiling asked for here is still missing. The
  same gap exists for freshness statements: a statement dated in the future vouches for its roster until
  that date and the limit after it, and nothing bounds the date. A witness whose key is stolen can sign
  current statements just as well, so this matters for an honest witness with a wrong clock. A bound would
  be a rule on the statement's `time` against the receiver's clock, and it would be the first acceptance
  rule that reads one.
- 2026-11-28: the validity half is decided and in `hopak-proto`: a record whose `not_after - issued_at`
  exceeds 90 days is structurally invalid (`DESIGN.md` section 13.2, decision-log row 64;
  `NodeRecord::MAX_VALIDITY_SECS`, `Rule::LongValidity`, tested in
  `crates/hopak-proto/tests/objects.rs`). The record of the second point, with `not_after` 2^64 - 1, is
  now refused. The bound on `seq` against the record it replaces and the matching rule in `hopak-trust`
  are that crate's part.
Closed 2026-11-28: the owner decided the validity bound and no clock-based rule. A record whose
`not_after - issued_at` exceeds 90 days is invalid in `hopak-proto` (row 64), and `hopak-trust` refuses it
after its signature holds, as `RecordRejection::NotVerified` with the rule, and leaves the state as it was;
so does the check of an enrolment's first record (`DESIGN.md` section 3.2; tests
`a_record_valid_for_longer_than_ninety_days_is_refused` in `crates/hopak-trust/tests/record_rules.rs`
and `a_first_record_valid_for_longer_than_a_record_may_be_is_refused` in `tests/enrolment.rs`). No ceiling
on `seq` was added: a record with a very high `seq` now lapses within 90 days but still sets the floor for
its node, which then needs revocation and a new join, as before. The freshness statement's `time` stays
unbounded for the same reason, no acceptance rule reads the clock.

## #11 A verified roster whose policy cannot be used: what a node does is not written down

- Found 2026-11-27. Touches `hopak-core` (the netmap builder), the agent, the engine and `hopak admin`.
- `compile` (`DESIGN.md` section 8.2) fails as a whole when the policy text of a roster does not parse, is of
  a later `version`, or names what the roster does not hold, and `hopak-policy` gives every node the same
  `PolicyError` for the same roster. No section says what a node does then. The test
  `a_policy_that_does_not_parse_is_the_same_error_for_every_node` in
  `crates/hopak-policy/tests/compile.rs` shows the error; three answers are possible, and each has a price:
  - keep the peer set and the filter of the last roster, as for an unknown roster `format` (section 3.2):
    a member that the new roster revokes stays;
  - apply the new membership with a filter that denies everything: a typing error cuts a healthy mesh;
  - refuse the roster: that would be an acceptance rule, and section 3.2 has none about the policy.
- The admin tool has the other half: it must never sign such a roster. Removing or renaming a member or a
  spoke that a rule or a test names makes the text unusable (`revoke`, `spoke rm`, a rename), so those
  commands have to run `compile` and `check` on the roster they are about to sign, and say which line
  names the entry. Whether `revoke` may edit the text itself is open. A later policy `version` under roster
  format 1 would stop every older node in the same way, which section 15.3 does not cover.
- A fix needs a paragraph in sections 8.2 and 3.2 for the node and one in section 4.6 for the admin
  commands, then the behaviour in `hopak-core` and in the admin tool.
- 2026-11-28: the node's half has an answer, which the netmap builder needed: the roster is applied, and
  the node enforces the policy without a rule, so it allows no flow and keeps relays, the coordinator host
  and gateways as peers (`DESIGN.md` section 8.2, decision-log row 57). `Netmap::policy` carries the
  compiler's error; the test
  `a_policy_that_cannot_be_used_leaves_the_peers_that_need_no_flow_and_allows_nothing` in
  `crates/hopak-core/tests/netmap.rs` shows it. It is the second of the three answers above, with its
  price: a typing error that reaches a signed roster cuts every flow of the mesh until the next roster. The
  owner may still choose otherwise. The admin tool's half is open: nothing yet keeps such a roster from
  being signed, and a later policy `version` would cut older nodes down in the same way.

Closed 2026-12-04: `hopak admin` (`bin/hopak/src/admin.rs`) now compiles and runs policy `[[test]]` checks
on the candidate roster before signing on `revoke`, `device rm`, and `node set` (in addition to `policy
apply`), refusing to sign any roster whose policy fails to compile or names removed/renamed entries
(`bin/hopak/tests/m5_ops.rs`). Together with `hopak-core`'s `Compiled::without_rules` fallback (row 57),
both halves are closed.

## #12 The filter of section 8.3 does not yet use everything a compiled policy carries

- Found 2026-11-27. Touches `hopak-host` (the nft text), `hopak-engine` (the iOS filter) and
  `hopak-policy`.
- `Compiled` (`DESIGN.md` section 8.2) carries what the policy allows. The outline of the Linux table in
  section 8.3 and the description of the engine's filter leave four points open:
  - **Two directions without a rule.** `forward` lists `ForwardDirection::SpokeToSpoke` (in and out on
    `hpk-gw0`) and `ForwardDirection::GatewayToSpoke` (the gateway's own packets, leaving on `hpk-gw0`).
    The outline accepts "hpk-gw0 to hpk0 and back" only, and its output chain covers `hpk0` only. As
    outlined, the first is dropped whatever the policy says and the second passes whatever the policy
    says: a gateway's local processes reach a spoke that no rule lets the gateway reach.
  - **What `icmp` opens.** The policy language says ICMP and ICMPv6. Which message types may start a flow,
    echo requests alone or every type, is not written down, and the two filters must agree on it.
  - **Tests speak of the `[[allow]]` tables alone.** The implicit rules close ports 53, 8765, 8766 and 8767
    to spokes before the compiled rules run (section 8.1), so a test `allow = ["hub:tcp/8767"]` for a
    spoke passes while the filter drops the packet. Either the test runner learns the implicit rules,
    which needs them as data in a crate that it and the filter generator can both use, or `policy check`
    says so in its output.
  - **Size.** `relay_pairs` lists every two nodes that are peers: n(n-1)/2 pairs under the policy of
    `init`, about 31 000 for 250 nodes, and twice that as set elements. That is fine for a personal mesh; a
    relay fleet (shape 3) needs a shorter form.
- A fix needs the table outline of section 8.3 extended for the two directions, one sentence on ICMP types
  in section 8.1, and a decision on the implicit rules, before the filter generator is built.
- 2026-11-27, from the review of `hopak-policy`: what `compile` costs, measured once on the development
  machine with an optimised build. It touches `hopak-core` too, whose netmap builder calls it.
  - 250 ends (200 members, 50 spokes behind one gateway) under the policy of `init`: 0.04 ms for an ordinary
    node, 4 ms for a node that is relay and gateway, 10 ms for `Reachability::of`.
  - A roster near its size limit, 900 members and 100 spokes with 1 000 rules of one name each (110 KiB):
    about 12 ms for an ordinary node, 4 s for a node that is relay and gateway, 3 s for `Reachability::of`.
    The work is pairs of ends times rules, because every pair asks every rule. Only the owner can sign
    such a roster, so this is no way in for anyone else; it is a limit of the size a mesh can have.
  - Memory: every compiled rule holds a copy of its port set, 4 bytes for each range. A `ports` list of
    8 000 separate ports is 32 KiB for each source in `ingress`, and 8 MiB for 250 sources, which is the
    whole idle heap the engine is allowed (section 11.2).
  - A fix needs three things. The netmap is rebuilt at least every 60 s (section 12.2), and `compile`
    reads no clock, so the builder compiles once for each roster and applies `Compiled::without` at each
    rebuild. For a large mesh, each rule is resolved once to the ends it selects, so that the work follows
    the flows that exist and not every pair. Rules whose port sets are equal share one set.
- 2026-11-28: the first of those three is done. `NetmapBuilder` of `hopak-core` keeps the compiled policy
  of the roster it last saw, by the roster's hash, and applies `Compiled::without` to a copy at each
  build; `build_netmap` is the same thing with a builder that is thrown away. The copy is still the whole
  value, 31 000 pairs on the relay of a 250-node mesh. For the filter generator: the netmap marks an invite
  peer and a member that is restricted to the control and sync ports, and neither is in any compiled rule.
  The outline of section 8.3 has no forward rule for an introducer that is not the coordinator host, which
  forwards between an invite's transport address and the coordinator host's (section 3.3); the generator
  has to add it from the invite peer and the peer with the coordinator role.
- 2026-11-28, `hopak-policy`: three of the four points and the rest of the cost are settled.
  - **ICMP** lets an echo request start a flow and nothing else, ICMP type 8 and ICMPv6 type 128
    (`DESIGN.md` section 8.1, decision-log row 72). `Ports::icmp_messages` gives the types, from
    `IcmpMessage`, for both filters.
  - **Tests** are judged as the filter judges them: `check` closes a node's ports 53, 8765, 8766 and 8767
    (TCP and UDP, under the roster's control and sync ports) to spokes before the `[[allow]]` tables, and
    such a failure is `Cause::Implicit`, whose message names the implicit rule (row 73;
    `a_spoke_never_reaches_the_dns_or_agent_ports_of_a_node_and_the_failure_names_the_implicit_rule` in
    `crates/hopak-policy/tests/check.rs`). The ports are written in `check.rs` from the outline of section
    8.3; once the filter generator exists, the two should read one list. Two parts of the outline the
    runner still leaves to the rules: from a node, the input chain also drops port 53 and the agents' ports
    other than its own channel, and it accepts echo requests from visible peers whatever the rules say.
  - **Cost.** Each rule is resolved once to the ends it selects (a bit set per end), pairs that the same
    rules name share one port set, and the plan's difference is taken once per two shared sets. The roster
    of the measurement above now compiles in about 40 ms on a relay and gateway, and its reachability takes
    about 200 ms; a list of 2 000 ports that every pair has no longer costs a copy per pair (it was 720 MB
    on such a relay, and the reachability several GB). Two unit tests in `src/compile.rs` hold the work under
    bounds counted in steps. Open: the two directions without a rule, and the shorter form of
    `relay_pairs` for a relay fleet.
- 2026-11-29, `hopak-host` (the filter generator of M1):
  - **The two directions** are settled (`DESIGN.md` section 8.3, decision-log row 86). A gateway's output
    chain filters what leaves on `hpk-gw0`: the reply direction, the compiled `GatewayToSpoke` rules, then a
    drop. `SpokeToSpoke` rules stand in `forward`, in and out on `hpk-gw0`. Both are in the snapshots under
    `crates/hopak-host/tests/snapshots/`; the forward chain sees no packet in M1, where nothing forwards.
  - **One list of the implicit ports.** The generator closes 53, the control port, 8766 and the sync port
    (`crates/hopak-host/src/filter.rs`, from `FilterParams`), and `check.rs` of `hopak-policy` writes the
    same four from the roster. Still two lists: one of them should read the other's, which needs a home both
    crates can depend on (`hopak-proto`, beside `inband::PORT`). Open.
  - **What the test runner still leaves to the rules** (the input chain's drop of the agents' ports from
    nodes other than through their own channel, and the echo requests from visible peers): unchanged, open.
  - **The introducer's forward rule** for an invite on a relay that is not the coordinator host: not
    generated; it is an M3 matter with the relay role. Open.
  - **The size of `relay_pairs`**: the generator writes the pairs as one anonymous set of address pairs in
    the relay forward rule, twice the number of pairs as elements. Open for a relay fleet.

Closed 2026-12-04: `hopak-host` (`crates/hopak-host/src/filter.rs`) now emits the named `@relay_pairs` set
and relay IPv6 forwarding rules alongside `GatewayToSpoke` and `SpokeToSpoke`, and `hopak-engine`
(`crates/hopak-engine/src/filter.rs`) implements the userspace mirror with zero-clone `PacketFilter` and
exact `ula.transport` pin checks.

## #13 The fingerprint that the owner compares at enrolment has no definition

- Found 2026-11-27. Touches `hopak-trust`, the join path in `hopak-core` and the `hopak` command line.
- `DESIGN.md` section 3.4 has `join` print "the identity fingerprint" and the waiting CLI show it, and the
  owner's comparison of the two is the gate of enrolment (decision-log row 9). No section says what that
  fingerprint is: over which bytes, how long, in what spelling. The one fingerprint the design defines
  (section 12.1) is the four bytes that a secret's `Debug` prints, which `hopak-trust` implements as
  `Fingerprint`. Four bytes cannot be the gate: whoever holds a photographed token can try keys until one
  matches a given 32-bit value, in minutes. Section 12.1 and the type's documentation now say that the two
  are different things. `grep -n fingerprint DESIGN.md` shows the places.
- A fix needs one sentence in section 3.4 and one in section 13.1: the hash input (the identity key in its
  wire form, and whether the mesh id and the node id are bound in), its length, and the spelling the owner
  reads. Then a function in `hopak-trust` beside `Fingerprint`, with a test vector.
Closed 2026-11-28: the enrolment fingerprint is the first 16 bytes of SHA-256 over
`hopak/v1/enrol-fp`, the mesh id, the node id (2 bytes, big-endian) and the identity key as it travels,
shown in RFC 4648 base32, upper case, unpadded, in groups of four (`DESIGN.md` sections 3.4 and 13.1,
decision-log row 70). `hopak_trust::EnrolFingerprint` computes it; the vector in
`crates/hopak-trust/tests/vectors.rs` comes from `tests/vectors/generate.py` (Python's `hashlib` and
`base64`). `hopak join` and the waiting `hopak admin` are to print it when they exist.

## #14 One signing key type for three roles, where the working agreement keeps the authority key out of the daemons

- Found 2026-11-27, in the review of the keys and signatures of `hopak-trust`. Touches `hopak-trust`, the
  agent, the coordinator and the `hopak` command line.
- `DESIGN.md` section 12.1 names one signing key type, `SigSecretKey`, and `hopak-trust` builds it so: an
  authority key, an identity key and an invite credential key are the same type, and
  `SigSecretKey::sign<T>` signs any of the four objects with any of them. The rust-dev skill
  (`references/architecture.md` section 9) says that signing with the authority key happens in the
  `hopak admin` process only, "so no library function reachable from `hopakd` or `hopak-coord` takes
  it". With one type that sentence cannot be checked: every function that takes a `&SigSecretKey` takes
  what may be an authority key, and an agent that holds its identity key can call `sign` on a roster.
  `grep -n 'pub fn sign' crates/hopak-trust/src/*.rs` shows the two entry points.
- Nothing is broken by it. A roster signed by a key that is no authority is refused by every verifier, and
  the daemons never read the authority key file (section 4.6). What is missing is the second line of
  defence the working agreement describes, a daemon that cannot sign a roster even by mistake.
- A fix needs the owner's choice between two: a key type per role (an authority key that signs rosters, an
  identity key that signs records, freshness statements and the hello, a credential key that signs
  redemptions and the hello), which changes the list of secret types in section 12.1 and the signatures of
  `sign` and `sign_hello`; or a sentence in the skill that the rule is about which process loads the key
  file, not about types.
Closed 2026-11-28: a key type per role (`DESIGN.md` section 12.1, decision-log row 71).
`AuthoritySecretKey::sign` takes a `Roster` and nothing else, `IdentitySecretKey::sign` a `NodeRecord` or a
`FreshnessStmt` (the sealed trait `IdentitySigned`) and `sign_hello`, `CredentialSecretKey::sign` a
`Redemption` and `sign_hello`; `InviteSeed::credential_key` gives the third. `SigSecretKey` is gone. Two
`compile_fail` doctests in `crates/hopak-trust/src/keys.rs` pin that an identity key cannot sign a roster
and a credential key cannot sign a record. The test fixtures of `hopak-core` follow.

## #15 Two rosters with one serial: what a node says in its heads, and what the coordinator stores

- Found 2026-11-27. Touches `hopak-core` (the control client, peer sync, the `Head` gossip) and
  `hopak-coord` (the store and its compare-and-swap).
- `DESIGN.md` section 3.2 has a node hold several rosters of one serial when one authority signed them, and
  `TrustState` does so, up to four. `Heads`, the in-band `Head` and a freshness statement each carry one
  serial and one hash (sections 13.2 to 13.4). `TrustState::hash` gives the lowest hash; nothing says that
  this is what a node announces, nor what a node does when a peer announces the serial it holds with
  another hash. Section 4.3 has a node sync "when a `Head` differs": a node that holds both rosters and a
  peer that holds only the one with the lower hash then announce the same head, and the peer never learns of
  the other roster and never raises the alarm. The coordinator's store has the same question from the other
  side: it keeps one roster for each serial, by compare-and-swap, and `Conflict` carries "the winning
  roster", so a coordinator can neither hold nor forward the second one.
  `TrustState::rosters_since(serial)` serves every roster of the serial asked for, so a node that is asked
  can answer; the test `at_one_serial_and_one_rank_the_node_acts_on_what_both_rosters_hold` in
  `crates/hopak-trust/tests/roster_rules.rs` shows the state the two nodes should both reach.
- A fix needs a sentence in sections 4.3 and 10.3 on the head of a node in that state (the lowest hash
  alone, or a mark that there is more than one), the rule that a sync from the serial held always sends
  every roster of that serial, and a decision on whether the coordinator stores a second roster of a
  serial that an authority signed.
- 2026-11-28, from the review of the trust rules: one payload with two signatures raises the same
  question. `TrustState` keeps one envelope for a roster and replaces it when a higher-ranked authority
  signs the same payload, so a node in that state serves the second signature only. A join token names the
  key that signed the roster it pins (section 3.3), and a newcomer refuses that roster under any other
  signature with `RosterRejection::UnknownSigner`. Whoever serves newcomers has to keep the envelope the
  token was made for, as the closing note of #7 asks of the coordinator.
- 2026-11-29, `hopak-core`: the control client's heads name the lowest hash (`TrustState::hash`), and it
  sends a server every roster at or above the server's serial whose hash the server's heads do not name,
  so a rival of the serial the server holds goes out
  (`a_second_roster_of_the_servers_serial_goes_out_although_the_serials_are_equal` in
  `crates/hopak-core/tests/control.rs`). What the coordinator does with it, and the in-band `Head`, stay
  open.

## #16 A node record with a `cap` below the roster's `min_cap` has no stated effect

- Found 2026-11-27. Touches `hopak-trust` and `hopak-core`.
- `DESIGN.md` section 13.2 makes `min_cap` owner-signed, "so the coordinator can neither lock a client out
  nor force a downgrade", section 3.2 has `hopak admin` refuse to sign what needs more than the lowest
  `cap` among live records, and `NoticeCode` has `upgrade required`. No section says what a node does with
  the record of a member whose `cap` is below `min_cap`: take it and keep the peer, take it and drop the
  peer, or refuse it. `TrustState::apply_record` takes it and `TrustState::peer_standing` does not look at
  `cap`; `grep -n min_cap crates/hopak-trust/src` finds nothing.
- A fix needs one sentence in section 3.2 or 13.2. If the peer is to be dropped, `PeerDrop` gains a variant
  and `peer_standing` the comparison; if the record is to be refused, a roster that raises `min_cap` drops
  records as one that raises `min_record_seq` does.
- 2026-11-28, `hopak-core`: the netmap marks the peer entry of such a member
  (`MemberPeer::upgrade_required`, from `TrustState::upgrade_required`) and keeps it (`DESIGN.md` sections 3.2
  and 12.2; test `a_member_whose_record_is_below_the_min_cap_stays_a_peer_marked_for_an_upgrade`). `status`
  reads the full list from the state, since a member that is no peer of the node is in no netmap.
Closed 2026-11-28: the record is taken and the peer kept; `TrustState::upgrade_required` gives an
`Alarm::UpgradeRequired { node, cap, min_cap }` for each member in force whose record is below `min_cap`,
for `status` (`DESIGN.md` section 3.2, decision-log row 68; test
`a_record_below_the_min_cap_of_the_roster_is_taken_and_reported_as_upgrade_required`). The netmap of
`hopak-core` marks the member's peer entry (the note above).

## #17 A node record that a roster change cost leaves no floor behind

- Found 2026-11-28, in the review of the trust rules. Touches `hopak-trust` and, for what a fix stores,
  `hopak-core` (the cache).
- `DESIGN.md` section 3.2 has a node drop a record at once when the roster in force no longer admits it,
  and section 10.3 item 6 says that a lower record `seq` is rejected. The two do not hold together.
  `TrustState` is the objects it holds and nothing else (section 4.4), so a dropped record takes its `seq`
  with it. When the member is in force again, any older record of that node which is at or above its
  `min_record_seq` is taken: after two rosters of one serial disagreed about the member and the next serial
  settled it, after a higher-ranked roster replaced one that lacked the member, or after a roster gave one
  of the record's keys to a spoke and a later roster took it back. Whoever kept an old record, a hostile
  coordinator for one, can then put the node's earlier WireGuard key and endpoints back into force at a
  node until that node syncs with a peer that holds the newer record. The test
  `a_record_dropped_with_a_contested_serial_leaves_no_floor_for_its_sequence_number` in
  `crates/hopak-trust/tests/record_rules.rs` shows it.
- A fix needs the owner's decision between two things that decision-log row 52 weighed only in part: keep a
  record that is not in force (held, saved to the cache, hidden from `record` and `peer_standing`) so that
  its `seq` stays the floor, or accept the window and say so in section 10.3. A floor kept beside the
  objects would not survive a rebuild from the cache.
Closed 2026-11-28: a record that a roster change takes out of force is held, hidden from `record`,
`records` and `peer_standing`, saved by `save` and rebuilt by `restore`, at most one per node id, and its
`seq` is the floor; a roster that admits it again puts it back (`RosterChange::reinstated_records`)
(`DESIGN.md` sections 3.2 and 4.4, decision-log row 66). It is held while every roster of the serial lists its
node with the key that signed it and a `min_record_seq` it meets, which a rebuild can verify and which no
order of arrival changes. Two of the three cases above are closed: a contested serial and a key a spoke held
for a while. The third, a lower-ranked roster without the member that a higher-ranked one replaced, still
costs the record when that roster was alone at its serial, because nothing would verify the record then; the
next sync brings it back, as before. The pinned test became
`a_record_dropped_with_a_contested_serial_stays_the_floor_for_its_sequence_number`.

## #18 A second-rank authority can make every node keep every roster it signs

- Found 2026-11-28, in the review of the trust rules. Touches `hopak-trust` and `hopak-core` (the cache,
  and sync, which sends the path in frames of 256 KiB).
- A node keeps a roster on the path when the last roster kept lies more than 2^32 serials below the
  successor (`DESIGN.md` section 3.2, decision-log row 50), and the path is never pruned. A successor may
  step by exactly 2^32. Once the path holds any roster (the pinned roster of every node that joined with a
  token, or a roster that set an authority list other than the anchor's key alone), each further successor
  that steps by 2^32 makes the node keep the roster before it: starting from a roster 1 that lists two
  authorities, six rosters signed by the second one at serials 1 + n * 2^32 leave all seven in
  `TrustState::rosters_since(0)`, as the test
  `every_successor_that_steps_by_the_whole_bound_leaves_a_bridge_behind` in
  `crates/hopak-trust/tests/roster_rules.rs` shows. Each may take 128 KiB in memory and in the cache of
  every node, for good, and retiring the key removes none of them. An authority key is trusted with
  membership, so this adds no power over the mesh; what it adds is growth that the owner cannot undo, from
  a key that section 3.6 means to be retirable.
- A fix needs a decision in section 3.2: a limit on the rosters kept, a rule by which a node drops bridges
  below a point every node has passed, or a statement that the growth is accepted.
Closed 2026-11-28: a node keeps the bridges of at most `MAX_BRIDGES` = 8 serials and drops the
oldest; rosters that changed the authority list and the pinned roster are never dropped. `restore` does not
apply the step bound, so a state still rebuilds across a dropped bridge; a node that fell behind by more
bridges re-joins or syncs from a peer that holds the path (`DESIGN.md` sections 3.2 and 4.4, decision-log row
67; test `no_more_than_the_limit_of_bridges_is_kept_and_the_oldest_go_first`).

## #19 An invite peer goes with its roster entry, not 60 s after the member roster

- Found 2026-11-28. Touches `hopak-core` (the netmap, the path manager, the join flow) and the agent.
- `DESIGN.md` section 3.4 has the hub remove the invite peer "at `not_after`, or 60 s after the member
  roster", so that the newcomer still receives, over its invite session, the roster that makes it a
  member. The netmap is a function of the state and the clock (section 12.2): once the member roster is in
  force the invite entry is gone, and `build_netmap` has no invite to build a peer from. The 60 s cannot be
  kept in the device either. The member's entry allows the app addresses that the invite's entry allowed,
  one address is on one peer at a time, and the differ removes the invite peer before it creates the
  member (`an_invite_that_became_a_member_gives_up_its_addresses_before_the_member_takes_them` in
  `crates/hopak-core/tests/diff.rs`).
- Enrolment still completes, by the sentence that follows in section 3.4: "a newcomer whose invite session
  ends tries its mesh key". The newcomer's first record reached the coordinator with its `Enrol`, so the
  hub holds a peer for the mesh key as soon as the member roster is in force, and the newcomer fetches that
  roster over the new session. What is lost is the roster arriving over the old one.
- A fix needs a decision in section 3.4: drop the 60 s and let the newcomer switch keys when its invite
  session stops answering; or have the coordinator host hold back the member's peer entry, not the invite's
  removal, for up to 60 s after a roster that confirms an invite it held, which needs an input to
  `build_netmap` that the state does not have (the invites of the roster before).
- 2026-11-29: decided in `DESIGN.md` section 3.4, decision-log row 103: the 60 s is dropped, the enrolment
  stream pings every 2 s and ends after 8 s of silence, and the newcomer then tries its mesh key. The
  coordinator stores the redemption's record as the node's record once a member roster lists it. The code
  follows in M2 (`hopak-core` control client, `hopak-coord`, `bin/hopakd`).

Closed 2026-12-05: implemented across `hopak-core::control` (`ENROL_PING_INTERVAL` 2 s, `ENROL_SILENCE_LIMIT` 8 s),
`hopak-coord` (row 107), and `bin/hopakd` (`join.rs`, `agent/enrol.rs`, row 114), and verified end to end in
`bin/hopak/tests/sim.rs` and `tests/m2-netns.sh`.

## #20 Who is a peer under a policy that cannot be used is written down in two crates

- Found 2026-11-28. Touches `hopak-policy` and `hopak-core`.
- Under a policy that cannot be used a node keeps the peers that need no flow (`DESIGN.md` section 8.2).
  That is the rule of section 8.3 for relays, the coordinator host and gateways, which `hopak-policy`
  holds as `Who::is_always_visible` and applies in `compile`. `compile` returns no value at all for such a
  policy, and `Compiled` has no other constructor, so `hopak-core` holds the rule a second time, as
  `peers_with_everyone` in `crates/hopak-core/src/netmap/build.rs`. The test
  `the_peers_under_an_unusable_policy_are_those_of_a_policy_without_a_rule` in
  `crates/hopak-core/tests/netmap.rs` compares the two for the fixture mesh; nothing else keeps them
  equal when a role is added.
- A fix needs `hopak-policy` to give the compiled value of a policy without a rule for any roster, for
  example `Compiled::without_rules(roster, me)`, which fails only for a node that is no member. The builder
  then uses that value where it now keeps the error beside its own rule, and `Netmap::policy` can give the
  value and the fault together.
- 2026-11-28, from the integration review: the rule is written once now. `hopak-policy` exports
  `peers_with_everyone(roles)`, its compiler applies it for `Compiled::visible`, and the netmap builder
  calls it for the peers under a policy that cannot be used; the copy in `hopak-core` is gone. The other
  half of the fix above is open, and it is more than tidiness. `DESIGN.md` section 8.2 says that such a
  node "enforces the text without a rule", and for a relay the netmap does not: under the text
  `version = 1`, which has no rule, `compile` gives the relay of the fixture mesh seven `relay_pairs`, each
  with the coordinator host or a gateway in it, and under a text that cannot be used the same relay's
  netmap holds the compiler's error and no pair. By the relay forward rule of section 8.3 it then forwards
  for nobody, and a node behind NAT holds the coordinator host as a peer it cannot reach through the
  relay. The roster that repairs the text still arrives wherever a direct session exists, by `Head` and
  peer sync. Section 8.2 now names the gap. The constructor needs an error type of its own, or the builder
  a place to put three variants that cannot occur: a compilation without rules fails only for a node that
  is no member and for an address the plan lacks, and `PolicyError` has three variants more.
- 2026-11-28, `hopak-policy`: the constructor exists. `Compiled::without_rules(roster, me)` gives the value
  of the text `version = 1` for any roster without reading its text, relay pairs included, and fails with
  `WithoutRulesError` (`NotAMember`, `Address`), which turns into the `PolicyError` of the same name
  (`DESIGN.md` section 8.2, decision-log row 74). The tests
  `without_rules_is_the_value_of_the_text_without_a_rule_for_every_node` in
  `crates/hopak-policy/tests/compile.rs` and `without_rules_is_the_compiled_text_without_a_rule` in
  `tests/differential.rs` compare it with `compile`. Open: the netmap builder of `hopak-core` still keeps
  the error alone; it should put this value beside the error.
Closed 2026-11-28: the netmap builder enforces `Compiled::without_rules` under a text that cannot be used,
so a relay keeps its relay pairs, and `Netmap::policy` gives the value and the fault together
(`NetmapPolicy::compiled` and `NetmapPolicy::fault`) (`DESIGN.md` section 8.2). Tests
`a_relay_under_an_unusable_policy_keeps_the_pairs_that_hold_infrastructure` and
`an_unusable_policy_is_enforced_as_the_text_without_a_rule` (which replaces
`the_peers_under_an_unusable_policy_are_those_of_a_policy_without_a_rule`) in
`crates/hopak-core/tests/netmap.rs`.

## #21 A failed `apply` leaves a device that no later difference repairs

- Found 2026-11-28, by the review of the differ. Touches `hopak-core` (the path manager and the driver
  rules), `hopak-kernel`, `hopak-engine` and `hopak-sim`.
- `diff(dev, old, new)` gives the operations for a device that holds `old` (`DESIGN.md` section 12.2). The
  driver rules of the same section say that a failed backend operation is not reported, because "the next
  snapshot and the probe timeout show it", and the port does not promise whether a list that failed was
  applied in part (section 5.2). A snapshot holds endpoints, handshake ages and counters: no allowed
  address, no preshared key and no keepalive. So after an `apply` that failed, with `WgError::Busy` for
  example, the device may lack an `Upsert` or a `Remove` of the list, the driver holds `new` as applied,
  and every later `diff` starts from a state the device is not in. A `Remove` that was lost keeps a
  revoked member or a lapsed spoke as a peer until the agent restarts, since a kernel peer has no expiry
  of its own (section 3.6); an `Upsert` that was lost leaves addresses on the wrong peer or on none. No
  test shows it: the model device of `crates/hopak-core/tests/common/model.rs` never fails on its own, and
  `grep -n "is not reported" DESIGN.md` shows the rule.
- Open beside it: whether a `SetKeepalive`, `SetEndpoint` or `SetEndpointIf` for a peer the device does
  not hold makes the list fail. The port says that it changes nothing and creates no peer (section 5.2,
  decision-log row 62), and `a_set_operation_creates_no_peer` in `crates/hopak-core/tests/diff.rs` is that
  case for any backend. The test model refuses the operation (`ModelError::NoPeer`); a backend that passes
  over it in silence meets the port as well, and the two then differ in what they do with the rest of the
  list.
- A fix needs a driver rule in section 12.2 and one sentence in section 5.2. One answer: after an `apply`
  that failed the device counts as unknown and is brought back as at a restart, with a snapshot, `prune`
  and `diff(dev, None, netmap)`; `prune` on every snapshot would catch a lost `Remove` even without the
  error. Then a model backend that can fail, for the tests of the path manager and for the simulator.
Closed 2026-11-28: after an `apply` that failed the device is unknown and is brought back from a
snapshot with `prune`, the shrinking `Upsert` of every peer that may hold an address another peer is to get,
and `diff(dev, None, netmap)`; `prune` runs on every snapshot. `DeviceSync` of `hopak-core` holds the rule
for every driver (`DESIGN.md` sections 5.2 and 12.2, decision-log row 76). The shrinking part goes beyond the
answer above: on a backend that takes no prefix from another peer, `prune` and `diff(dev, None, netmap)`
alone are refused for an address a later peer still holds, on every retry
(`the_restart_list_alone_would_put_an_address_on_two_peers_where_the_shrinking_part_does_not` in
`crates/hopak-core/tests/sync.rs`). The model device can fail an `apply` after part of a list, in an unknown
part of it, or lose one operation without an error (`Fault` in `tests/common/model.rs`), and the property
`a_device_kept_by_its_record_holds_the_netmap_after_every_apply_that_succeeds` in `tests/properties.rs`
checks that the device holds the netmap after every `apply` that succeeds and that the model never refuses
an operation. The question beside it stays open: the model still refuses a set operation for a missing
peer, and `DeviceSync` recovers either way, since any error makes the device unknown.

## #22 Two rosters of one serial that differ in the hub's entry cut every node off from the hub

- Found 2026-11-28, by the integration review. Touches `hopak-trust` (what is in force), `hopak-core`
  (the netmap and the driver rules) and `DESIGN.md` section 3.2.
- While a node holds two rosters of one serial from one signer, a member is in force only if both hold it
  with every field equal (section 3.2, decision-log row 49), and the netmap builder gives a peer entry to
  members in force and to no others. Section 3.2 makes an exception for a relay or the coordinator host
  whose record has expired, and section 10.3 one under a stale roster: the entry stays, restricted to the
  control and sync ports, because that host is where a node fetches what ends the condition. An entry
  that is withheld has no such exception. If the two rosters differ in any field of the hub's entry (a
  static endpoint, a tag, `min_record_seq`), every node removes the hub as a peer, with its transport
  prefix and its spokes, and the hub itself gets `NetmapError::NotAMember`. "The next serial settles it",
  section 3.2 says; but the next roster is signed on the authority machine, which in shape 1 is the hub,
  and a node behind NAT whose only static peer was the hub holds nobody to hear it from. The test
  `a_hub_that_two_rosters_of_one_serial_disagree_about_is_no_peer_of_any_node` in
  `crates/hopak-core/tests/netmap.rs` shows the state.
- Only the holder of an authority key can bring this about, and that holder can revoke every member
  outright, so a thief gains nothing by it. The honest way into it is the one section 3.2 names, a
  restored backup: an authority machine restored to before its last edit signs that serial again, with
  a `last-signed` file as old as the backup, and if the lost edit touched the hub's own entry the mesh
  does not heal by itself.
- Open beside it: `NetmapError::NotAMember` is one value for a node that was revoked and for a node whose
  own entry is contested, and section 12.2 has no driver rule for either. A driver that empties its
  devices on that error cuts a contested hub off from its spokes as well; one that keeps its last netmap
  leaves a revoked node's peers on the revoked node's own devices.
- A fix needs a decision in section 3.2 and a driver rule in section 12.2. One answer: a member that every
  roster of the serial lists with the relay or the coordinator role and with one identity key stays a
  peer restricted to the control and sync ports, on the last key known for it, as for an expired record;
  and the error says which of its two cases it is. `TrustState::peer_standing` and the builder follow,
  and the pinned test changes.
- 2026-11-28, the `hopak-trust` half (`DESIGN.md` section 3.2, decision-log row 69): a member that
  every roster of the contested serial lists with the relay or the coordinator role and one identity key is
  a contested host. Its record stays in force (`TrustState::record`), `TrustState::peer_standing` gives
  `PeerStanding::ControlOnly` for it and, in the other direction, for every member it asks about, and
  `TrustState::contested_host(node)` gives its entry, which `members()` leaves out. A contested member that
  is no such host gets `PeerDrop::Contested` instead of `PeerDrop::NotAMember`, and
  `TrustState::withheld` tells a node whose own entry is contested from a revoked one. Open: the netmap
  builder of `hopak-core` still iterates `members()` only, so the pinned test
  `a_hub_that_two_rosters_of_one_serial_disagree_about_is_no_peer_of_any_node` passes unchanged; the
  builder, `NetmapError` and the driver rule of section 12.2 are the core half.
Closed 2026-11-28, the `hopak-core` half: every node holds a contested host as a peer restricted to the
control and sync ports on its last known key, and the host keeps its netmap with every member restricted in
turn; its spokes stay withheld. `NetmapError::Contested` is the error of a node whose own entry is contested
and that is no such host, and `NotAMember` that of a node no roster lists. Driver rule in section 12.2: on
`NotAMember` the devices are emptied, on `Contested` the last netmap is kept (`DESIGN.md` sections 3.2 and
12.2, decision-log row 75). The builder tells the two errors apart by `TrustState::peer_standing` of the
node about itself, not by `TrustState::withheld`, which names only entries of the roster with the lowest
hash: a member that only another roster of the serial lists is not in it, and is contested all the same
(`an_entry_that_two_rosters_of_one_serial_disagree_about_is_not_in_the_netmap`). The pinned test became
`a_hub_that_two_rosters_of_one_serial_disagree_about_stays_a_restricted_peer_in_both_directions`.

## #23 The netmap does not carry what three later parts need from the signed state

- Found 2026-11-28, by the integration review. Touches `hopak-core` (the netmap, the path manager, the
  control client, the DNS codec) and `hopak-host`.
- By `DESIGN.md` section 12.2 the path manager is handed the netmap (`Event::Netmap`) and nothing else of
  the signed state. `Netmap` and `MemberPeer` hold what the builder needed for peers, addresses and
  routes. They do not hold:
  - the key a static peer has announced, `next_wg_pub` of its record, which a node whose handshakes to
    that peer keep failing is to try (section 3.6, M5);
  - the `control_port` and the `sync_port` of the roster, and the listen ports of the node's own record,
    which the filter generator, the control client and a `DeviceSpec` need;
  - the DNS suffix and the names, which the responder of section 7.4 serves;
  - a member's `cap`, should section 3.2 come to act on it (#16).
  `grep -rn 'next_wg_key\|dns_suffix\|control_port' crates/hopak-core/src/netmap.rs
  crates/hopak-core/src/netmap/` finds nothing.
- Nothing is wrong today: no consumer exists, and a driver that holds the `TrustState` can read all of it
  there. It is written down so that the choice is made once. Two readers of one roster through two doors
  is how a peer's key and its port come to be read from different rosters across a change.
- A fix needs a sentence in section 12.2 on which it is, the netmap grows or those parts are handed the
  state beside it, before the path manager and the control client are built.
- 2026-11-29, `hopak-host`: the filter generator takes the control and sync ports and the node's own
  WireGuard port as a `FilterParams` value beside the netmap (`FilterParams::new(&Params, wg_port)`;
  decision-log row 88), so the driver reads them from the `TrustState` the netmap was built from. That is
  the second door this item warns of; it stays until the choice above is made.
- 2026-11-29, `hopak-core`: the control client reads the `TrustState` beside the netmap, by reference at
  each step, for its heads and for what the server lacks (decision-log row 102). It takes no port from the
  roster: the driver connects to the coordinator's `control_port` and hands the client a stream.

## #24 The helper that renders an error's cause chain has no shared home

- Found 2026-11-29. Touches `hopak-coord`, and every crate that logs an error: `hopak-kernel`, `hopak-host`,
  the agent and the CLI.
- The working agreement (`api-and-errors.md` §7) asks for one `sources` and `chain` helper, in the innermost crate
  that all of its callers can depend on. `hopak-coord` is the first crate that logs errors and has its own,
  `hopak_coord::chain` in `crates/hopak-coord/src/error.rs`. The adapters of ring 2 cannot depend on it, so
  they would write a second copy. `grep -rn 'fn chain' crates/` shows where they are.
- A fix needs a home every crate may use: `hopak-proto`, the one crate all others depend on, though it logs
  nothing itself, or a small crate of its own. Then `hopak-coord` uses it and drops its copy.
- #29, opened by a parallel change the same day, is the same problem seen from `hopak-kernel` and
  `hopak-host`; the two items should be closed together.

Closed 2026-11-29: `sources` and `chain` live in `hopak-proto` (`crates/hopak-proto/src/report.rs`, decision-log row 95); `hopak-coord` re-exports them and keeps no copy, and the kernel backend, the agent and the command line use them.

## #25 A `Notice` has no code for an object the rules refused

- Found 2026-11-29. Touches `hopak-proto` (`NoticeCode`), `hopak-coord` and the admin CLI.
- `DESIGN.md` section 13.3 defines `Ack`, `Conflict` and `Notice{overload, store cannot be written, upgrade
  required}`. A roster with a bad signature or an unknown signer, or a record that the record rules refuse, fits
  none of them. The coordinator answers it with `Notice` code 0 and the refusal in its text (decision-log row
  78; `a_lost_compare_and_swap_is_answered_with_the_winner_and_a_forgery_with_a_notice` in
  `crates/hopak-coord/tests/session.rs`). `NoticeCode::try_from(0)` fails, so a client that converts every
  code reads such a notice as an unknown code.
- A fix needs a code in section 13.3 and in `NoticeCode` (4, "refused"), which is a schema change of
  `hopak-proto`, and the coordinator then sends it instead of 0.
- 2026-11-29, `hopak-core`: the control client reads code 0 as `NoticeKind::Refused` and keeps a code it
  does not know as `NoticeKind::Unknown`, so it works today and keeps working when code 4 arrives.

## #26 The coordinator cannot take the control listener the agent hands over yet

- Found 2026-11-29. Touches `hopak-coord` and the agent (M2).
- By `DESIGN.md` section 4.2 the agent binds the TCP control listener and passes the descriptor over
  `/run/hopak-coord/agent.sock`, because the coordinator may not create IP sockets. Receiving a descriptor needs
  `SCM_RIGHTS`, and std's ancillary-data API is unstable on 1.100.1 (`unix_socket_ancillary_data`). Stable code
  needs `recvmsg` through `unsafe` and `libc`, which `hopak-coord` forbids, or a crate with a safe wrapper
  (`rustix` with its `net` feature, or `nix`, which the netlink crates already pull in). M1 needs neither, so the
  seam is not written: `grep -n SCM_RIGHTS -r crates/hopak-coord` finds nothing.
- A fix needs a dependency decision (a safe wrapper or a few audited lines of `unsafe`), a message on
  `agent.sock` that carries the descriptor, and a `TcpListener::from_std` for the coordinator's control
  sessions, with the peer check of section 4.2.
- 2026-11-29: decided in `DESIGN.md` section 4.2, decision-log row 104: `rustix` with its `net` feature on
  both sides, the frame `ControlListener{}` (field 14 of `Envelope`) with the descriptor in one `sendmsg`,
  `Ack` or `Notice` in answer, and `EADDRINUSE` on the agent's bind as the sign that the coordinator still
  holds a listener. The code follows in M2.
- 2026-11-30: done. The coordinator receives the descriptor through `recvmsg` (`crates/hopak-coord/src/handover.rs`), judges it (family, type, protocol, listening, port, and the coordinator host's app address once the roster names one), keeps the first and serves the TCP control stream from it (`control.rs`); the agent binds and sends it in one `sendmsg` (`bin/hopakd/src/handover.rs`, `CoordLink::send_listener`). `EADDRINUSE` is now judged by the holder's uid (decision-log row 112, #44).

Closed 2026-11-30.

## #27 `hopak admin init` has no way yet to give the coordinator its mesh

- Found 2026-11-29. Touches `hopak-coord`, the admin CLI and the package.
- The coordinator learns its mesh id and authority key from `hopak-coord init`, run as the user `hopak-coord`
  (decision-log row 79), because it cannot read them from an unverified roster. `DESIGN.md` section 15.1 step 3
  has `sudo hopak admin init` give roster 1 "to the agent and the coordinator" in one step. Run as root,
  `hopak-coord init` would create a database the daemon cannot write; nothing checks the user.
- A fix needs the CLI to run `runuser -u hopak-coord -- hopak-coord init …` (or `systemd-run --uid`) before it
  submits roster 1, or a message on `admin.sock` that carries the anchor, which is a schema change. Either goes in
  section 15.1.

Closed 2026-11-29: the owner chose the message. `Init{mesh_id, authority_pub}` is field 13 of `Envelope`, taken on `admin.sock` alone while the store holds no mesh (`StoreService::init`, `crates/hopak-coord/tests/session.rs`), and `hopak admin init` sends it before roster 1 (`DESIGN.md` sections 4.5, 13.3 and 15.1, decision-log row 90). `hopak-coord init` stays for a coordinator set up by hand.

## #28 The coordinator's audit table grows without bound, and a forged row is audited at every start

- Found 2026-11-29. Touches `hopak-coord`.
- Every refused object adds a row to `audit` with its envelope, up to 131,200 bytes, and nothing removes rows.
  Only members of `hopak-admin` and uid 0 reach the sockets, so the writers are trusted, but a broken agent that
  resends a refused object fills the disk. A row of `roster` that does not verify stays in the table
  (decision-log row 80) and is audited again whenever the state is rebuilt, at every start among others, so one
  forged row becomes one audit row per start.
- A fix needs a retention rule for `audit` (an age or a row count, written in section 4.5), and a mark on a
  stored row once it has been audited, which is a schema migration.
- 2026-11-30: control streams write no audit row for what they send. Refusals are logged with the node, the first of a session at WARN, and counted, and a stream is closed after 16 (decision-log row 107). Audit rows now come from the local sockets, from rows read back, and from the coordinator's own redemption events: at most three per invite, one more for a confirmed redemption whose first record waits, and one when that record is stored. A redemption row that fails verification is audited once and deleted. The retention rule is still open.

Closed 2026-12-04: `hopak-coord` schema v1->v2 migration adds `audited_hash` to `roster`, `record`, and
`freshness` plus `audit_by_mesh_id`, caps `audit` per mesh at `MAX_AUDIT_ROWS = 1_000` (FIFO eviction), and
deduplicates repeat audit entries across restarts (`crates/hopak-coord/src/store.rs`,
`crates/hopak-coord/tests/store.rs`).

## #29 The error-chain helper has no shared home, and two crates carry a copy

- Found 2026-11-29. Touches `hopak-kernel`, `hopak-coord`, and every later crate that logs or renders an
  error.
- `references/api-and-errors.md` §7 asks for `sources` and `chain` once, in the innermost crate all callers can
  depend on. The kernel backend needs `chain` to fill `WgError::Other` and has a private copy in
  `crates/hopak-kernel/src/error.rs`; `crates/hopak-coord/src/error.rs` has a public one. Neither can use the
  other: the coordinator is ring 3, and the kernel backend was limited to its own crate.
  `grep -rn "fn chain" crates/` shows them.
- A fix needs the helper in `hopak-core` (or `hopak-proto`, if a ring 0 crate is to log), and both copies
  replaced by it.

Closed 2026-11-29 together with #24: the kernel backend's private copy is gone; `WgError::Other` takes `hopak_proto::chain`.

## #30 `DeviceSpec` has no device MTU, so the kernel backend takes it when it is opened

- Found 2026-11-29. Touches `hopak-core` (`DeviceSpec`) and `hopak-kernel`.
- `DESIGN.md` section 5.6 fixes the device MTU of `hpk0` at the roster's `mtu` + 80 and that of `hpk-gw0` at
  `mtu`, and section 5.2 gives `DeviceSpec` the key and port only. `KernelBackend::open(device, mtu)` therefore
  takes the MTU (decision-log row 83), and a roster that changes `mtu` needs a new backend value before
  `configure` applies it. The engine's IP-side MTU of section 5.6 has the same need.
- A fix needs the owner's choice: an `mtu` field in `DeviceSpec`, set by the driver from the roster for both
  backends, or the MTU kept out of the port. With the field, `KernelBackend::open` loses its parameter.

Closed 2026-11-29: the owner chose the field. `DeviceSpec` has `mtu: u16`, set by the driver from `Device::mtu` of the netmap; `KernelBackend::open(device)` takes no MTU, and `configure` refuses one below 1280 before it touches the link (`DESIGN.md` section 5.2, decision-log row 89). The namespace tests of `hopak-kernel` pass with it.

## #31 `PeerStats` shows a handshake by its age only, so a new handshake cannot be told from a clock step

- Found 2026-11-29. Touches `hopak-core` (`PeerStats`) and `hopak-kernel`.
- `DESIGN.md` section 5.2 says the agent detects a new handshake by a change of the kernel's stamp.
  `PeerStats` carries `handshake_age` and nothing else, so the kernel backend turns the stamp into an age at
  each read (`crates/hopak-kernel/src/handshake.rs`) and the stamp never reaches the core. A wall clock that
  steps back by more than the age makes the age `None`, and one that steps forward makes it larger, which reads
  as an older session, never as a newer one; a new handshake shows only as an age that fell.
- A fix needs a decision on whether the path manager needs to see a new handshake at all. If it does,
  `PeerStats` gains a value that changes with each handshake (the stamp as a `WallTime`, or a count the backend
  keeps), and the model backend of the simulator gives it too.

## #32 Replacing table `inet hopak` empties the `pinned` set

- Found 2026-11-29. Touches `hopak-host` and, from M3, the path manager's pins.
- `LinuxHost::apply` replaces the table with one `nft -f -` file that declares, deletes and declares it
  again (`DESIGN.md` section 8.3, decision-log row 87). The new table's `pinned` set is empty, so a filter
  change during an upgrade exchange drops the pins of section 6.4 until they are written again; for up to
  their 2 s each, a pinned peer's relayed datagrams pass the input chain. Nothing in M1 writes a pin.
- A fix needs, before pins exist (M3): the filter's chains replaced without the set (a file that flushes and
  refills the chains and leaves the set alone), or the driver writing the live pins again after every
  table swap. Either is to be checked in the namespace rig together with row (c) of spike S2.

Closed 2026-12-04: `hopak-host` (`crates/hopak-host/src/filter.rs`, `src/nft.rs`) now applies table `inet
hopak` via non-destructive `nft -f -` transactions that idempotently declare the table/dynamic set and
atomically flush chains and static sets without `delete table inet hopak`, preserving live `@pinned`
elements and their remaining timeouts across reloads.

## #33 `setup --nm` writes a `NetworkManager` key that a later drop-in replaces

- Found 2026-11-29. Touches `hopak-host` (`setup::nm_drop_in`) and the `hopak` binary.
- The drop-in sets `unmanaged-devices=interface-name:hpk*` in `[keyfile]`. NetworkManager does not merge
  that key across files: a drop-in that sorts after `90-hopak.conf` and sets it too replaces ours, and the
  `hpk` interfaces become managed again. The doctor does not look at NetworkManager, so nothing would show
  it. The `[device-*]` sections with `managed=0` merge, but in which release they arrived was not checked.
- A fix needs the NetworkManager version of the target hosts checked: a `[device-hopak]` section with
  `match-device=interface-name:hpk*` and `managed=0` if it is supported there, and a doctor check that asks
  `nmcli -t -f DEVICE,STATE device` whether `hpk0` is unmanaged.

## #34 The frame decoder keeps a copy of a partial local frame, which may hold a spoke's preshared key

- Found 2026-11-29. Touches `hopak-proto` (`frame::FrameDecoder`) and `bin/hopakd` (`local::FrameReader`).
- The agent's local socket carries `SpokePsk` (`DESIGN.md` section 13.6). `FrameReader` reads into a buffer that
  wipes itself and wraps each finished frame in `Zeroizing`, and both ends wipe the `psk` field once used. A
  frame that arrives in pieces is assembled inside `FrameDecoder`, whose buffer is a plain `Vec` that is not
  wiped, so a copy of the key can stay in the agent's freed memory. The socket is root's alone, so the copy is
  in a process that holds the key anyway.
- A fix needs `FrameDecoder` to wipe its buffer when a frame is taken out and when it is dropped (a few lines
  with `zeroize`, which `hopak-proto` already links).

Closed 2026-12-04: `bin/hopakd/src/local.rs` replaces `FrameDecoder` on `agent.sock` with
`SecretFrameDecoder`, which uses a pre-sized `Zeroizing<Vec<u8>>` partial-body buffer (zero reallocation,
redacted `Debug`, wipes on clear, EOF, and drop) and wipes read slices immediately after copying.

## #35 A member known by name alone would reach the kernel with a keepalive and no endpoint

- Found 2026-11-29. Touches `bin/hopakd` and, from M2, the path manager of `hopak-core`.
- `DESIGN.md` section 12.2: a static peer the roster knows by name alone leaves the differ with a keepalive
  and no endpoint, and must not reach a kernel device like that; the path manager fills in a resolved name, a
  relay handle or the cached endpoint. The M1 agent has no path manager and hands the `DeviceSync` lists to the
  kernel as they are. On the hub of M1 no member peer exists, so nothing reaches the kernel that way; a second
  member (M2) would.
- A fix needs the path manager between `DeviceSync` and the backend, as section 12.2 has it, or, until then,
  the agent holding such an `Upsert` back.

## #36 `status` and `doctor` show part of what section 15.5 lists

- Found 2026-11-29. Touches `bin/hopak`, `bin/hopakd` (the status document) and `hopak-host`.
- `hopak status` shows the node, the roster serial and its alarms, the coordinator, the cache, the peers with
  endpoint, handshake age, counters and the gateway-visible mark, and the spokes with expiry, renewals and
  whether their key is held. It shows no freshness (M5), no open invites (M2), no backup age (M5) and no path
  or relay (M3). `hopak doctor` runs the checks of `hopak-host` (kernel, forwarding, ufw, nft, IPv6 on
  `hpk0`, LAN address) and adds the agent's state; the LAN address is judged against none recorded, because
  nothing records one yet, and there is no check of the clock, the home name, the boot passphrase or the
  snapshot placement.
- A fix needs a place where the LAN address the router forwards to is recorded (`agent.toml` or the roster),
  and the remaining checks, each with its milestone.

## #37 Every node record of version one carries a gateway key and port

- Found 2026-11-29. Touches `bin/hopakd` (`record::sign`).
- The agent signs its first record at `init`, before the roster that gives it its roles exists, so it always
  sets `gw_pub` and `gw_port` (`DESIGN.md` section 13.2 lets a record carry them or not). On the hub of M1 that is
  right. A member without the gateway role (M2) would announce a gateway key that nothing uses, and a node that
  gains the role later needs it there already.
- A fix needs a sentence in section 13.2 on whether a record carries the gateway key always or only with the
  role, and, for the second, the agent signing a new record when its roles change.
- 2026-11-29: decided in `DESIGN.md` section 13.2, decision-log row 105: every record of version one carries
  the gateway key and port. The agent already does so; this item closes when the M2 agent work lands.
- 2026-11-30: the M2 agent signs `gw_pub` and `gw_port` for every role (`bin/hopakd/src/record.rs`).

Closed 2026-11-30.

## #38 A roster the CLI recorded in `last-signed` and the agent did not take blocks every later change

- Found 2026-11-29 by the review of milestone 1. Touches `bin/hopak` (`admin::Session::sign_and_hand`) and
  `DESIGN.md` sections 3.2 and 4.6.
- The CLI records serial N in `last-signed` before it hands roster N to the local agent, as section 3.2 asks,
  and keeps no copy of the signed roster. When the agent refuses it, times out before applying it, or cannot
  cache it (a full disk, which the agent now answers with `Notice` code 2), the agent holds N - 1 and every
  later command signs N again with other content (its `issued_at` differs) and is refused with "signed here
  already". Nothing can resubmit roster N, so the owner is stuck until `last-signed` is edited by hand.
  `a_wrong_passphrase_or_a_conflicting_last_signed_signs_nothing` in `bin/hopak/tests/admin.rs` shows the
  refusal.
- A fix needs a decision in section 3.2: keep the signed bytes of roster N beside `last-signed` and hand them
  to the agent again when it holds N - 1 (they are the same roster, so no rule is broken), or let a command
  that finds the agent at N - 1 and no copy of N sign N again after the owner confirms that roster N reached
  nobody.

Closed 2026-11-29: the owner chose the first option (`DESIGN.md` sections 3.1, 3.2 and 4.6, decision-log row 99).
The CLI writes `last-signed.roster` (0600, the roster as signed) before `last-signed`, and a command that finds
the agent below `last-signed` hands it that copy again, once it verifies and matches the serial and hash, before
it signs anything; a missing or mismatched copy stops the command. Tests:
`a_roster_signed_here_that_the_agent_lost_is_handed_to_it_again_before_anything_is_signed` and
`a_copy_that_is_not_the_roster_last_signed_names_is_not_handed_out` in `bin/hopak/tests/admin.rs`.

## #39 The WireGuard dump parser leaves copies of the keys in memory it frees

- Found 2026-11-29. Touches `hopak-kernel` and its dependency `netlink-packet-wireguard` 0.5.1.
- `netlink-packet-wireguard` parses a dump into `Vec`s it grows with `push` (`parse_attributes`, the peer and
  allowed-address lists). A growing `Vec` copies its items to a new buffer and frees the old one, so the
  device's private key and the peers' preshared keys can stay in freed heap memory of the agent; an error in
  the middle of a parse drops the half-built values unwiped as well. The backend wipes every parsed value it
  holds (`Replies`), its own messages are built without growing (`message::PEER_ATTRIBUTES`), and replies to
  an earlier request are no longer parsed at all, but the parser's own buffers are out of its reach. The same
  parser indexes `payload[0]` for `WGALLOWEDIP_A_CIDR_MASK`, a panic on an empty attribute that only the kernel
  could send (the socket is connected to the kernel).
- A fix needs a parser of our own for the dump (the attribute layout is small and fixed), or a change upstream
  that reserves its lists and wipes on drop.

Closed 2026-12-04: `crates/hopak-kernel/src/dump.rs` replaces `netlink-packet-wireguard`'s dump parser with
a dedicated zero-secret-copying netlink parser that walks raw NLAs directly inside the `Zeroizing` receive
buffer, skips `WGDEVICE_A_PRIVATE_KEY` and `WGPEER_A_PRESHARED_KEY` unread, fixes empty
`WGALLOWEDIP_A_CIDR_MASK` handling, and wraps temporary PSK buffers in `message::update_peer` with
`Zeroizing`.

## #40 The upgrade exchange of section 6.4 still describes what spike S2 refuted

- Found 2026-11-29 by spike S2 (`spikes/s2-nested/RESULTS.md`, decision-log row 101). Touches `DESIGN.md` section 6.4
  and the path manager in `hopak-core` (M3), which does not exist yet.
- The pseudo-code and the "Cost" paragraph of section 6.4 still describe three behaviours that S2 measured otherwise:
  the loss bound omits the peer's relayed traffic dropped during `PIN_SETTLE`; a one-way path costs two `T_PIN`, not
  one, and leaves the prober roaming onto the dead endpoint; and `attempt` writes `SetEndpoint` where it must write
  `SetEndpointIf{expect: relay handle}`, which overwrote a correct roam behind Linux masquerade in 2 of 20 runs.
- A fix needs section 6.4 rewritten to row 101 (responder keeps its first `pin_until`; its fallback `Probe` carries
  round and step so the prober skips the pair too; `SetEndpointIf` in `attempt`; the corrected bound) before the
  path manager is built, and the S2 harness kept as its acceptance test.

Closed 2026-12-05: `DESIGN.md` section 6.4 was rewritten to row 101's corrections (rows 153 and 156: `SetEndpointIf`
in `attempt`, unrenewed `pin_until`, step-0 fallback `Probe` naming the prober's `txid`, and updated Cost paragraph),
implemented in `hopak-core::path`, and verified across 10,000 seeds in `hopak-sim`.

## #41 The agent's coordinator stream duplicates the control client, and its back-off exceeds 60 s

- Found 2026-11-29, while the control client was built. Touches `bin/hopakd` (`coord.rs`, `agent.rs`) and
  `hopak-core` (`control`).
- `bin/hopakd/src/coord.rs` has its own `heads` and `missing`, which `hopak_core::control` now holds
  (`control::heads` and the client's reconciliation, decision-log row 102), so the two can drift apart.
  `grep -n 'fn heads\|fn missing' bin/hopakd/src/coord.rs crates/hopak-core/src/control/reconcile.rs`
  shows both. The agent's pause before a reconnect is `backoff + jitter(backoff / 4)` with `backoff` up to
  60 s (`link_failed` in `bin/hopakd/src/agent.rs`), so it reaches 75 s, where section 4.2 says 1 to 60 s.
  Its local-socket status also re-sends `Hello` (rows 93 and 98), which the client does not do on any form.
- A fix needs the agent to drive `ControlClient` with `Form::Unauthenticated` on the local socket and
  `Form::Member` on the TCP stream, with `control::Backoff` between sessions, and to drop its copies. It
  also needs `status` to read the server's heads in a way that does not depend on a second `Hello`, such as
  the heads the client keeps, which the client would then expose.
- 2026-11-30: the TCP half is done. The member's TCP control stream drives `ControlClient` in `Form::Member` with `control::Backoff` (`bin/hopakd/src/control.rs`, `agent/remote.rs`). The local half stays: `agent.sock` still uses `coord.rs`'s `heads` and `missing` and its own back-off of up to 75 s, and `status` sends a second `Hello` (row 98). Moving it to `Form::Unauthenticated` means `status` reads the client's belief (`server_serial`) instead of a fresh answer, which changes row 98, and the M1 rigs check that status.

## #42 The first endpoint of a member without a static candidate is an interim rule

- Found 2026-11-29. Touches `bin/hopakd` (`endpoints.rs`, `devices.rs`), `hopak-host` (`lan_addresses`) and
  the path manager (M3).
- Until the path manager exists, the agent fills `initial_endpoint` with the first local endpoint of the
  member's record, and writes it with one `SetEndpoint` when a fresh snapshot shows the peer with no endpoint
  (decision-log row 110). "First" is the order of the member's host adapter, not reachability, and nothing
  falls back to the next one.
- The list comes from `LinuxHost::lan_addresses`, which includes rotating IPv6 temporary addresses (at most one
  record a minute) and has a boot-time gap: a scan before the LAN is up publishes nothing until the next 60 s
  scan.
- Updated 2026-12-02 (decision-log row 139): "first" was sort order (IPv4 before IPv6, lowest first), and
  `lan_addresses` had no link-up filter, so on the owner's hub a down `docker0` came first and no join reached
  the coordinator. It now keeps links that are up and running, leaves out the bridges and links of containers
  and virtual machines, and puts the addresses of the default route's interfaces first, each group in rising
  order.
- A peer that exists without any endpoint gets its `SetEndpoint` after a fresh snapshot. An authenticated packet
  between the snapshot and the write is overwritten, and the peer's next packet moves it back (C1). The
  coordinator host publishes too, as part of the interim rule (row 111).
- With no static endpoint on either side, both directions have keepalive 0 (section 5.7). The hub learns a second
  host's endpoint only from that host's own traffic, so behind NAT the mapping may lapse between the client's
  55 s pings. A host off the hub's LAN needs a static endpoint on the hub's roster entry.
- A fix needs the path manager (relay handle, probing every candidate) and, in `hopak-host`, address flags in
  `lan_addresses`, to leave out temporary addresses; link state is there since row 139.

## #43 A newcomer holds no record of the coordinator host

- Found 2026-11-30. Touches `bin/hopakd` (`upstream.rs`, `agent/remote.rs`) and the join flow (M2).
- An enrolment stream delivers rosters only (section 4.2), so a newcomer holds no record of the coordinator host.
  `upstream::choose` then gives `NoRecord`, and the netmap has no hub peer. The join flow must take the
  coordinator's key and endpoints from the token (`Token.coordinator.wg_pub`, the introducer's endpoints), and
  handle the `Form::Enrolment` arm of the driver's signing, which today ends the session.
- 2026-11-30: built in `bin/hopakd` (`join.rs`, `agent/enrol.rs`, `upstream.rs`). The token's coordinator key and
  endpoints serve the bootstrap peer and the member binding only until the join is over (`progress joined` in the
  `join` file), then never again.

Closed 2026-12-05: implemented per decision-log row 114 (`bin/hopakd/src/{join.rs,agent/enrol.rs,agent/remote.rs,upstream.rs}`)
and verified in `bin/hopak/tests/sim.rs` and `tests/m2-netns.sh`.

## #44 Control port squatting

- Found 2026-11-30. Touches `bin/hopakd/src/handover.rs`, the coordinator and the roster defaults.
- `control_port` 8765 is unprivileged. While no listener exists (at boot before the agent's first bind, and 1 to
  60 s after a coordinator restart), any local user can listen on `[::]:8765`, or on the app address with
  `IPV6_FREEBIND`.
- The agent detects and reports it (decision-log row 112) but cannot evict it. Members' streams then reach the
  squatter. It can read their `Hello` and `Auth`, fetch their roster path and records with a `Challenge` without
  heads, and withhold rosters, revocations included. It can forge nothing.
- Options: a default `control_port` below 1024 (the agent holds `CAP_NET_BIND_SERVICE`); or the agent keeps its
  copy and sends a duplicate at each stream, which changes row 104.

## #45 Tokio's short-read rule on Unix streams that carry `SCM_RIGHTS`

- Found 2026-11-30. Touches `hopak-coord` (`session.rs`, `handover.rs`).
- Tokio's `AsyncRead` treats a short read on a Linux Unix socket as "drained", but a read that ends at an
  `SCM_RIGHTS` message is short with data still queued, so frames after a descriptor stalled. Both daemon sockets
  now read through `readable()` and `try_io` (`recv_unix`). `session::serve` over `AsyncRead` still has the rule
  and says so in its docs; the daemon uses `serve_unix`.
- A fix is not needed while nothing else passes descriptors; a test that pushes frames after a descriptor through
  `session::serve` would show it.

## #46 The control stream's bounds hold per session, not per time

- Found 2026-11-30. Touches `hopak-coord` (`control.rs`).
- A node that reconnects in a loop writes an INFO "authenticated" line and up to two WARN lines per session, and
  costs up to 16 store requests per session. A `Conflict` is not counted. A local process on a member node owns
  that node's source address, so it can hold the node's two handshake slots and keep its own agent out.
- A limit per node over time is not built.

## #47 A newcomer's bootstrap tunnel has no host half

- Found 2026-11-30. Touches `hopak-host` (`state.rs`, `filter.rs`) and `bin/hopakd` (`devices.rs`).
- `HostState` exists only through `from_netmap`, and a newcomer has no netmap. `Devices::bootstrap` applies the
  WireGuard half and then returns `DeviceError::BootstrapHost`, so `control_ready` stays false and an agent with
  kernel devices never opens its enrolment stream. `tests/m2-netns.sh` case 1 cannot pass.
- Until this is fixed, no attempt of an agent with devices ever ends, so `ended()` never runs: such a join never
  fails, and `hpk0` keeps the invite key and the bootstrap keepalive past `not_after`.
- Fix: a `HostState` for the bootstrap tunnel (the app address on `hpk0`, a route to the coordinator host's app
  /128, a filter that lets the agent's control stream out and its replies in), merged with the netmap's while the
  bootstrap peer is kept beside a netmap, and taken away when a failed join retires `hpk0`.
- Closed 2026-11-30: `hopak-host` gains `BootstrapHost`, `HostState::bootstrap` and `with_bootstrap`, and
  `LinuxHost::withdraw`; while no table of the agent's is in force, `apply` writes the table before any link comes
  up. `Devices::bootstrap` applies the host half after the WireGuard half, `retire_bootstrap` withdraws it, and a
  failed join is recorded in the join file (decision-log row 117). `tests/m2-netns.sh` case 1a and 1b pass;
  `crates/hopak-host/netns-test.sh` and `bin/hopakd/netns-test.sh` cover bootstrap, netmap beside the tunnel,
  netmap, withdrawn, a refusing `nft`, and packets.

## #48 Corners of the newcomer's join

- Found 2026-11-30. Touches `bin/hopakd` (`join.rs`, `agent/enrol.rs`).
1. An agent restarted before the pinned roster was cached holds no roster. It judges the invite by the token's
   `not_after`, and a member stream may not send the pinned roster first.
2. A join whose redemption may be held never reaches `failed`: every join restored without a recorded `Ack`,
   and every join with an `Enrol` answered by neither an `Ack` nor a `Notice`. A real refusal whose answer was
   lost, or a lapse with nothing stored, leaves it `enrolling` on the mesh key. A possible bound is `not_after`
   plus the coordinator's 24 h hold of unconfirmed redemptions (see #57). Reproduced by `bin/hopak/tests/sim.rs`
   (an agent restarted before any `Enrol`, without the token: `enrolling` on the mesh key 120 s after the CLI
   gave up, with no redemption anywhere). Bounded 2026-11-30 (row 120): such a join fails at the end of the last
   call after `not_after` + 25 h (sim scenario agent-before-enrol). Until then it runs on the mesh key with
   nothing stored, and `hopak join` exits 1 at the lapse while its agent could still become a member.
3. A failed join is recorded (`progress failed`) and stays failed after a restart. A failed or abandoned join
   leaves an initialised node that refuses another token, so joining again means wiping the state directory.
   They fail at the end of the last call after the deadline (row 120).
4. A lapsed same token after a restart answers `LocalJoinStarted` and resumes nothing.
5. If a join-file write fails and a restart follows before the retry, the join resumes from the previous step. A
   missed `joined` brings the token's coordinator key back for that run if the host's record is gone by then.

## #49 The agent keeps an enrolment in `waiting_for_confirmation` after the coordinator dropped its redemption

- Found 2026-11-30. Touches `bin/hopakd` (`join.rs`).
- `hopak join` gives up 24 hours after the invite lapsed, when the coordinator drops a redemption no roster
  confirmed. The agent's own enrolment does not turn `failed` then, so `hopak status` shows it waiting for good.
- Reproduced by `bin/hopak/tests/sim.rs` (a confirmation after the coordinator's 24 hours). The bound of #57
  would end it.
- Closed 2026-11-30 by row 120: a waiting enrolment fails at the end of the last call after its deadline, an hour
  and five minutes after the coordinator's drop, and `hopak join` reports the agent's failure (sim scenario
  too-late).

## #50 `hopakd` may dump core with its keys

- Found 2026-11-30. Touches `bin/hopakd` (systemd unit, `main`).
- The agent holds the identity, mesh and gateway keys and the spoke PSKs, and release builds abort on a panic.
  With `fs.suid_dumpable` at 2 and systemd-coredump, a core is stored. The CLI sets `RLIMIT_CORE` to 0 and makes
  itself non-dumpable (`hopak::runner::no_core_dumps`); the agent's unit file has no `LimitCORE=0` and the agent
  does neither.

Closed 2026-12-04: `hopakd::no_core_dumps()` sets `RLIMIT_CORE = 0` and `PR_SET_DUMPABLE = 0` via `rustix`
at `bin/hopakd/src/main.rs` startup before loading keys or files, and `bin/hopakd/systemd/hopakd.service`
sets `LimitCORE=0` (tested in `bin/hopakd/src/lib.rs`).

## #51 Removing the last IPv4 address from `hpk0` drops every IPv4 route through it

- Found 2026-11-30 in `hopak-host`'s namespace tests. Touches `hopak-host` (`netlink.rs`).
- When the last IPv4 address of an interface is deleted, the kernel flushes every IPv4 route through that
  interface, other protocols' included (`fib_disable_ip`). A host-state change that takes `hpk0`'s IPv4 address
  away therefore removes a static IPv4 route through `hpk0` that is not ours, against section 7.3's "keeps what
  is not ours".
- No transition in normal operation reaches it: a netmap always has an IPv4 address, and the tunnel follows a
  netmap only after a restart whose cache was lost, of a node that is confirmed but holds no record of the
  coordinator host yet. A withdrawal after a netmap, or a future netmap without IPv4, would.

## #52 The agent's status names no invites

- Found 2026-11-30. Touches `bin/hopakd` (`status.rs`) and `bin/hopak` (`status.rs`).
- Section 3.4 says "status lists open invites". `hopak status` reads `invites: [{"name", "node_id",
  "not_after"}]` (every invite of the roster in force; the CLI filters them by its clock), but the agent does not
  send it. Until it does, the text shows only the node ids of the netmap's invite peers, on the hosts that hold
  them.

## #53 Every admin command wants `--force` once the roster lists a second agent node

- Found 2026-11-30. Touches `bin/hopak` (`admin.rs`) and peer sync.
- The milestone-1 stale-base check (section 4.6) counts every other member as a node with no exchanged head.
  After the first `confirm`, every signing command, a second `invite` included, needs `--force` until the agent
  reports the heads it exchanged, which needs peer sync. `confirm` of an existing member makes the check only when
  it signs.
- 2026-11-30: `policy apply` and `node set` join the commands that want `--force`; `node set` wants it also for an
  unchanged value, since the check comes first, as in `spoke add`.
- 2026-11-30: peer sync is built. Signing commands want `--force` only by decision-log row 132: when the agent
  has received no `Head` since it started from any other agent node of the base, or one of them announced a
  higher serial or another roster of the base's serial. The rigs' `policy apply` and `revoke` (cases Pb and 5)
  and the simulation's `spoke add` and `revoke` run without it. After an agent restart that kept the WireGuard
  sessions up, the check wants `--force` for up to 60 s (#75). The "coordinator just restored" clause moves to
  #71.

Closed 2026-11-30: decision-log rows 129 to 132; `bin/hopak/src/admin.rs` (`PeerHeads`, `StaleBase`).

## #54 The in-process simulation lacks seams for randomness and one clock

- Found 2026-11-30 by `bin/hopak/tests/sim.rs`. Touches `bin/hopakd`, `bin/hopak` and `hopak-coord`.
1. The agent draws keys, hello nonces and back-off jitter from getrandom (`state::random`, `control::jitter`,
   `jitter` in `agent.rs`); the CLI draws the authority key, the mesh id and the invite seed from it. Only the
   coordinator's nonces take a seed (`Nonces::from_fn`), so a path through a back-off does not repeat. DESIGN.md
   section 12.2 says seeds are parameters.
2. `admin init` reads `wall_now()` directly (`bin/hopak/src/admin.rs`), not the `Runner` clock.
3. Three clock types for one seam: `hopak_coord::Clock` is a plain `fn() -> WallTime`, which forced a
   thread-local in the simulation; `hopakd::WallClock` and `hopak::runner::Clock` are
   `Arc<dyn Fn() -> WallTime + Send + Sync>`.
4. The hub's netmap is visible only through `status`, one coordinator round trip per request.
5. `bin/hopak/src/runner.rs` says paused time's auto-advance can fire the 10 s and 20 s socket timeouts while a
   daemon works on a blocking thread; in Tokio 1.54 it cannot (the simulation's ticker experiment).
- 2026-11-30: items 1, 2, 3 and 5 done (DESIGN.md row 119); `tests/sim.rs` runs 16 seeded scenarios with
  byte-identical traces. Still from the operating system: the authority key's sealing salt and nonce, and spoke
  keys and PSKs. Item 4 stays open.
6. The simulation stands in for the control listener's hand-over (row 104) with the hub agent's reconnect, so a
   hand-over regression is caught only by `bin/hopakd/tests/handover.rs`. Playing it in the simulation needs a
   seam for the agent's bind of the listener and the coordinator's check of it, or a namespace.
7. An agent without devices shows its plan, not what it applied, so the simulation cannot see a key switch that
   `hpk0` never applied before a connect.

## #55 A node that loses the gateway role keeps `hpk-gw0` and its spokes

- Found 2026-11-30. Touches `bin/hopakd` (`devices.rs`, `Slot::try_apply`), and perhaps `hopak-kernel` (a link
  delete).
- When the netmap has no spoke device, `Slot::try_apply` returns `Ok(0)`: `hpk-gw0` keeps its key, its spoke
  peers with live sessions, and its addresses. Its routes go, and the input chain no longer counts it as the
  node's own, so a former spoke's packets to the node meet the mesh-source drop.
- Its forwarding flags are cleared when the role goes within a run (DESIGN.md row 118). They stay on when the
  role went across a restart, including the window where `after_change` writes the cache before the host apply,
  a device step that fails before the host apply, and a global switch that turns them on again.
- Since row 118 the forward chain names `hpk-gw0` on every node, so what a former spoke sends meets the final
  drop; this is checked with packets in `crates/hopak-host/tests/netns.rs` (without it, both address families
  reached the LAN). `doctor` on such a node warns of the flags.
- Not covered: after a failed join, `withdraw` removes table `inet hopak` entirely, so a `hpk-gw0` left by an
  earlier membership has no forward chain.
- A fix: empty `hpk-gw0` when the netmap has no spoke device, and on withdraw; or delete the link through a new
  backend operation (row 117 has none).

Closed 2026-12-04: `Slot::try_apply`, `Devices::apply_keeping`, and `Devices::retire_bootstrap` in
`bin/hopakd/src/devices.rs` now empty `hpk-gw0`, remove all spokes, clear configured state, and tear down
userspace QUIC gateway endpoints cleanly when `netmap.gateway()` is `None` or on withdrawal.

## #56 The table check sees only that table `inet hopak` exists

- Found 2026-11-30 in review. Touches `hopak-host` (`Nft::list_table`, `LinuxHost::apply`).
- A table whose chains were flushed or edited, for example `nft flush chain inet hopak forward`, counts as in
  force until the text changes. On a gateway the flags then forward through an empty chain whose policy is
  accept. Between a flush and the next apply (up to the 60 s rebuild) nothing notices; the link monitor of
  section 6.8 or an `nft monitor` could.
- A fix: compare the listed rules with the generated text per chain, or at least their count, and rewrite on a
  difference. `nft` prints sets reordered, prefix runs joined and ICMP types by name, as `same_rules` in the
  namespace tests shows.

## #57 A revoked or abandoned newcomer never stops joining

- Found 2026-11-30 by `bin/hopak/tests/sim.rs` (a revoked invite). Touches `bin/hopakd` (`join.rs`,
  `Enrolment::ended`, the rebuild).
- The hub drops the invite peer before the coordinator ends the enrolment stream, so a newcomer whose invite is
  revoked never receives that roster or the ending `Notice`. It keeps roster 2 and its bootstrap tunnel and
  alternates invite-key and mesh-key attempts until the lapse (in the simulation from 8 s to 298 s after a
  revoke at 1 s), then tries the mesh key alone, every 60 s or less, for good. `hopak join` waits its 24 hours.
  Section 3.4 says a node "the roster lists as neither … holds none", but this node can never see that roster.
- Proposed fix: fail an active join at `not_after` plus the coordinator's 24 h hold (`REDEMPTION_HOLD`) and retire
  the tunnel. That also bounds #48 item 2 and #49.
- Closed 2026-11-30 by DESIGN.md row 120: a join that no roster confirmed fails at the end of a five-minute last
  call after its deadline, `not_after` + 24 h + 1 h, and retires the tunnel through the failed join's withdraw.
  Shown by `bin/hopak/tests/sim.rs` scenario revoke and by `bin/hopakd/tests/join.rs`. In the scenario the
  clocks step to 150 s before the deadline, no whole number of the agent's ticks, so only the agent's wakes put the
  failure within a second of its due second, by the agent's stamp and the test's clock. Afterwards bootstrap is
  null and no attempt follows, also after a restart.

## #58 Loose ends of the join deadline

- Found 2026-11-30. Touches `hopak-proto`, `bin/hopak` (`enrol.rs`, `join.rs`), `bin/hopakd` (`join.rs`,
  `status.rs`, `systemd/hopakd.service`).
1. `REDEMPTION_HOLD` lives in `hopakd`, which the CLI re-exports, and in `hopak-coord`, held equal by
   `bin/hopak/tests/invite.rs` and `sim.rs`. It is a protocol fact; its single home would be `hopak-proto`.
2. `confirm` of a lapsed invite ends with "connects as a member about 10 s from now" even when the newcomer is
   offline. It could say that the newcomer must come back by `not_after` + 25 h by its clock (plus its last
   call), and that `revoke` removes a member that never comes.
3. A node that holds a confirming roster but has no member session yet has no deadline. If it is revoked then, it
   retries like any revoked member that never received its revocation.
4. After a restart a failed join shows the generic reason; the join file does not record why it failed.
5. A clock wrong at boot for longer than the last call still fails a join for good. The unit is ordered after
   `network.target` only; ordering it after `time-sync.target` (where systemd-time-wait-sync runs), or checking
   the kernel's synchronisation state (adjtimex `STA_UNSYNC`) before persisting a deadline failure, would close
   it. The margin also assumes skew under an hour, and `doctor`'s clock-skew check (section 15.5) is not built.
6. Accepted: a confirmed newcomer cut off through its whole last call, or one that boots past its deadline and
   whose network needs more than five minutes, fails for good. So does a host suspended inside its last call: it
   fails at its first wake with no fresh attempt. A restart inside a last call starts a new one, so a boot loop
   extends it.
7. Row 107: when the record rules refuse the first record of a confirmed redemption, the hub holds no member peer
   for the node. Its last call finds nothing and it fails, while the coordinator keeps the redemption and the
   owner sees a member that waits.
8. `status` shows neither the deadline, nor the last call, nor whether the agent counts the join confirmed.
   `hopak join` counts its own bound from its own first reading past the deadline, so an agent restarted later
   than that may still be in its last call when the command gives up; the command then says what the agent last
   showed. Its "lists this node as member" message reads `node.name`, which is looked up by node id alone, so a
   rival's member entry shows the same way.

## #59 The agent's status does not say which policy and filter are in force

- Found 2026-11-30. Touches `bin/hopakd` (the status document), `bin/hopak` (`status`, `policy apply`).
- Section 8.2 says `status` shows the compiler's fault (`Netmap::policy`: `compiled` and `fault`). The status
  document carries neither the fault nor anything that names the policy or the table in force (a hash of the
  text, when the table was written). It does carry `apply_error`, the chain of a device or host-state failure that
  the agent keeps retrying, and `policy apply` reports it as "this host may still enforce the filter of an older
  roster, without the change above". But `apply_error` says neither which part failed nor whether the table was
  written before the failure, and a clean status does not say which text the table holds. A policy in force that
  cannot be used shows only through `policy check`.
- The CLI's tests derive the hub's table from the agent's verified state (`build_netmap`,
  `HostState::from_netmap`) rather than reading it from the agent, and the test agent has no devices, so the line
  `policy apply` prints for devices that did not take the roster is tested only as a function of a status
  document, and its call from `apply` is not tested. `apply` exits 0 in that case, as `spoke rm` and `revoke` do.
- A fix: the fault (its chain), and a hash of the filter text with its write time, in the status document; shown
  by `status` and compared by `policy apply` with the roster it signed, which can then exit with status 1 when the
  change is not in force on this host.

## #60 The spoke engine is outside the gate and the licence check

- Found 2026-11-30 while recording spike S5 (DESIGN.md rows 125 and 126). Touches `ios/spoke-engine`.
- `ios/spoke-engine` is a Cargo project outside the workspace, like `ios/rust-probe`, so `gate.sh` and
  `cargo deny` do not see it: its lint wall and its dependency licences are unchecked.
- It uses crates section 12.3 does not list: `base64` (12.3 says "No base64 crate"), `libc` and `ipnetwork`,
  and builds its own Linux test TUN with `TUNSETIFF` rather than `tun-rs`.
- A fix: a gate step (or a `cargo deny` run) for the iOS Rust projects, and either an amended 12.3 or the
  workspace's own base64 code.

Closed 2026-12-04: `.claude/skills/rust-dev/scripts/gate.sh` now runs `cargo fmt`, `cargo clippy -D
warnings`, and `cargo test` on `ios/spoke-engine` as part of the workspace gate.

## #61 After a gateway restart an idle phone stays unreachable for about 165 to 200 s

- Found 2026-11-30 by spike S5 (`spikes/s5-gotatun/RESULTS.md` sections 3 and 5; DESIGN.md section 5.2, row 125).
- GotaTun applies REKEY_AFTER_TIME on send only after data, so an idle spoke whose gateway restarted shook hands
  again only at a session age of about 165 s, and up to about 200 s if it had received nothing. The stock app
  behaves alike in kind.
- Section 6.6's static reselection (step 4) reads a handshake age of 180 s or more as "no valid session"; beside a GotaTun
  initiator that age is normal for up to 20 s, so reselection may dwell `HUB_ROTATE` on a healthy peer.
- A mitigation, not built: force a handshake when keepalives go unanswered.

## #62 The engine's outer IPv4 packets carry DF

- Found 2026-11-30 by spike S5 (`spikes/s5-gotatun/RESULTS.md`; DESIGN.md section 5.6).
- On Linux the engine's UDP socket defaults to `IP_PMTUDISC_WANT`, so its outer IPv4 packets carry DF (12 of 12),
  while the kernel's do not (0 of 12). Section 5.6 counts on fragmentation of relayed non-TCP packets of 1201 to
  1280 bytes on a smaller path. Darwin's default is not checked.
- A decision: set `IP_PMTUDISC_DONT` (or the Darwin equivalent) on the engine's sockets, or change 5.6.

## #63 The extension resolves the hub's name differently from section 6.2

- Found 2026-11-30. Touches `ios/Sources/HopakTunnel` (`EndpointResolver.swift`) and DESIGN.md section 6.2.
- Section 6.2 says names resolve with flags 0, at start and on every network change. The spoke-mode extension
  calls `getaddrinfo` with `AI_ADDRCONFIG` and a family preference, at start, on every path change and, for a
  name, every 5 minutes (row 128). Either is defensible (`AI_ADDRCONFIG` drops families the device has no address
  for, which NAT64 needs); the two should agree before the mesh engine reuses the code.

## #64 Which memory metric the S5 gates mean

- Found 2026-11-30 by spike S5 (`spikes/s5-gotatun/RESULTS.md` section 7; DESIGN.md section 11.2).
- The 32 MiB peak and 20 MiB retained gates of S5 name no metric. On the live heap of a counting allocator every
  run passes; by RSS on Linux, which keeps the pages glibc freed, four of four two-way floods and two of three
  uploads keep more than 20 MiB. On the device the measure is `phys_footprint`, and the test gate of section 11.2
  is 30 MiB, not 32.
- A decision: name the metric of each gate, and align the 30 and 32 MiB figures.

## #65 A local user who binds the in-band port or the sync port first takes the node out of gossip or peer sync

- Found 2026-11-30. Touches `bin/hopakd` (`agent/peers.rs`, `peers.rs`), the roster defaults and `inband::PORT`
  (section 13.4).
- UDP 8766 and the roster's `sync_port` (8767) are unprivileged. While the agent holds neither (at boot before
  its first apply, during a restart, after `hpk0` is made again), any local user can bind `[::]:8766` or
  `[::]:8767`, or the app address with `IPV6_FREEBIND`, and the agent's bind fails with `EADDRINUSE`.
  - 8766: the node sends no `Head` and takes none, so it never learns of a newer roster by gossip (a withheld
    revocation does not reach it, M2 criterion 7) and never announces its own. The input filter admits by
    source and not by socket owner, so the squatter receives the peers' `Head`s; the output rule keeps it from
    sending.
  - 8767: peers cannot sync from this node. A socket that only binds the port makes their connections fail:
    they are tried again at most every 60 s, and the head is fetched within a minute of the port serving
    again. One that listens accepts them and says nothing: their syncs fall short, back off to one per 10
    minutes, and fetch the head at most ten minutes after the port serves again (row 129, #77).
  - Neither can forge anything.
- The agent reports both: `gossip.in_band.holder` and `gossip.sync.holder` in `status` (from `/proc/net/udp6`
  and `/proc/net/tcp6`), an ERROR line, and a new bind at each rebuild (60 s). Shown by
  `peers::tests::netns::a_socket_that_holds_the_in_band_port_is_found_in_the_kernels_table`.
  `/proc/net/tcp6` lists only listening and connected sockets, and the agent looks only for a listening one,
  so a sync port with no listener in the table is named by every case that may hold it: a socket bound
  without listening, a connected one bound to the port, one closed since, or a table that could not be read.
  The holder and the error stay in `status` only while the agent tries to bind.
- A fix, with #44: ports below 1024 (the agent holds `CAP_NET_BIND_SERVICE`), which changes section 13.4 and
  the roster defaults; or the agent keeps its sockets across restarts.

## #66 Peer sync runs only when a `Head` differs

- Found 2026-11-30. Touches `hopak-core` (`gossip.rs`) and `bin/hopakd` (`agent/peers.rs`).
- Section 4.3 also has a node sync with one active peer every 10 minutes, and when handshakes to a static peer
  keep failing. Neither is built, so a re-signed record spreads by peer sync only when a roster `Head` differs;
  the coordinator still distributes it. `Probe`, `ProbeAck` and the other in-band types are counted as
  unhandled (`gossip.counters.unhandled`).
- A fix: a periodic sync per active peer in `Gossip`, and the static-peer trigger with the path manager (M3).

## #67 A `Head` every 60 s keeps WireGuard sessions alive

- Found 2026-11-30. Touches `hopak-core` (`gossip.rs`) and the iOS engine (M4).
- Every live peer gets a `Head` every 60 s, so no session between agents goes idle. On Linux in M2 that costs
  nothing that matters; on the phone it keeps the radio awake (section 6.9).
- Revisit before M4: a longer period, or no periodic `Head` toward the phone.

## #68 The coordinator and the core each reckon what a peer holds

- Found 2026-11-30. Touches `hopak-coord` (`snapshot.rs`) and `hopak-core` (`control/reconcile.rs`).
- The coordinator's `Held` and `Difference` duplicate the core's `PeerHeld` and `Lacking`, which the control
  client and the sync server share. No refactor yet: `hopak-coord` does not depend on `hopak-core`.
- A fix moves one reckoning where both may use it.

## #69 `Head` names only the lowest hash of a serial

- Found 2026-11-30. Touches `hopak-core` (`gossip.rs`) and section 13.4. A note on #15.
- A node that holds both rival rosters of a serial announces the lowest hash. Its peer that holds only that
  lower one announces the same head, so the higher rival never spreads by gossip; only a sync started for
  another reason, or the coordinator, carries it.
- A fix needs #15 decided.

## #70 A peer's sync pacing starts afresh when it leaves the gossip list and comes back

- Found 2026-11-30. Touches `hopak-core` (`gossip.rs`).
- `Gossip` forgets a peer that leaves the driver's list (the netmap's members with full access), with its
  back-off. Only signed state changes the list, but a roster that takes a member's full access away and gives
  it back resets its pacing.
- A fix keeps the back-off of a forgotten peer for `MAX_SYNC_PAUSE`.

## #71 The stale-base check does not judge a restored coordinator

- Found 2026-11-30. Touches `bin/hopak` (`admin.rs`) and `hopak-coord`.
- Section 4.6 also wants `--force` when "the coordinator was just restored". Nothing tells the CLI that the
  coordinator's store was restored, so after a restore the base is judged by the peers' heads alone (row 132).
- A fix: the coordinator states a restore in its answer or status until the owner acknowledges it.

## #72 Two agents whose sessions start together send one `Head` too many

- Found 2026-11-30. Touches `hopak-core` (`gossip.rs`).
- `Gossip::in_band` answers the first `Head` of a peer's session even when this node already sent its own
  `Head` at its session start, so two agents that turn live together send three datagrams where two would do;
  every simulated join shows box2 sending `Head 3` twice.
- Harmless: one datagram per session start. A fix must still answer a peer whose session-start `Head` from
  this node found no socket, and changes every simulation trace.

## #73 A sync that reached its head delays the next sync with that peer by 10 s

- Found 2026-11-30. Touches `hopak-core` (`gossip.rs`).
- After a sync that reached the head it was started for, the next sync with that peer waits `SYNC_PAUSE`
  (10 s), even for a new, genuine head. A second roster signed 2 to 10 s after the first reaches the peer
  only when that pause ends (within 2 s it rides the session still open), and step 4's 3 s wait then reports
  0 peers. It stays within M2 criterion 7; the simulation's `withheld` scenario waits 30 s before revoking
  because of it.
- A fix: exempt from the pause a claim above the head the last sync reached, and keep the doubling for syncs
  that fall short.

## #74 `spoke add`, `renew` and `rm` read the system clock

- Found 2026-11-30. Touches `bin/hopak` and the simulation.
- They sign on `Clock::system()`, so in the simulation `spoke add`'s roster differs on every run and stays
  out of the trace. Giving them the `Runner`'s clock, as `revoke` and `node set` have, makes it repeatable;
  the keys stay on the operating system's source (row 119).

## #75 An agent that restarts inside live WireGuard sessions waits up to 60 s for its peers' `Head`s

- Found 2026-11-30 by review. Touches `hopak-core` (`gossip.rs`), `bin/hopak` (`admin.rs`) and section
  13.4.
- A kernel session outlives an agent restart (section 4.4), so the peers' gossip sees no new session. It does
  not answer the restarted agent's session-start `Head` when that equals its own: it answers only the first
  `Head` of a session, and a lower or rival one. The restarted agent therefore has a peer's `Head` only with
  that peer's next periodic one, up to 60 s later. Until then every signing command wants `--force` (row
  132), and the advice says to wait. Pinned by
  `a_peer_whose_agent_restarts_inside_its_session_is_not_answered_and_has_the_next_periodic_head`
  (`crates/hopak-core/tests/gossip.rs`).
- Answering an equal `Head` that comes outside the peer's 60 s period does not work: the answers are outside
  the period too, and two nodes then answer each other every period. A fix needs the `Head` to tell a new run
  of its sender (a boot counter, nonce or flag in the in-band format), which changes section 13.4.

## #76 Peer sync's bounds hold per session, not per time

- Found 2026-11-30 by review. Touches `bin/hopakd` (`agent/peers.rs`, `peer_sync.rs`).
- A session ends after 16 refused objects, after more than 1024 objects that changed nothing, after 16
  objects whose signer had already changed the state in that session, or 60 s (server) or 30 s (client)
  after the connection, whatever it is doing then. An unchanged object costs a signature check, about 45 ms
  per 1024 in a release build; a batch that changes the state costs a full change (cache written and synced,
  netmap rebuilt and applied, `Hello` to the coordinator), about 2 ms in a release build on disk, more in a
  large mesh. An honest end brings each node's record once. The limits are judged after each batch the driver
  applied, so a session can verify one `Update` (up to 1024 objects) past them: about 2 x 1024 signature
  checks (pinned by "closed after 2048 objects that changed nothing" in `bin/hopakd/tests/peers.rs`). The
  repeats of a session count together, so a member that re-signs its own record with a rising `seq` brings
  its first change and 16 repeats, 17 full changes per stream, 18 for a witness (its record and its statement). Repeats are
  counted per stream: a member that opens one sync stream after another starts each afresh: a newer stream replaces the older at once (row 130), and every accepted stream clones the
  `TrustState` before a byte is read, as every sync this agent starts does, also one whose connection is then
  refused (at most every 60 s per peer, row 129). A member that reconnects in a loop can still keep the
  driver busy, as #46 describes for the coordinator.
- A fix: a pace of accepted streams per peer (at most one per `SYNC_PAUSE`, below which no honest client of
  this code goes, since its own syncs are paced so) or a budget of objects and of changes per peer over time,
  taken only once a stream opened; and one snapshot shared by the sessions while the state is unchanged.
  The review of 2026-11-30 proposes the budget as the signer set and repeat count kept per peer for a window
  (60 s or 600 s) instead of per stream: a newer stream still replaces the older, and a member's first record
  in each window stays free, so one member causes at most about members + 16 full changes per window. The
  owner's choice: a window that long cuts an honest session when more than 16 records it brings were
  re-signed within the window, and a session that is cut falls short and doubles its pause (row 129).

## #78 The control listener stays on a deleted `hpk0`

- Found 2026-11-30 by review. Touches `bin/hopakd` (`handover.rs`, `agent.rs`) and `hopak-coord`
  (`handover.rs`).
- The agent on the coordinator's host binds the control listener to `hpk0` (`SO_BINDTODEVICE`, which the
  kernel keeps as an interface index) and hands it to the coordinator (row 104). When `hpk0` is deleted and
  made again, the agent configures the new device and binds its peer sockets again (rows 130 and 135), but
  the listener stays on the old index: a member's connection to `[app]:control_port` arriving on the new
  `hpk0` is reset, so members have no control stream to the coordinator (record pushes, `Presence`) until the
  coordinator restarts. Gossip and peer sync still carry rosters, so M2 criterion 7 holds. The agent does not
  hand over again (the hand-over is due only after a new stream to the coordinator), and the coordinator
  refuses a second listener (`ListenerRefusal::Held`). Shown by a kernel probe in `unshare -Urn`; no rig case
  replaces `hpk0` on the hub.
- A fix needs both ends: the agent makes the hand-over due again when `hpk0`'s index changes from the one the
  listener was bound under, and the coordinator takes a replacement listener from the agent socket instead
  of keeping the first for its lifetime, which changes row 104. A rig case that replaces the hub's `hpk0`
  and checks that box2's control stream comes back.

Closed 2026-12-04: `bin/hopakd/src/handover.rs` (`ListenerBinding`, `HandOver::recheck_binding`) and
`bin/hopakd/src/agent.rs` now detect `hpk0` interface-index changes and re-bind and re-hand over the
control listener (`bin/hopakd/tests/handover.rs`).

## #77 A peer's sync pause outlasts the claim it was for

- Found 2026-11-30 by review. Touches `hopak-core` (`gossip.rs`).
- After syncs with a peer that opened a stream and fell short, the pause doubles up to 10 minutes, and only a
  sync that reached its head resets it. A claim the node reaches by another path (the coordinator) is
  dropped, but the pause stays. A later genuine head of that peer, a withheld revocation included, waits for
  it: up to ten minutes, beyond M2 criterion 7's 60 s.
- Refused or timed-out connections pause at most 60 s (row 129), so this needs streams that opened: another
  program listening on the sync port (#65), or a peer whose sessions fell short. Five refusals followed by one
  such session give 320 s.
- A fix: in `Gossip::changed`, when the node's own state reaches a peer's claim and no sync with that peer
  runs, reset its failures and bring its next sync to at most `SYNC_PAUSE` later. Only signed state triggers
  it. The review ran it against the core tests only.

## #79 The policy language says `kind:spoke` where the user's text says device

- Found 2026-12-01 with the word device (DESIGN.md row 136). Touches `hopak-policy` and `bin/hopak`.
- Every text a user reads says device for a spoke, but a policy file still selects them with `kind:spoke`
  (`hopak admin policy check | plan | apply`, and `init`'s policy that `plan` prints). An owner who writes
  `kind:device` gets an unknown-kind error.
- A fix: accept `kind:device` as a second spelling of `kind:spoke` in the compiler, print `kind:device` where
  the CLI shows a policy, and add a test that both spellings compile to the same rules. The roster and the
  wire keep the word spoke.

## #80 The coordinator measures nothing of its own

- Found 2026-12-01 with the agent's metrics (DESIGN.md row 137). Touches `hopak-coord`, `hopak-proto`
  (`control.proto` or `local.proto`) and `bin/hopak`.
- The agent times its steps and `hopak metrics` prints them, but the coordinator's own work (the store owner's
  queue wait and SQLite time per request kind, snapshot publishes, sessions open) has no number. The agent's
  `coordinator_hello` round trip covers it from outside only, and only on the coordinator host: a member on
  another node reaches the coordinator over the TCP control stream (`control.rs`), whose round trips are not
  timed.
- A fix: time the requests in `service.rs`'s owner task on Tokio's clock with the same buckets, answer a new
  `CoordStatus` request on the admin socket with them, and have `hopak metrics` print them as
  `hopak_coordinator_*` when the admin socket answers. The fuzz lockfiles move with any change of
  `hopak-proto`.

Closed 2026-12-04: `hopak-coord` now collects lock-free atomic/histogram coordinator metrics
(`CoordMetrics`, `AtomicHistogram`, RAII `SessionGuard`, Prometheus 0.0.4 renderer) in
`crates/hopak-coord/src/metrics.rs` and `crates/hopak-coord/tests/metrics.rs`.

## #81 The internet exit follows its uplink only at the next build, and only in the main table

- Found 2026-12-01 with the internet exit (DESIGN.md row 138). Touches `hopak-host` (`netlink.rs`) and
  `bin/hopakd` (`agent.rs`).
- The uplink is the interface of the main table's IPv4 default route with the lowest metric. The agent reads
  it when it builds a netmap with an exit spoke, at least every 60 s (`REBUILD_INTERVAL`); there is no route
  monitor. After the default route moves (Wi-Fi to Ethernet, a redial on a new interface), masquerade
  follows at once, since `inet hopak` names no uplink, but replies that arrive on the new uplink are dropped
  until the next build sets its flag, unless the flag was on already; for as long, the old uplink keeps the
  flag the agent owns. Default routes outside the main table (wg-quick's table, another VPN client, policy
  routing) are not read, so their interfaces get no flag and the device's replies through them are dropped.
  Nor is a default route that names a nexthop object alone (`ip route add default nhid <id>` with
  `net.ipv4.nexthop_compat_mode = 0`): its dump carries no interface, so the exit has no uplink.
  `bin/hopakd/tests/exit.rs`
  (`the_uplinks_are_taken_again_at_each_build_so_a_moved_route_is_followed_within_a_minute`) shows the agent
  take the uplink names it is given again at the next build, on a paused clock: not yet at 30 s, taken at
  61 s. No rig moves a real default route or measures the replies dropped on the new uplink until then:
  `tests/exit-netns.sh` and `tests/docker/exit.sh` add the hub's default routes once. A case of
  `tests/exit-netns.sh` that moves the route to a second uplink and allows 70 s is still to be written.
- While the default route cannot be read, before any reading has succeeded since the agent started, the
  uplinks are not known: the agent keeps the flags it owns as they are, under the exit table, and writes or
  clears none until a reading succeeds, tried again after 2 s (2026-12-02, row 138).
- A fix: the link monitor of section 6.8. Keep the rtnetlink multicast receiver that `LinuxHost::connect`
  drops, subscribe to `RTNLGRP_IPV4_ROUTE` and `RTNLGRP_LINK`, and schedule a build within 1 s of a change
  to a default route or to a link that is not ours. Find the uplink with `RTM_GETROUTE` for a far
  destination from an exit spoke's address with `iif hpk-gw0`, as the kernel routes the device's packets,
  rather than by reading the main table, so that policy routing is followed too.

## #82 An exit device reaches the home router's public address and public prefixes connected to the hub

- Found 2026-12-01 by review of the internet exit (DESIGN.md row 138). Touches `hopak-core` (the blocked
  list), `hopak-host` (the exit table), `bin/hopakd` and `bin/hopak` (`--dns`).
- The exit's blocked list holds private and special ranges only. A packet from an exit device to the home
  router's public address leaves the hub on the uplink, masqueraded, and reaches the router from its LAN
  side, where a typical home router serves its admin pages, SSH and DNS. Through NAT loopback the router's
  port forwards carry it on to LAN hosts, the hub included, where it arrives on the uplink and the input
  chain leaves it to ufw. The same holds for a public prefix connected to the hub, such as a LAN of public
  addresses, and `--dns` takes the router's public address. The spike of 2026-12-01 (case 3) showed it: the
  device's request to a listener on the router's public address was answered, while one to the router's
  private address was refused at once. DESIGN.md sections 8.3, 9.1, 9.4 and 9.5 and row 138 state it as a known
  limit, and the owner kept it for this version.
- A fix: while exits exist, drop for exit sources the addresses that the gateway's own `spoke_endpoint`
  resolves to, normally the router's public address, resolved again at each build, and the IPv4 prefixes
  connected to interfaces that are not ours. Both are values of the host, so they belong in
  `inet hopak-exit`, which then exists while exits do and not only while the agent owns an uplink flag.
  `--dns` refuses the same addresses. Rig cases: a listener on the router's public address and a router DNAT
  to a LAN host, both out of the device's reach.

Closed 2026-12-04: `LinuxHost::connected_ipv4_prefixes` and `HostState::with_exit_blocked`
(`crates/hopak-host/src/netlink.rs`, `src/filter.rs`, `src/state.rs`) coalesce host-connected public IPv4
prefixes into `@exit_blocked_v4`, and `Devices::apply_keeping` (`bin/hopakd/src/devices.rs`) passes them
end-to-end whenever exit spokes exist.

## #83 A gateway whose uplink forwards anyway passes mesh sources from the LAN into its interfaces

- Found 2026-12-01 by review of the internet exit (DESIGN.md row 138). Touches `hopak-host` (`filter.rs`).
- The input chain drops a mesh source address that arrives on an interface not ours. The forward chain drops
  it only while exits exist (row 138); otherwise a packet from the LAN bound for `hpk0` or `hpk-gw0` is not
  returned, since it leaves through one of them, and meets the stateful accepts, which match on any interface.
  On a gateway whose uplink forwards without the exit (`net.ipv4.ip_forward = 1`, set by Docker or the interim
  star) and whose reverse-path filter is loose (systemd's default of 2), a LAN host can send a packet with a
  mesh source that matches the reply direction of a live flow through the gateway, which is easy for UDP, and
  the hub forwards it into `hpk-gw0` or `hpk0`. Reasoned, not run; a strict reverse-path filter stops it.
- A fix: write the mesh-source drop of both families first in the forward chain of every gateway, or of
  every node, not only while exits exist. That changes the table of every gateway and its snapshots, which
  row 138 keeps unchanged without an exit, so it needs a decision-log row of its own.

Closed 2026-12-04: `crates/hopak-host/src/filter.rs` now places unconditional LAN mesh-source drops for both
IPv4 and IPv6 at the top of the `forward` chain on forwarding nodes, preventing LAN mesh-source spoofing
regardless of whether exit spokes are present.

## #84 The uplink's large receive offload stays off after the exit ends

- Found 2026-12-01 by review of the internet exit (DESIGN.md row 138). Touches `hopak-host` (the uplink
  flags) and `bin/hopak` (`doctor.rs`).
- Writing 1 to `net.ipv4.conf.<if>.forwarding` makes the kernel turn off large receive offload (LRO) on the
  device, and on the lower devices of a bridge or a bond (`devinet_sysctl_forward` calls `dev_disable_lro`);
  writing 0 does not turn it on again. On a network card that had LRO on, the first grant on a hub whose flag
  the agent owns changes the uplink's offloads until a reboot or `ethtool -K <if> lro on`, and nothing
  reports it. Read from the kernel's code (Linux 7.2.15), not measured: the spike's veth has no LRO.
- A fix: read the device's LRO feature over ethtool netlink before the agent's first write of the flag, keep
  it in the ownership record, and have `status` and `doctor` say that the agent turned it off, with the
  `ethtool` command that turns it on again.

## #85 An uplink flag the agent owns stays owned when the host turns `ip_forward` on during the grant

- Found 2026-12-01 by review of the internet exit's uplink flags (DESIGN.md section 9.2, row 138). Touches
  `hopak-host` (`uplink.rs`).
- The agent gives an owned uplink flag up as found on only when it would clear or suspend it while
  `net.ipv4.ip_forward` reads 1. If the host turns `ip_forward` on while a grant is on and the agent owns
  the flag, as Docker does when it starts, the flag stays owned, and with it table `inet hopak-exit`, whose
  forward chain drops IPv4 that enters the uplink unless it leaves through `hpk-gw0`. Forwarding the host
  set up for itself on that uplink, such as Docker's published ports reached from the LAN, is then dropped
  until the grant ends or the agent restarts. Reasoned, not run.
- A fix: at every set step, give up an owned flag that reads 1 while `ip_forward` reads 1, as the clear step
  does, so that the exit table goes with the last owned flag; the flag is then found on. That reads
  `ip_forward` at each apply with an exit spoke.

Closed 2026-12-02: `Uplinks::plan` gives up an owned flag that reads 1 while `net.ipv4.ip_forward` reads 1,
as the clear step does, and `Uplinks::commit` reports it as `UplinkChange::GivenUp`; the exit table and the
record follow in the same apply. `ip_forward` is read only for an owned flag that reads 1, and while it
cannot be read the flag stays owned, with a fault. A flag the host turned off by hand under `ip_forward` at 1
is now written at one apply and given up at the next, rather than at the end of the grant; `DESIGN.md`
section 9.2 and row 138 say so. Shown by `tests/uplink.rs`
(`an_owned_flag_is_given_up_at_the_set_step_once_the_host_turns_ip_forward_on` and two more) and, in
`unshare -Urnmpf`, `tests/netns.rs` (`an_owned_uplink_flag_is_given_up_when_the_host_turns_ip_forward_on`).

## #86 `doctor` judges other forward chains by their policy and never reads their rules

- Found 2026-12-01 while writing the internet exit's doctor checks (DESIGN.md section 9.2, row 138). Touches
  `hopak-host` (`doctor.rs`, `probe.rs`) and `bin/hopak` (`doctor.rs`).
- `doctor` lists the base chains on the forward hook of tables `ip` and `inet` other than Hopak's whose
  policy is drop, from `nft -j list chains`, which carries no rules. On a Docker host it therefore warns
  about `ip filter FORWARD` and prints the two `DOCKER-USER` rules even after the owner added them, and it
  cannot tell a firewall of the owner's that accepts the exit from one that drops it. Chains that
  `iptables-legacy` keeps outside nftables are not seen at all.
- A fix: list the rules of `DOCKER-USER` and of each listed chain (`nft -j list chain <family> <table>
  <name>`) and drop the warning for a chain whose rules accept what enters on `hpk-gw0` and leaves on the
  uplink, and its replies; for `iptables-legacy`, read `iptables -S FORWARD` beside it.

## #87 The rigs have no ufw, and no container bridge but in one namespace test

- Found 2026-12-01 on the owner's hub, after a join timed out there (DESIGN.md sections 11.1 and 13.2, row
  139). Touches the rigs (`tests/m2-netns.sh`, `tests/docker/`) and `bin/hopak` (`doctor.rs`, `setup --ufw`).
- What broke on the hub could not break in the rigs. No rig runs ufw with its default deny, so a missing
  `ufw allow 51821/udp` (`hpk0`'s port) never stopped a join or a peer there. No rig host had a container
  bridge, so the order of local endpoints never mattered.
- The host adapter's namespace test now has a `docker0`-like dummy and a down link
  (`the_lan_addresses_lead_with_the_default_route_and_leave_out_containers`). An M2 rig variant with ufw
  active (default deny incoming and routed), set up by `hopak setup --ufw` alone, would catch the next
  missing rule, and would show that the doctor's ufw check and `setup` agree. A rig node with a down
  `docker0` that sorts before its LAN would show the order end to end, from the record to the newcomer's
  bootstrap tunnel.

## #88 Case 3b of the M2 rigs fails by design: the coordinator never forwards a forged member row

- Found 2026-11-30, logged 2026-12-02. Touches `tests/m2-netns.sh`, `tests/docker/m2.sh` and DESIGN.md section
  16.2 (criterion 3).
- Case 3b forges a member row in the coordinator's database and expects both agents to log their refusal. The
  coordinator verifies every row before it stores or forwards it (row 80), so no agent ever sees the forged row,
  and both rigs print `FAIL  case 3b: agent refusals logged: hub 0, box2 0 (the coordinator may filter the row
  before any agent sees it)` in every run since 2026-11-30. The agents' own refusal of a forged roster is shown in
  the simulation (the forged-roster scenarios).
- An owner decision: reword criterion 3 and turn case 3b into a check that the coordinator refused the row (and a
  pointer to the simulation), or keep the case failing as a reminder. Until then the M2 rigs end with exit 1.

Closed 2026-12-04: updated case 3b in `tests/m2-netns.sh` and `tests/docker/m2.sh` to verify that the
coordinator refuses and filters the forged member row before any agent receives it (matching row 80).

## #89 The dashboard's terminal test timed out once

- Found 2026-12-02. Touches `bin/hopak/tests/dash.rs`.
- `the_binary_draws_on_a_terminal_answers_keys_and_gives_the_terminal_back` runs `hopak dash` on a pseudo
  terminal and waits up to 20 s for each screen it expects. It timed out once in a full run of the file, while
  another session's build loaded the machine; eleven runs after it passed. Which text never arrived was not kept.
- A fix: on a timeout, print the last screen the test read, so that the next failure says what was missing; then
  decide between a longer wait and a real fault.

## #90 `resolvectl` under the agent's unit and `resolvectl query` on a real hub have not run

- Found 2026-12-03 with mesh DNS on Linux (DESIGN.md section 7.4, rows 147 and 148). Touches `bin/hopakd`
  (`agent/dns.rs`, `systemd/hopakd.service`) and `crates/hopak-host` (`resolved.rs`).
- No rig can run systemd-resolved: an unprivileged namespace has none, and its `/run` and D-Bus socket are the
  host's, so `tests/m2-netns.sh` gives the agents a stand-in that records its arguments (case D2). What the
  stand-in cannot show: that systemd-resolved takes the five commands from the agent as uid 0 with the unit's
  two capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, `RestrictAddressFamilies` and
  `SystemCallFilter=@system-service` (D-Bus is `AF_UNIX`, which the unit allows; polkit is not asked of uid 0);
  that it sends a lookup of `~mesh.internal` to the responder over `lo` as the rig's `IP_UNICAST_IF` client
  does; that a `PTR` lookup of a 100.64.0.0/10 address is not refused by DNSSEC with `dnssec hpk0 no`; and the
  last part of M2 criterion 1, `resolvectl query <hub>.mesh.internal` on the hub. Two orderings are unchecked too:
  the unit is ordered after `network.target` alone, so an agent that applies before systemd-resolved has made
  `/run/systemd/resolve` reports `absent` and sets the link only at a later rebuild, within 60 s; and whether
  systemd-resolved keeps the link's settings across a restart of its own is not known here, while `status` would
  go on saying `set` (see #91).
- A fix: on the owner's hub, after the next install, run `resolvectl status hpk0`, `resolvectl query
  hub.mesh.internal`, a query of the second host's name and of one reverse name of each family, and
  `systemctl stop hopakd` followed by `resolvectl status hpk0`, which should show no DNS server for the link.
  Record the result in DESIGN.md section 16.2.

## #91 The agent does not see what systemd-resolved holds, nor whether the host's lookups go through it

- Found 2026-12-03 with mesh DNS on Linux (DESIGN.md section 7.4, row 148). Touches `bin/hopakd`
  (`agent/dns.rs`) and `bin/hopak` (`doctor.rs`).
- The agent writes `hpk0`'s settings when the servers, the domains or `hpk0`'s interface index change, and
  never reads them back. A `resolvectl revert hpk0` by hand, or a network manager that writes the link's DNS,
  lasts until the next such change, while `status` still says `set`. And `set` says nothing of the host's own
  lookups: a host whose `/etc/resolv.conf` does not name systemd-resolved's stub (127.0.0.53) and whose
  `nsswitch.conf` has no `resolve` sends `getaddrinfo` past systemd-resolved, and mesh names fail there while
  `resolvectl query` answers.
- A fix: `doctor` reads `resolvectl dns hpk0` and `resolvectl domain hpk0` and compares them with the status,
  and checks that `/etc/resolv.conf` names 127.0.0.53 or that `nsswitch.conf`'s `hosts` line has `resolve`,
  with a tip for each. Whether the agent should also look again at each rebuild is a trade of one more child
  process a minute against a drift that only a hand or another program makes.

## #92 The Docker M2 rig has no DNS case

- Found 2026-12-03. Touches `tests/docker/m2.sh`.
- `tests/m2-netns.sh` asks both responders for both nodes' names and addresses and checks that no peer, spoke or
  LAN host reaches port 53 (case D). `tests/docker/m2.sh`, which runs the same criteria in rootless Docker,
  has no such case and starts the agents without `--resolvectl`, so it shows nothing of mesh DNS.
- A fix: port case D, with the `dnsq` and `tcp53` programs, and give the containers' agents a recording
  `resolvectl` as the namespace rig does. A container has its own `/run`, so there the real program would
  find no systemd-resolved and run nothing.

Closed 2026-12-04: ported Mesh DNS Case D (`D1`–`D4`, stand-in `resolvectl`, relink hooks in `5c`/`5b`, and
offline cache DNS `4c`) into `tests/docker/m2.sh`.

## #93 A network change counts every direct peer as affected, on Linux too

- Found 2026-12-03. Touches `hopak-core` (`path`) and the agent `hopakd`.
- DESIGN.md section 6.8 has the agent compare, per direct peer, the source address and interface the kernel
  would use for its endpoint (one route lookup), and leave alone the direct peers whose route did not change.
  `LocalNet` carries no per-peer route, so the path manager treats every direct peer as affected, as on iOS: a
  second address that appears on a host moves all its direct pairs to the relay for a round (decision-log row
  155). `a_network_change_takes_a_direct_pair_to_the_relay_and_reselects_a_static_peer` in
  `crates/hopak-core/tests/path.rs` shows the reaction.
- A fix needs the agent's route lookup (rtnetlink `RTM_GETROUTE` per direct endpoint) and a field of the event
  that names the affected peers, or the routes, so that the core can compare them.

## #94 The path manager keeps nothing across a restart

- Found 2026-12-03. Touches `hopak-core` (`path`) and the agent `hopakd`.
- DESIGN.md sections 6.1 (case a, "the cached endpoint"), 6.6 (a static peer's winner per site; `Passive`
  learned "from the cache at boot") and 12.2 (`Persist`) assume the path manager's state outlives the agent.
  It has no `Persist` action and no way to be seeded: after a restart a peer starts on the relay handle, a
  static peer's reselection starts from its record's order, and the no-relay rotation has only the candidates of
  the records (row 150).
- A fix needs an action that hands the driver what to keep (per peer: the last confirmed direct endpoint and
  the peer's last candidates; per static peer: the winner per site key), a way to feed it back in with
  `Event::Peers`, and the agent's cache file to hold it.

## #95 The simulator's model is narrower than DESIGN.md section 14

- Found 2026-12-03. Touches `hopak-sim`.
- A run has one pair and one relay on an IPv4 underlay. Not modelled: a second relay (failover, two handles),
  IPv6 and global candidates, port mapping, the MTU, sleep and wake, and a NAT that gives a mapping a port
  another inside host already uses. The last is how S2 saw `SetEndpoint` in `attempt` overwrite a better
  roamed address (row 101, correction 3); the simulator cannot see that fault, and
  `an_attempt_pins_settles_writes_with_set_endpoint_if_and_a_commit_makes_the_prober_direct` in
  `crates/hopak-core/tests/path.rs` is what checks the correction. A second relay is covered only by that
  file's property test, and the per-peer behaviour of more than one pair not at all.
- A fix: a scenario with a second relay and with three nodes, IPv6 addresses beside IPv4, a port-clash
  mapping mode in `net::Nat`, and `Event::Wake` in the script; each with a check of its own.

## #96 Relays that see different ports neither lengthen the back-off nor show

- Found 2026-12-03. Touches `hopak-core` (`path`), `hopakd` (`status`) and the planned `netcheck`.
- DESIGN.md section 6.2: two relays that report different ports reveal a mapping that varies by destination;
  `netcheck` and `status` show it, and if both sides of a pair have one, its back-off starts at 10 minutes. The
  path manager keeps both reflexive addresses as candidates and runs the reflexive step, but does not tell the
  two cases apart, starts the back-off at 30 s, and exposes nothing for `status`.
- A fix needs a flag in the path manager's view (from the relays' `observed` values), an exchange of it with
  the peer (a candidate list with two reflexive ports of one address says it), the longer first back-off, and
  the field in `status` and `netcheck`.

## #97 The agent does not drive the path manager yet

- Found 2026-12-03. Touches `hopakd`, `hopak-host` and `hopak-kernel`.
- `hopak_core::path::PathManager` is built and simulated (rows 150 to 156), but no driver runs it, so M3's
  exit criteria 1 to 5 cannot be tried. What the agent needs, following the driver rules of DESIGN.md section
  12.2:
  - feed `Event::Peers(PathConfig::from_netmap(..))` with every netmap before its list is applied, and fill
    the `initial_endpoint` of each creating `Upsert` that has none from `PathManager::initial_endpoint`;
  - deliver `Event::Tick` with a fresh `hpk0` snapshot at every `next_deadline`, which during a hold is every
    2 ms and may be the present instant;
  - turn `Pin`/`Unpin` into elements of the nftables set `pinned` (each peer's transport addresses, a 2 s
    timeout) over nf_tables netlink, and apply the endpoint actions through `Action::peer_op`;
  - bind the in-band socket (UDP 8766 on the app address, through `hpk0`), decode with `hopak_proto::inband`,
    send `Head`s to the gossip and the rest as `Event::InBand`;
  - read `LocalNet` from rtnetlink (addresses, prefixes, default gateways, a site key derived from the
    gateway) without the agent's own interfaces and routes, feed `Event::Wake` from the gap between
    `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC`, and resolve names on `Action::Resolve`;
  - show `PathManager::states` in `status`, and on a relay add the forward rule and the forwarding flag of
    section 6.7.

Closed 2026-12-04: `bin/hopakd` (`src/path.rs`, `src/agent/path.rs`, `src/agent/peers.rs`, `src/main.rs`)
now drives `hopak_core::path::PathManager` end-to-end — routing all in-band datagrams (`Head`, `Probe`,
`ProbeAck`, `PathOffer`, `PathAnswer`, `Commit`, `CommitAck`), binding `NetlinkPinDriver` / `PinDriver` to
`hopak-host`'s `NETLINK_NETFILTER` `@pinned` set, feeding `hopak_host::LinkMonitor` into
`PathManager::Event::NetChanged`, and rendering `paths` and per-peer path states in `hopak status`.

## #98 M3 criterion 3's three lost packets do not hold over a slow relay

- Found 2026-12-03. Touches DESIGN.md section 16.2 (M3 criterion 3), the namespace rig and `hopak-sim`.
- Criterion 3 asks that "a relayed pair upgrades without losing more than three packets of a 10 Hz ping". The
  exchange of section 6.4 loses, by design, what is in flight through the relay when each side's pin starts
  (row 101). In `hopak-sim`, with a 10 Hz flow each way and no link loss, 9 of the 1,215 upgrades in seeds 0 to
  9,999 lost four datagrams; all nine are pairs on one LAN whose round trip through the relay was about 240 ms
  (seeds 2262, 2782, 7941, 8082, 8123, 8334, 8568, 8821, 9549). The simulator's loss bound follows the design's
  cost and passes them (row 156); the criterion's fixed three would not.
- An owner decision: state criterion 3 for a relay round trip below about 150 ms, as the rig's delayed case
  can choose, or count lost pings (a request and its reply) rather than datagrams each way, or both.

## #99 A device signed after its `prepare` ended has an entry that no gateway holds a key for

- Found 2026-12-03. Touches `bin/hopak` (`admin device add --gateway`, `status`), `bin/hopakd` (`prepare.rs`)
  and DESIGN.md section 9.1 (shape 2, rows 160 and 161).
- The authority machine signs the line `hopak device prepare` printed without knowing whether the gateway still
  waits: the commitment is a hash it cannot check, and a gateway's waiting devices are in its agent's memory
  alone. When the line is run after the wait ended (15 minutes, the command interrupted or killed, the agent
  restarted) or with a commitment mistyped into another valid one, the roster gains a device whose gateway has
  no preshared key for it. Nothing breaks, and nothing connects: the hub's `device ls` says "connects through
  box2, which holds its preshared key" and cannot tell otherwise; box2's says "preshared key held: no …
  remove it with sudo hopak admin device rm NAME". A test in `bin/hopak/tests/split.rs` shows it:
  `an_interrupted_prepare_leaves_no_key_and_a_late_signature_installs_nothing`.
- A fix needs the gateway's word before the signature: for example a gateway that announces its waiting
  commitments in its signed record or `Head`, which `admin device add --gateway` reads before the passphrase
  (a capability and a wire change), or a hub that shows on `device ls` whether the gateway's record or `Head`
  reports the device installed.

## #100 The split flow has run in the simulation and the namespace rig only

- Found 2026-12-03. Touches `bin/hopak`, `bin/hopakd` and DESIGN.md section 9.1 (shape 2).
- `hopak device prepare` on a second gateway and the line it prints, run on the hub, pass in the in-process
  simulation (`a_device_prepared_on_box2_is_signed_on_the_hub_and_installed_on_box2_alone` in
  `bin/hopak/tests/sim.rs`) and in case S of `tests/m2-netns.sh`, whose device is the `stock-phone` example on
  kernel WireGuard. No real second host has run it and no phone has scanned its QR code. The stale-base check
  passed in both by the peers' `Head`s; its question on a terminal (row 142) was never asked in this flow.
- A fix: on the second gateway and the hub, as root, prepare a test device, run the line, scan the code with
  the WireGuard app on a phone, and check that it reaches both members over cellular data; record it in
  `tools/status.toml`.

## #101 `tests/m2-netns.sh` case 5 invokes `admin revoke phone-stock` without `--prune-policy`

- Found 2026-12-05 during full real-kernel namespace verification. Touches `tests/m2-netns.sh` (line 1261) and
  M5 pre-sign policy safety (`34068b1`, ISSUES #11).
- Case P installs a policy whose `[[test]]` block directly names `phone-stock`. After M5 added pre-sign policy
  validation, case 5's `hopak admin revoke phone-stock` (without `--prune-policy`) is refused as designed so an
  unusable policy cannot be signed; all other 21 active checks in `tests/m2-netns.sh` pass.
- A fix: pass `--prune-policy` on case 5's revoke command (or update the policy fixture before revoking) and
  re-run `tests/m2-netns.sh`.

Closed 2026-12-05: `tests/m2-netns.sh` case 5 now passes `--prune-policy` on `admin revoke phone-stock`; full
`tests/m2-netns.sh` passes with 0 failures across all active checks.

## #102 `tests/docker/quic.sh` case 4b sets `protocols = quinn` with `owner-ca` without a separate `hpk-gw0` participant cert

- Found 2026-12-05 during Docker E2E verification. Touches `tests/docker/quic.sh` (lines 270–282, commit
  `c86937e`).
- Case 4 writes `backend = quinn`, `protocols = quinn`, and `cert_mode = owner-ca` into `/var/lib/hopak/settings`
  without setting `gw_backend = kernel` (or issuing a gateway-key certificate for `hpk-gw0`). `hpk0` establishes
  its OwnerCa CNSA 2.0 session cleanly, while `hpk-gw0` fails SPKI validation against `hpk0`'s participant cert
  and blocks full netmap apply. Cases 1, 2a–2d (SelfIssued CNSA 2.0 at 2,151.6 Mbps), 3 (dual-protocol hub), and
  4a all pass.
- A fix: keep `gw_backend = kernel` + `protocols = both` for the spoke gateway in case 4 (or support a separate
  gateway participant certificate when `gw_backend = quinn` uses `owner-ca`) and re-run `tests/docker/quic.sh`.

Closed 2026-12-05: `tests/docker/quic.sh` case 4 now configures `gw_backend = kernel` + `protocols = both` on the
gateway `hub` (serving stock WireGuard spoke `hpk-gw0` beside OwnerCa PQC QUIC `hpk0`) while `box2` stays on
`protocols = quinn` + `owner-ca`; full `tests/docker/quic.sh` passes all checks (cases 1–4c) with 0 failures.

