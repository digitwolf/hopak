# API design, errors and untrusted input

Condensed from the Rust API Guidelines (https://rust-lang.github.io/api-guidelines/checklist.html), the Book's
chapter 9, the Rustonomicon and std's `Error` docs, adapted to wgmesh. The multi-line code blocks below (the
newtype method, the secret type, the error enums, the chain helper, the verified wrapper) were built in a scratch
workspace under this workspace's lint wall on 2026-11-27, with thiserror 2.0.21 and zeroize 1.9.2: they compile on
Rust 1.100.1 and 1.95 and their tests pass on 1.100.1. One-line fragments are illustrations. The wgmesh types of
the four inner crates now exist (DESIGN.md section 12.1 lists them); where a sketch here and the code differ,
the code is right: `Psk::from_bytes` takes `&[u8; 32]` so that no copy is left behind, and the verified wrapper
holds a validated object, the signer's key and the signature.

## Contents
1. Crate shape
2. Naming
3. Types, newtypes and secret types
4. Functions and traits
5. Errors: the shape of an error enum
6. Errors: wrapping a cause
7. Errors: rendering, logging and the edges
8. Errors: tests, hot paths and what not to do
9. Panics are not errors
10. Wire formats and untrusted input
11. Documentation

## 1. Crate shape

- A crate's `lib.rs` opens with a module doc stating what the crate does, the DESIGN.md sections that govern it,
  and its guarantees: sans-IO or which I/O it owns, panic-free, unsafe-free. The four inner crates show the
  form. Once the crate has an API, add a "Need → Use" table pointing at the main entry points and a runnable
  example that uses `?`.
- Keep `lib.rs` to declarations and re-exports. Public modules (`pub mod token;`) exist when their path means
  something. Everything else is private, with a `pub use` of what callers need.
- One `error.rs` holds the crate's error enum, re-exported at the root (`pub use error::TrustError;`).
- A new crate copies an existing manifest (`crates/wgmesh-core/Cargo.toml`): workspace-inherited `version`,
  `edition`, `rust-version`, `license` and `publish`, a `description`, and `[lints] workspace = true`. Its `lib.rs`
  carries the crate docs, `#![forbid(unsafe_code)]` and the test exemption block. A crate in ring 0 or 1 also
  copies `crates/wgmesh-core/clippy.toml`, the sans-IO lists (architecture.md §3). Add the crate to
  `[workspace.dependencies]` as `{ path = "crates/<name>", version = "0.1.0" }`; the version is what lets
  cargo-deny's `wildcards = "deny"` accept the path dependency. The crates of DESIGN.md section 12.1 already have
  a ring in `scripts/check-layers.py`; any other name needs a line in its `RING` table.
- Dependencies point inward only (architecture.md). If you need something from an outer ring, the type probably
  belongs further in, or the dependency should be inverted with a port.

## 2. Naming

- Follow RFC 430 casing. Conversions follow cost: `as_*` is free and borrowed, `to_*` is expensive or owned, and
  `into_*` consumes.
- Getters have no `get_` prefix: `fn endpoint(&self)`. Iterators are `iter`, `iter_mut` and `into_iter`, and
  iterator types are named after their method.
- Name after the design's terminology (DESIGN.md section 2.3): node, spoke, roster, node record, netmap, path,
  pin, relay handle. `Roster`, `NodeRecord`, `Netmap`, `PeerOp` and `PathManager` read as the document does.
  Avoid the `Manager`, `Helper` and `Util` suffixes for anything the design does not already name.
- Booleans read as questions (`is_live`, `has_session`), and nearly never appear as parameters. Use an enum.
- Error types are named consistently within a crate (C-WORD-ORDER): `RosterError`, `RecordError`, not
  `ErrorRoster`.

## 3. Types, newtypes and secret types

- Derive the standard traits eagerly where they are meaningful: `Debug`, `Clone`, `Copy` for small values,
  `PartialEq`, `Eq`, `Hash`, `PartialOrd`, `Ord` and `Default`. Every public type implements `Debug`, enforced by
  `missing_debug_implementations`. Secret types are the exception to every derive (below).
- Implement `From`, `TryFrom` and `AsRef`, never `Into` or `TryInto` directly. Provide `Display` for anything a
  human reads, including errors and ids.
- `#[non_exhaustive]` buys semver room only for types consumed outside this `publish = false` workspace, and inside
  the defining crate it does nothing. Leave it off error enums and state enums that another workspace crate
  matches, because it forces a `_ =>` arm there.
- Use `#[must_use]` on builders, guards, tokens and pure computations whose result is the point. `Result` is
  already `must_use`.
- Types that cross tasks, threads or the C ABI must be `Send` (and `Sync` if shared). Assert it at compile time so
  a refactor cannot silently lose it:
  `const _: fn() = || { fn check<T: Send + Sync>() {} check::<Netmap>(); };`
- A prost message is the wire shape: its fields are bare integers and byte vectors. Because of the newtype rule it
  does not travel far. Validate it into domain types once, at the boundary, and pass those inward.

**Newtypes for ids, keys and times.** `NodeId`, `MeshId`, `KeyId`, `WgPublicKey`, `Serial`, `RecordSeq`, and one
type each for monotonic and wall-clock time, `Mono` and `WallTime` (DESIGN.md section 12.1 gives each type's home
crate).
- The field is private. Conversion from the wire form is `TryFrom` when a value can be invalid and `From` when it
  cannot; conversion back is `From`. idioms.md §7 shows `NodeId`.
- Public ids and keys derive `Clone, Copy, PartialEq, Eq, Hash` and, where order is used, `Ord`.
- Behaviour that belongs to the value lives on it, so the rule is written once:
  ```rust
  impl Serial {
      /// The largest step a successor roster may take (DESIGN.md section 3.2).
      pub const MAX_STEP: u64 = 1 << 32;

      /// Whether a roster with serial `next` may replace one with serial `self`.
      pub fn accepts_successor(self, next: Self) -> bool {
          next.0.checked_sub(self.0).is_some_and(|step| (1..=Self::MAX_STEP).contains(&step))
      }
  }
  ```
- Monotonic and wall-clock time are different types, so one cannot be compared with the other. Monotonic time is
  the project's own type and not `std::time::Instant`: the clock fed into the core counts sleep (section 6.8), and
  the simulator invents it.

**Secret types.** A WireGuard or signing private key, a PSK, a join token and an invite seed:
```rust
/// A WireGuard preshared key.
pub struct Psk([u8; 32]);

impl Psk {
    /// Wraps key bytes read from a file or derived from a seed.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The key itself, for the one call that hands it to WireGuard.
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for Psk {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Psk(#")?;
        Sha256::digest(self.0).iter().take(4).try_for_each(|byte| write!(f, "{byte:02X}"))?;
        f.write_str(")")
    }
}
```
- No derived `Debug` and no `Copy`: `lint-edit.py` notes both on a type whose name contains `Secret`,
  `PrivateKey` or `Psk`, or ends in `Token` (but not on one that ends in `Error`, `Commit`, `Fingerprint`, `Id`
  or `Kind`, which names something about a secret and not the secret). A secret type with another name, such as
  an invite seed, gets no note: the rule holds all the same. No `Display`, `PartialEq`, `Hash`, `Ord` or serde
  derive either. Each is a way for the value to reach a log, a map key, a timing side channel or a file by
  accident.
- `Clone` is written by hand and only when a second owner is real. Every copy is one more buffer to wipe.
- The accessor has an ugly, greppable name (`expose_bytes`) and few callers. A function that needs the secret takes
  `&Psk`, not the array.
- DESIGN.md section 12.1 defines the fingerprint (four bytes of SHA-256 over the label `wgmesh/v1/fp` and the
  public key, or the secret for a symmetric one); use that one construction for every secret type.
- Wiping is best effort: a value moved before it was dropped may leave copies on the stack. Keep secrets boxed or
  in place where they live long, and never rely on wiping for anything but shortening exposure.
- Secrets enter through a prompt, standard input or a file, never the argument list (section 3.4). They leave only
  to WireGuard, to the key store (a file with the mode section 3.1 gives, or the keys callback of section 11.2)
  and to a sealed file (section 13.1).

## 4. Functions and traits

- Arguments: borrow (`&str`, `&[T]`, `impl AsRef<Path>`). Return owned values or borrowed views. Take
  `impl Into<T>` only when callers usually hold a different type.
- More than three optional parameters: use an options struct with `Default`, or a non-consuming builder
  (`&mut self` setters, `build(&self)`).
- Traits follow the port rule in architecture.md §5: two real implementations now, or an inverted crate edge. Seal
  traits that outsiders must not implement (`mod private { pub trait Sealed {} }`).
- Generics suit a port whose implementation the composition root fixes, as with `B: WgBackend`. `dyn Trait` suits
  open sets chosen at run time, of which the design has none so far. Do not make everything generic "for
  flexibility".
- Pure functions over explicit inputs are the default. `compile` (section 8.2), `build_netmap` and `diff` (section
  12.2) take the roster, the records and the wall-clock time as arguments, never read them from the environment,
  so the logic can be tested with chosen values and replayed by the simulator.

## 5. Errors: the shape of an error enum

One `thiserror` enum per crate, or per module with a distinct failure domain, in `error.rs`:
```rust
/// Why a cache generation could not be used.
#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    /// Reading the file failed.
    #[error("reading cache generation {path}")]
    Read { path: PathBuf, source: std::io::Error },
    /// The file is shorter than its header says.
    #[error("cache generation {path}: truncated (need {needed} bytes, have {got})")]
    Truncated { path: PathBuf, needed: usize, got: usize },
    /// A stored object failed verification.
    #[error("cache generation {path}: object {index}")]
    Object { path: PathBuf, index: usize, #[source] source: TrustError },
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<CacheError>();
    assert!(size_of::<CacheError>() <= 64, "keep the Err side small");
};
```
The examples in this file omit field docs to stay short. `missing_docs` wants a `///` line on every field of a
public variant.
- Variants describe what failed for the caller, not the call stack. `CacheError::Object { index, source }` beats
  one variant per internal function.
- Context is named, structured fields: node ids, serials, paths, sizes, expected versus found. Build message text
  only in `#[error]`. Use named fields past two fields and in any variant with more than one field.
- Context never includes a secret or the rejected payload. A key is named by its `KeyId`, a token not at all.
- Leaf errors that are plain data derive `Clone, Copy, PartialEq, Eq`, so tests can `assert_eq!` them. Errors that
  carry a source derive only `Debug` and `Error`.
- `Error + Send + Sync + 'static` (C-GOOD-ERR) makes an error usable across tasks and threads and downcastable. The
  const block pins it and the size.
- Message style:
  - Lowercase, except acronyms and proper nouns (PSK, DNS, TCP, WireGuard). No trailing punctuation. Concise.
  - Say what this layer was doing or what is wrong, with ids and expected versus found.
  - It must read correctly when followed by `: <cause>`.
  - No component-tag prefixes such as `cache:`, `sqlite:` or `netlink:`; the variant and the chain carry that.
  - Put `{path}` straight in the message (thiserror displays `Path` and `PathBuf`). Use `{:?}` for strings that came
    from outside, such as a node name, so empty or odd values stay visible.
  - A constant in a message is a named argument: `#[error("… the limit is {max}", max = MAX_DATAGRAM)]`.
- Uppercase hex in messages: `{got:#04X}`.

## 6. Errors: wrapping a cause

**A cause goes in `source()` or in the message, never both.** std's `Error` docs require it, and a chain reporter
otherwise prints it twice: `i/o: permission denied: permission denied`. Never write `{0}` or `{source}` into the
`#[error]` of a variant whose field is `#[from]`, `#[source]` or named `source`.
```rust
// Not: #[error("sqlite: {0}")] Sqlite(#[from] rusqlite::Error)
#[error("storing roster {serial}")]
StoreRoster { serial: Serial, #[source] source: rusqlite::Error },
```

**`#[from]` only when the variant holds nothing but the source, and that source type means one thing at this
layer**, typically a lower layer's domain error: `RosterError::Signature(#[from] SignatureError)`. For
`std::io::Error`, `prost::DecodeError`, `rusqlite::Error`, `toml` and `serde_json` errors, use `#[source]` (or a
field named `source`) beside context fields, and convert explicitly. `#[from]` lets `?` convert with no context
(an `Io` variant cannot say which path), thiserror forbids other fields beside it, and one type cannot be `#[from]`
twice (E0119). Name the closure parameter `source` so the shorthand reads as wrapping:
```rust
let bytes = std::fs::read(&path).map_err(|source| CacheError::Read { path, source })?;
```

**`#[error(transparent)]` only when this layer adds nothing.** It forwards both `Display` and `source()`:
`Cache(#[from] CacheError)`. The same attribute makes an opaque public error, `pub struct Error(#[from] Repr)`
over a private enum plus a `kind()` accessor, when callers must not see the representation.

**Keep a dependency's error type out of the signature** when it is an implementation detail, as rusqlite is in the
coordinator's store and the netlink crates are in the kernel backend. Put it in a boxed source inside a variant
named for our meaning. A boxed source still downcasts to its concrete type:
```rust
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

#[error("cache generation {path}: backend failure")]
Backend { path: PathBuf, #[source] source: BoxError },
```
`lint-edit.py` notes the alias line, because it cannot tell it from a function that returns `Box<dyn Error>`;
that one note is expected.

**An error that must be `Clone`** (fanned out to several waiters, kept in peer state) holds its cause as `Arc<E>`,
not `String`. Drop `PartialEq` and test with `matches!`. Read the cause by matching the variant: the source's
dynamic type is `Arc<io::Error>`, so `downcast_ref::<io::Error>()` returns `None`.
```rust
#[derive(Debug, Clone, thiserror::Error)]
pub enum DialError {
    #[error("connecting to {addr}")]
    Connect { addr: SocketAddr, #[source] source: Arc<io::Error> },
}
let DialError::Connect { source, .. } = &err;
let kind = source.kind();
```

**Never flatten a cause with `e.to_string()` or `format!("{e}")`.** It throws away the `ErrorKind` that retry and
permission handling need, and the chain. The one designed exception is the backend port's error, which DESIGN.md
section 5.2 fixes as `WgError { NoDevice, Permission, Busy, Other(String) }`: a backend maps what it can to the
first three by kind, and puts the *rendered chain* (§7) into `Other`, so the text at least keeps the root cause.

## 7. Errors: rendering, logging and the edges

Any error that leaves the process as text is rendered with its whole chain: a `tracing` field, a line of
`wgmesh status`, the C ABI's log callback. `e.to_string()` and `%e` print only the outer layer, because messages
do not echo their sources. The helper is small and within the minimum version (`fmt::from_fn` is 1.93):
```rust
pub fn sources<'a>(e: &'a (dyn Error + 'static)) -> impl Iterator<Item = &'a (dyn Error + 'static)> {
    std::iter::successors(Some(e), |&e| e.source())
}

pub fn chain<'a>(e: &'a (dyn Error + 'static)) -> impl fmt::Display + 'a {
    fmt::from_fn(move |f| {
        let mut layers = sources(e);
        if let Some(first) = layers.next() {
            write!(f, "{first}")?;
        }
        layers.try_for_each(|e| write!(f, ": {e}"))
    })
}
// tracing::warn!(error = %chain(&e), from = %node, kind = "roster", "signed object rejected");
```
No such helper exists in the workspace yet. The change that first logs an error adds `sources` and `chain` once,
in the innermost crate that all of its callers can depend on, and names the place in its report. A second copy is
a defect.

**Log or return, never both.** Double reporting turns one fault into two log lines at different layers. The layer
that handles the error (retries, drops the object, answers the peer) logs it.

**A rejected input is handled, not propagated to exit.** Nothing received from the network makes a daemon exit;
rejected objects are counted and logged (section 12.4), and a node never stops applying updates (section 3.2).
The driver also does not report a failed backend operation or in-band send back into the core: the next snapshot
and the probe timeout show it (section 12.2).

**At the C ABI (`wgmesh-ffi`, planned).** `wgm_start` and `wgm_enrol` return `int32_t` (section 11.2). Exactly one
exhaustive mapping per core error chooses the code, from the variant and from source kinds, never by parsing
text. It compiles only while the core enum is exhaustive, so a new variant forces a decision there. The text
goes through the `log` callback, rendered with `chain`. The code table itself is not designed yet: the change
that creates the crate defines it and records it in DESIGN.md section 11.2.

**Towards a peer.** What a peer is told is what the protocol defines: an `Ack`, a `Conflict`, or a
`Notice{code, retry_after_s, text}` (section 13.3). The text never carries a local path, an internal error
chain or anything secret. When the store cannot be written the coordinator answers `Notice`, never `Ack`
(section 4.5).

**Binaries.** `anyhow` is only for the binaries and, if wanted, test helpers:
`fn main() -> anyhow::Result<()>` with `.with_context(|| format!("reading {}", path.display()))`. Its report prints
each layer once when libraries follow §6. It never appears in library code, a public signature, or an
`#[error(transparent)] Other(anyhow::Error)` catch-all, because an erased error cannot be mapped exhaustively. A
plain `Box<dyn Error>` is fine for a test's `TestResult`.

## 8. Errors: tests, hot paths and what not to do

- Test the error path of every public function (testing.md "Error paths"): `matches!` with `..`, `let … else` to
  bind fields, `assert_eq!` only on leaf errors, the top message exactly, the chain with `chain()`, and causes with
  `sources(&err).find_map(|e| e.downcast_ref::<io::Error>())`.
- Keep error types small and allocation-free where bad input makes errors frequent. Per-datagram, per-frame and
  per-packet decoders return small `Copy` leaf errors with no `String` or `Box`:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
  pub enum InBandError {
      #[error("unknown in-band message type {got:#04X}")]
      UnknownType { got: u8 },
  }
  ```
  Context and allocation belong at the boundary that wraps them. Clippy's `result_large_err` (128 bytes) fails the
  gate, so box large payloads.
- No `Backtrace` fields. thiserror's `provide()` needs the nightly feature `error_generic_member_access`, so the
  derive fails on stable with E0658 (checked with thiserror 2.0.21 on 1.100.1). Locate failures through context
  fields and `tracing` spans.
- Port errors are enums owned by the port, of what the caller decides on, as `NoDevice`, `Permission` and `Busy`
  are in `WgError`. No `Result<T, String>` or `struct XError(pub String)` on a port.
- `Option` means "absent is normal", as with a peer that has no endpoint yet. `Result` means "something went
  wrong". Do not use `Option` to throw away an error's reason.

## 9. Panics are not errors

The Rustonomicon's tiers, the wgmesh way:
- `Option`: absence is normal.
- `Result`: anything a peer, a file, the kernel or the user can cause.
- Panic: a bug only, and in release it is an abort. Where the Book panics on a contract violation (`Guess::new`),
  make the contract a validated newtype or return an error instead.
- `debug_assert!` is acceptable only for cheap internal invariants the types already guarantee, never for input
  validation.

With `panic = "abort"`, destructors do not run on a release panic. Never rely on `Drop` to flush, persist or
release external state. Make durable state crash-consistent instead: the cache's write, sync, rename and
directory sync with the previous generation kept (section 4.4), SQLite transactions (section 4.5), and a start-up
that reconciles against whatever the kernel holds (section 5.2). `kill -9` of the agent is a test case of the
namespace rig (section 14); an abort must cost no more than that does. If crash context is wanted, a panic hook
is the only Rust code that runs before the abort: at most one, installed by the composition root, and tiny.

## 10. Wire formats and untrusted input

Untrusted means everything that did not originate in this process: control and sync streams, in-band datagrams,
join tokens, DNS queries, the cache file, `agent.toml`, rows of the coordinator's database, arguments of the C
ABI and of the command line. A forged row in the database must be rejected by every agent (section 14).

- **Verify, then decode.** A signed object arrives as `Signed{kind, payload, key_id, alg, sig}`. The signature is
  checked over the signing input of section 13.1, with strict Ed25519 verification, before the payload is parsed
  (sections 3.2 and 12.2). Give the unverified and the verified form different types, so that logic can only be
  written against the second:
  ```rust
  /// A payload whose signature was checked. `Signed::verify` is the only constructor.
  pub struct Verified<T> {
      signed: Signed,
      value: T,
  }

  impl<T> Verified<T> {
      /// The decoded payload.
      pub fn value(&self) -> &T { &self.value }
      /// The object exactly as it was signed, for the cache, the store and the next peer.
      pub fn signed(&self) -> &Signed { &self.signed }
  }
  ```
  This is one shape that meets the rule, not a designed API: section 12.2 names `Signed<T>::verify(mesh, key)`.
- **Keep the bytes that were signed.** Payload bytes travel and are stored exactly as signed (section 3.2). The
  cache, the coordinator's store and peer sync hand on the received bytes, never a re-encoding of the decoded
  value: prost drops unknown fields, so re-encoding would strip what a newer writer added and break the
  signature. The roster hash is SHA-256 of those bytes (section 13.1). The one re-encoder, `wgmesh admin`,
  refuses to edit a roster whose re-encoding differs from the stored payload (section 3.2).
- **Unknown is a case, not an accident.** An unknown roster `format` keeps the last roster and reports `upgrade
  required` (section 3.2). An unknown message type, enum number or key type byte is an explicit error or a
  counted `Unknown`, never a default.
- **Bound before you allocate, loop or wait.** 256 KiB per control frame and 128 KiB per roster the CLI will sign
  (section 4.2), 512 bytes per in-band datagram (section 13.4), eight candidates per peer (section 6.2), 64 peers
  and 2048 flows in the engine (section 11.2). A length from the wire is compared with its limit before a buffer
  is sized or a read is awaited (idioms.md §5). A limit DESIGN.md does not give is chosen, named as a constant and
  reported.
- **Sanitise addresses in one place.** A candidate from any source, the roster included, is dropped if it is
  loopback, unspecified, multicast, broadcast, link-local, has port 0, or lies inside the mesh prefixes; addresses
  travel unmapped, and relay handles are never accepted from the network (section 6.2). One function owns that
  list.
- **Authority comes from signatures only.** Membership, roles, policy and keys are read from a verified roster or
  record, whoever delivered it. The coordinator and the relays are trusted for availability only (section 2.2).
- **No cryptography of ours.** Signatures, key agreement, hashing and sealing come from the crates of section
  12.3. Secret bytes are never compared with `==`.
- **Rejecting is normal operation.** Count it, log it with the sender's `NodeId` and the object's kind, and carry
  on (§7).
- **Every decoder is testable in isolation**: a pure function of its bytes, with a property test over arbitrary
  input, a fuzz target and, for the formats of section 13.1, test vectors (testing.md).

## 11. Documentation

- Every public item gets a summary line. Say what it is or does in the design's terms. Include the unit when the
  type does not carry it (`keepalive_s`).
- Examples compile and run as doctests. Use `# fn main() -> Result<(), Error> { … # Ok(()) # }` so they can use
  `?`, and `no_run` when they touch files or the network.
- `# Errors` lists the failure cases when they are not obvious from the error type. `# Safety` goes on every
  `unsafe fn`. `# Panics` should not exist, because nothing panics.
- Link items with intra-doc links (``[`PeerOp`]``). The rustdoc gate (`-D warnings`) catches broken links.
- Doc tables: every row has the header's column count, and a `|` in a cell is escaped as `\|`, even inside
  backticks (`` `\|x\|` ``, closures, `||`). rustdoc's `invalid_markdown_table` fails the gate otherwise.
- A product name in prose that clippy's `doc_markdown` wants in backticks is added to `doc-valid-idents` in the
  root `clippy.toml` and in the four sans-IO crates' copies (WireGuard and GotaTun are there); identifiers and
  configuration keys go in backticks.
- Reference the design (`DESIGN.md section 6.4`) where a behaviour is a decision rather than an obvious
  consequence. A reader should find the reason in one hop.
- Doc examples use the documentation address ranges and made-up node names, like all other text in the
  repository.
