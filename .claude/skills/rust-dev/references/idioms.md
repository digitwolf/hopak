# Idiomatic modern Rust for wgmesh (edition 2024, MSRV 1.95)

## Contents
1. Modern features to prefer (with the version that stabilised them), and what waits for a bump past 1.95
2. Control flow
3. Ownership and borrowing
4. Iterators and collections
5. Numbers, ids and bytes
6. Errors
7. Types and API shape
8. Anti-patterns common in generated Rust
9. Edition 2024 changes that affect everyday code, and toolchain changes since 1.95

Everything up to Rust 1.95 is available. On 2026-11-27 every row of the first table compiled on the installed 1.95
toolchain, and every row of the second compiled on 1.100.1 and failed on 1.95. With `rust-version` set, clippy's
`incompatible_msrv` lint rejects std APIs that are newer than that, but not macros or syntax; `gate.sh --msrv`
catches those. The wgmesh types in the examples (`NodeId`, `PeerOp`, `Netmap` and the rest) exist in the four
inner crates; the examples are illustrations, and the code is the authority on their exact shape.

## 1. Modern features to prefer

| Prefer | Since | Instead of |
|---|---|---|
| `let Some(x) = opt else { return Err(…) };` | 1.65 | `match` or `if let` used only for an early return |
| `if let Some(a) = x && let Ok(b) = f(a) && b > 0 { … }` (let chains, edition 2024) | 1.88 | nested `if let` pyramids |
| `#[expect(lint, reason = "…")]` | 1.81 | `#[allow(lint)]`, which never warns when it goes stale |
| `std::sync::{LazyLock, OnceLock}`, `std::cell::{LazyCell, OnceCell}` | 1.80 / 1.70 | `lazy_static!`, `once_cell` |
| `opt.is_some_and(\|v\| …)`, `res.is_ok_and(…)` | 1.70 | `map_or(false, …)`, `matches!(opt, Some(v) if …)` |
| `opt.is_none_or(\|v\| …)` | 1.82 | `map_or(true, …)` |
| `opt.take_if(\|v\| …)`, `vec.pop_if(\|v\| …)` | 1.80 / 1.86 | check, then `take()` or `pop()` |
| `slice.get_disjoint_mut([i, j])`, `map.get_disjoint_mut([&a, &b])` | 1.86 | `split_at_mut` tricks or unsafe |
| `vec.extract_if(.., \|v\| …)`, `map.extract_if(…)` | 1.87 / 1.88 | `retain` plus a cloned copy of the removed items |
| `buf.split_first_chunk::<N>()`, `first_chunk`, `last_chunk`, `buf.split_at_checked(n)` | 1.77 / 1.80 | `buf[..N].try_into().unwrap()`, `split_at`, which panics |
| `slice.as_chunks::<N>()` | 1.88 | `chunks_exact(N)` + `try_into` per chunk |
| `slice.chunk_by(\|a, b\| …)` | 1.77 | hand-written run grouping |
| `iter::repeat_n(x, n)` | 1.82 | `repeat(x).take(n)` |
| `iter.is_sorted_by_key(…)` | 1.82 | `windows(2).all(…)` |
| `a.div_ceil(b)`, `n.isqrt()`, `a.midpoint(b)` | 1.73 / 1.84 / 1.85 | `(a + b - 1) / b`, float sqrt round trips |
| `NonZero<u16>` | 1.79 | `NonZeroU16` (still fine, but the generic form composes) |
| `impl Iterator<Item: Display>` (associated type bounds) | 1.79 | a separate generic plus a `where` clause |
| `const { … }` inline blocks, e.g. `[const { Vec::new() }; N]` | 1.79 | helper `const` items |
| exclusive range patterns `0..10 =>` | 1.80 | `0..=9` |
| `core::error::Error` | 1.81 | — (error types usable without `std`) |
| `&raw const x` / `&raw mut x` | 1.82 | `ptr::addr_of!` / `addr_of_mut!`, or `&x as *const _`, which creates a reference first |
| `impl Trait + use<'a, T>` (precise capturing) | 1.82 | the `Captures` trick |
| `Box::new_uninit` | 1.82 | raw allocation |
| trait upcasting `&dyn Sub` to `&dyn Super` | 1.86 | `fn as_super(&self) -> &dyn Super` helpers |
| `Cell::update(\|v\| v + 1)` | 1.88 | `c.set(c.get() + 1)` |
| `#[diagnostic::on_unimplemented(message = "…")]` on our traits | 1.78 | cryptic trait-bound errors for implementers |
| `#[derive(Default)]` with `#[default]` on an enum variant | 1.62 | a hand-written `impl Default` |
| `Result::flatten`, `iter::chain(a, b)`, `strict_add` and other `strict_*` integer ops, `RwLockWriteGuard::downgrade`, `fmt::from_fn`, `slice.as_array::<N>()` | 1.89–1.93 | nested `and_then(\|r\| r)`, `a.into_iter().chain(b)`, `checked_*` then `expect`, drop and re-lock, one-off `Display` wrapper structs, `try_into().unwrap()` |
| write `Foo<'_>` when a return type borrows (the `mismatched_lifetime_syntaxes` lint warns otherwise) | 1.89 | hidden elided lifetimes in paths |
| `slice.array_windows::<2>()`, `LazyLock::get`, `Peekable::next_if_map` | 1.94 | `windows(2)` with indexing, forcing a lazy just to peek at it |
| `if let` guards in `match` arms (`Some(x) if let Ok(v) = parse(x) => …`), `cfg_select! { … }`, `vec.push_mut(x)`, `atomic.update(order, order, \|v\| …)`, `atomic.try_update(…)` | 1.95 | nested matches, the `cfg-if` crate, `push` then `last_mut().unwrap()`, `fetch_update` (deprecated on 1.100, which fails the gate) |

### Newer than 1.95: only after an agreed bump

A minimum-version bump is the owner's call, so do not use these yet. Clippy's `incompatible_msrv` flags the rows
that carry a version, and that version is the one it reported. The three rows marked *syntax* slip past clippy
and fail only in `gate.sh --msrv`; the release that stabilised them was not checked. Once `rust-version` rises,
the rows up to the new minimum become the preferred forms and clippy may start suggesting them in existing code,
so a bump is a task of its own, with a workspace gate run.

| Prefer after the bump | Since | Instead of (today's form) |
|---|---|---|
| `assert_matches!(err, RosterError::Rollback { .. })`, with `use std::assert_matches;` (*syntax*) | after 1.95 | `assert!(matches!(err, …), "{err:?}")` |
| `#[std::derive(…)]` as a path (*syntax*) | after 1.95 | `#[derive(…)]`, which stays the normal form |
| `fn parse(..) -> Result<T, !>` (*syntax*) | after 1.95 | `std::convert::Infallible` |
| `std::range::Range<u32>` in fields: it is `Copy`, and `(a..b).into()` builds it | 1.96 | `ops::Range`, which is not `Copy`, or a `(start, end)` pair |
| `x.bit_width()` | 1.97 | `u32::BITS - x.leading_zeros()` |
| `opt.map_or_default(f)` | 1.98 | `map(f).unwrap_or_default()` |
| `cond.ok_or(MyError::X)?` on a `bool` | 1.98 | `if !cond { return Err(…) }`, which may still read better |
| `s.strip_circumfix("[", "]")` | 1.98 | `strip_prefix` then `strip_suffix` |
| `n.format_into(&mut NumBuffer::new())`: an integer to `&str` without allocating | 1.98 | `n.to_string()` or `write!` on hot paths |
| `Path::is_empty` | 1.98 | `as_os_str().is_empty()` |
| `String::from_utf8_lossy_owned(bytes)` | 1.99 | `String::from_utf8_lossy(&bytes).into_owned()` |
| `Box::into_non_null` at the C ABI | 1.99 | `Box::into_raw`, which yields a `*mut T` |
| `core::mem::DropGuard::new(state, \|s\| restore(s))`, defused with `DropGuard::dismiss(guard)` | 1.100 | a one-off guard struct with a `Drop` impl |
| `s.trim_prefix("wgm1.")` | 1.100 | `s.strip_prefix("wgm1.").unwrap_or(s)` |
| `flag.toggle()`, `Vec::from_fn(n, \|i\| …)` | 1.100 | `flag = !flag`, `(0..n).map(…).collect()` |

- A `DropGuard`, like any destructor, runs on early returns and `?`, but not on a release panic (rule 1), so it
  never guards durable state.
- Still unstable on 1.100.1 (checked): `std::sync::nonpoison::Mutex`. std's `Mutex` therefore still poisons
  (concurrency.md §7).

## 2. Control flow

Replace early-return `match` with `let … else`. This is the in-band datagram header of DESIGN.md section 13.4:
```rust
// Before
let (header, body) = match buf.split_first_chunk::<4>() {
    Some(parts) => parts,
    None => return Err(InBandError::Truncated { got: buf.len() }),
};
// After
let Some((&[version, kind, _, _], body)) = buf.split_first_chunk::<4>() else {
    return Err(InBandError::Truncated { got: buf.len() });
};
```

Use let chains instead of nesting when every step can fail independently:
```rust
if let Some(stats) = snapshot.get(&prober)
    && let Some(endpoint) = stats.endpoint
    && !netmap.is_relay_handle(endpoint)
{
    ack.observed = Some(endpoint);
}
```

Match your own enums exhaustively. A `_ =>` arm compiles silently when someone adds a candidate class, and then
tries it in the wrong step (section 6.2):
```rust
// Before
let step = match candidate.class { CandidateClass::Local => 1, CandidateClass::Reflexive => 3, _ => 2 };
// After: every variant is a decision, so the compiler finds new ones for you
let step = match candidate.class {
    CandidateClass::Local => 1,
    CandidateClass::Static | CandidateClass::Portmapped | CandidateClass::Global => 2,
    CandidateClass::Reflexive => 3,
};
```
A value from the wire is not one of our variants until it has been converted: an unknown type byte or protobuf
enum number from a newer peer becomes an explicit error or an `Unknown` case that is counted. Foreign
`#[non_exhaustive]` enums need a wildcard arm; make it the same kind of explicit decision, never a silent `{}`.

Return early and keep the happy path unindented. Two levels of nesting inside a function body is a smell. Extract a
function or invert the condition.

## 3. Ownership and borrowing

Borrow in parameters:
```rust
// Before
fn label(name: &String, tags: &Vec<String>, path: &PathBuf) -> String
// After
fn label(name: &str, tags: &[String], path: &Path) -> String
// For owned-or-borrowed input that the function stores: take ownership, and let callers decide.
fn rename(&mut self, name: impl Into<String>)
```

Do not clone to satisfy the borrow checker. Restructure instead:
```rust
// Before: clones every peer each tick to call a &mut self method
for peer in self.netmap.peers.clone() { self.update_path(&peer); }
// After: borrow disjoint fields
let Self { netmap, paths, .. } = self;
for peer in &netmap.peers { paths.update(peer); }
```
```rust
// Before
let actions = self.pending.clone(); self.pending.clear();
// After
let actions = std::mem::take(&mut self.pending);
```
Cloning is fine for cheap handles (`Arc`, channel senders) and at genuine ownership boundaries, such as sending to
another task. A netmap is shared as `Arc<Netmap>` (section 12.2). Put `Arc::clone(&x)` where readers should see
that it is only a refcount bump. A secret is not a cheap handle: every clone is another copy to wipe.

Shared mutable state (`Arc<Mutex<T>>`, `Rc<RefCell<T>>`) is a design choice, not a default. wgmesh's defaults are:
- A sans-IO state machine with one owner task that feeds it events (concurrency.md §3).
- A `watch` channel, or an `Arc` swapped whole, for state that many read and one writes.
- `&mut` passed down the call stack.

## 4. Iterators and collections

```rust
// Before
let mut out = Vec::new();
for i in 0..members.len() { out.push(parse_member(&members[i])?); }
// After
let out = members.iter().map(parse_member).collect::<Result<Vec<_>, _>>()?;
```
- Do not `collect()` just to iterate again. Chain the adapters, or return `impl Iterator<Item = …> + use<'_>`.
- Use `zip`, `array_windows`, `as_chunks`, `enumerate`, `rev`, `step_by` and `split_first` in place of index
  math. The `indexing_slicing` lint pushes you there.
- `Vec::with_capacity(n)` when `n` is known and ours. When `n` came off the wire, cap it first: a huge capacity
  aborts the process. `extend` over `push` loops; `retain` over filter-and-rebuild.
- A collection filled from the network has a limit, and the code says what happens past it: reject the message, or
  keep the first N and count the rest. Never grow without one.
- Choose the structure by access pattern. `Vec` plus sort is the default. Use `BTreeMap` and `BTreeSet` when the
  order reaches an output, as in the compiled policy's `visible: BTreeSet<NodeId>` (section 8.2), or for range
  queries. Use `HashMap` for keyed lookups whose iteration order never leaves the function: std seeds its hasher
  per process, so an action list built by iterating one differs from run to run and a simulator seed no longer
  reproduces.

## 5. Numbers, ids and bytes

Convert explicitly:
```rust
// Before (the pedantic cast lints fire; a port above 65535 silently becomes another port)
let port = candidate.port as u16;
// After
let port = u16::try_from(candidate.port).map_err(|_| CandidateError::Port { got: candidate.port })?;
let wide = u64::from(seq);             // lossless, so use From
```
If truncation really is intended, say why:
```rust
#[expect(clippy::cast_possible_truncation, reason = "milliseconds since boot fit u64 for 584 million years")]
let ms = elapsed.as_millis() as u64;
```

Do arithmetic on wire numbers and on times with the checked forms. `dev` builds have overflow checks, so `+`
panics there; release builds have none, so it wraps and the wrong value is acted on:
```rust
let not_after = issued_at.checked_add(RECORD_VALIDITY).ok_or(RecordError::TimeOverflow { issued_at })?;
let step = next.0.checked_sub(have.0).filter(|step| (1..=MAX_SERIAL_STEP).contains(step));
// A wall-clock stamp from the kernel can lie in the future: an age that cannot be computed is unknown.
let age = wall_now.duration_since(stamp).ok().filter(|age| *age <= MAX_PLAUSIBLE_AGE);
```

Read fixed-width fields without indexing. A control frame is a 4-byte big-endian length and a body of at most
256 KiB (section 4.2); the length is checked before anything waits for or stores that many bytes:
```rust
let Some((prefix, rest)) = buf.split_first_chunk::<4>() else { return Ok(None) };
let len = usize::try_from(u32::from_be_bytes(*prefix)).unwrap_or(usize::MAX);
if len > MAX_FRAME {
    return Err(FrameError::TooLong { len });
}
Ok(rest.split_at_checked(len).map(|(body, rest)| Frame { body, rest }))
```
A slice pattern reads a field whose length decides its meaning, such as a candidate address of 4 or 16 bytes
(section 13.4):
```rust
let ip = match *bytes {
    [a, b, c, d] => IpAddr::from([a, b, c, d]),
    _ => {
        let wide = <[u8; 16]>::try_from(bytes).map_err(|_| CandidateError::IpLength { got: bytes.len() })?;
        IpAddr::from(wide)
    }
};
```

Keep ids and keys in newtypes:
```rust
// Before: both calls compile, and one of them configures the PSK as the peer key
fn upsert(&mut self, key: [u8; 32], psk: [u8; 32])
// After
fn upsert(&mut self, key: WgPublicKey, psk: Option<Psk>)
```
A number that names something (`NodeId`, `Serial`, `RecordSeq`) converts from its wire form once, with
`TryFrom`, and back with `From` (§7). Bare integers remain for counts and lengths.

## 6. Errors

```rust
/// Why an in-band datagram was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InBandError {
    /// The datagram is longer than the format allows.
    #[error("datagram is {len} bytes, the limit is {max}", max = MAX_DATAGRAM)]
    TooLong { len: usize },
    /// The datagram ends inside its header.
    #[error("datagram truncated: the header is 4 bytes, got {got}")]
    Truncated { got: usize },
    /// The type byte names no message.
    #[error("unknown in-band message type {got:#04X}")]
    UnknownType { got: u8 },
}
```
- No `#[non_exhaustive]`: other workspace crates match this enum, and the attribute would force a `_ =>` arm there.
- Messages are lowercase and carry no trailing period. A variant that wraps a cause never prints it (`{0}`,
  `{source}`): the chain does, and printing it twice garbles every report.
- `#[from]` suits a lower layer's domain error with one meaning here. `io::Error`, `prost::DecodeError` and
  `rusqlite::Error` get `#[source]` beside context fields instead (api-and-errors.md §6).
- Add context as fields, not as formatted strings. Logs and tests can then match on the variant. The context is
  what was wrong (a length, a serial, a node id), never the offending bytes and never a secret.
- Render errors that leave the process with the whole chain (`chain(&e)`), never `to_string()` or `%e` alone.
- Log **or** return an error, never both. Double reporting turns one fault into two log lines at different layers.
- Map lower-level errors at module boundaries (`map_err(|source| CacheError::Read { path, source })`) so the
  caller learns *which* file failed.
- `Option` means "absent is normal", as with a peer that has no endpoint yet. `Result` means "something went
  wrong". Do not use `Option` to throw away an error's reason.

## 7. Types and API shape

Make invalid states unrepresentable:
```rust
// Before: eight combinations, most of them meaningless
struct PeerPath { direct: bool, endpoint: Option<SocketAddr>, relay: Option<NodeId> }
// After
enum PeerPath { Direct { endpoint: SocketAddr }, Relayed { via: NodeId }, Unreachable }
```

Validated newtypes keep the field private, check on the way in, and implement `TryFrom`:
```rust
/// A member, spoke or invite number: 16 bits, assigned in the roster and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(u16);

impl TryFrom<u32> for NodeId {
    type Error = NodeIdOutOfRange;

    fn try_from(wire: u32) -> Result<Self, Self::Error> {
        u16::try_from(wire).map(Self).map_err(|_| NodeIdOutOfRange { got: wire })
    }
}
```

- Options structs with `Default`, used as `Limits { max_peers: 64, ..Default::default() }`, beat constructors with
  more than three arguments. Use a builder when construction has ordering or validation rules.
- A trait must earn its place (architecture.md §5): two real implementations now, as `WgBackend` has, or an
  inverted crate edge. One implementation plus tests needs no trait: use the real type with in-memory inputs.
  Inside the sans-IO core even a clock is no trait, because time is a parameter.
- Take `impl Trait` or generics in arguments when callers vary. Backends are generic parameters (`B: WgBackend`),
  never `dyn`, because the trait's methods return futures (section 5.2).
- Visibility: `pub(crate)` by default, and `pub` only for the crate's API. The `unreachable_pub` lint flags leaks.
  Keep invariant-bearing fields private.

## 8. Anti-patterns common in generated Rust

Each of these shows up in agent-written code. Check your diff for them:

1. `unwrap()` or `expect()` "because it cannot fail". If it truly cannot, the types should prove it (`let … else`,
   `NonZero`, `split_first_chunk`). Here the lint rejects it anyway.
2. `.clone()` sprinkled until the borrow checker stops complaining. `Arc<Mutex<_>>` or `Rc<RefCell<_>>` as the
   default architecture.
3. `String` or `Vec<u8>` for everything: parameters, ids, keys, enum-like states and error types.
4. `Box<dyn Error>`, `Result<_, String>` or `anyhow` in library APIs; no clippy lint catches these. Errors that
   lose their source (`map_err(|e| X(e.to_string()))`) or print it twice (`#[error("io: {0}")]` on a `#[from]`).
   `#[from] io::Error` with no path. Errors that are both logged and returned.
5. `_ =>` on our own enums. `bool` or `Option<bool>` parameters.
6. Index loops, `as` casts, `+` on numbers a peer chose, and `.len() - 1`, which underflows on an empty slice.
7. `pub` fields plus a getter and setter for each one. `pub` items that should be `pub(crate)`.
8. Premature abstraction: traits, generics or macros for a single use, a trait per struct so it can be mocked. The
   opposite is also common: copy-pasted blocks that should be one function.
9. Decoding a payload and acting on it before its signature is checked. Decoding and re-encoding a signed payload
   before it is stored or forwarded. Sizing a buffer or a loop from a length the peer sent.
10. `#[derive(Debug, Clone, Copy, PartialEq)]` on a key or token type. A secret in a log field, an error message
    or an `assert!` message.
11. `Instant::now()`, `SystemTime::now()`, a random draw, a socket or a spawn inside a sans-IO crate "just for
    this one case". The value is a parameter; the call belongs to the driver.
12. Blocking I/O on a Tokio thread: `std::fs`, `rusqlite`, `std::process::Command::output` or `thread::sleep`
    inside an `async fn`. Also: a second runtime, `block_on` inside async code, `unbounded_channel`, an `interval`
    left on `Burst`, a lock guard alive across `.await`.
13. `thread::sleep` as synchronisation, in tests or in code. Wait on a channel or the event itself; in async tests
    use paused time, and in sans-IO tests pass the time in.
14. `#[allow(dead_code)]` scaffolding, commented-out code, `todo!()` placeholders and TODO comments left behind.
15. Reimplementing std: manual clamp, min or max, manual `split_once`, `chunks` or `windows`, or hand-rolled
    `retain`.
16. `.iter().count()` for a length, `collect()` then `iter()`, and `into_iter()` on a reference.
17. `unsafe` to go faster without a measurement, or to get around the borrow checker.
18. `println!` or `eprintln!` for diagnostics. Global `static` state behind a `Mutex`.
19. Magic numbers with no named const and unit. Keep `const MAX_DATAGRAM: usize = 512;` in one place, with the
    DESIGN.md section that sets it.
20. Tests named `test1`, tests that only assert `is_ok()`, and no test for the error path.
21. Dependencies that point outward: the core depending on `wgmesh-kernel` (or wiring it in through a default
    Cargo feature), acceptance rules in the coordinator or the C ABI, a port method with a stub default. See
    architecture.md.

## 9. Edition 2024 changes that affect everyday code, and toolchain changes since 1.95

- `extern` blocks are written `unsafe extern "C" { … }`, and export attributes are `#[unsafe(no_mangle)]` and
  `#[unsafe(export_name = "…")]`.
- `unsafe_op_in_unsafe_fn` applies, and the workspace denies it. Inside an `unsafe fn`, each unsafe operation still
  needs its own `unsafe {}` block with a `// SAFETY:` comment.
- `static mut` references are denied. Use atomics, `LazyLock`, `OnceLock` or a `Mutex`.
- Return-position `impl Trait` captures every in-scope lifetime and type parameter. Use `use<…>` to capture less when
  a borrow must not extend.
- Temporaries in an `if let` scrutinee drop before the `else` branch, and tail-expression temporaries drop before
  locals. Lock guards created there are released earlier than in edition 2021.
- `std::env::set_var` and `remove_var` are `unsafe`. Tests must not mutate the environment. Pass configuration
  explicitly.
- `gen` is a reserved keyword. `Box<[T]>` iterates by value.
- rustfmt uses style edition 2024, with version-sorted imports inside each group. Run `cargo fmt` rather than
  hand-ordering `use` lines; the three import groups and everything else rustfmt skips are in style.md.

Edition 2024 is still the newest edition. The gate runs the current stable even though the minimum stays at 1.95,
so the newest release's lints and deprecations apply to today's code under `-D warnings`. Each of these fails
the gate on 1.100.1 (reproduced), and catches code that older habits produce:
- `fetch_update` on atomics is deprecated. Use `try_update`, which takes the same arguments and exists on 1.95.
- clippy's pedantic `assert_is_empty` rejects `assert!(v.is_empty())`, and `manual_assert_eq` rejects
  `assert!(a == b)` (testing.md).
- clippy's pedantic `unused_async_trait_impl` rejects an `async fn` in a trait impl that never awaits. Return
  `std::future::ready(…)` from a plain `fn` instead (architecture.md §6).
- rustc's `c_void_returns` rejects an `extern` declaration that returns `c_void` (unsafe-ffi.md).
- rustdoc's `invalid_markdown_table` rejects a table row with a stray `|`, a code span included, so doc tables
  escape it as `\|` (api-and-errors.md §11).
- The legacy integer modules are deprecated: write `u32::MAX`, not `std::u32::MAX`.

A new stable can add more of these to code nobody touched. project.md says what to do then.
