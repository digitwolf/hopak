# Architecture: crate rings, the sans-IO core, ports and adapters

In Rust the crate graph is the architecture. Cargo refuses cycles, and a crate cannot name anything it does not
depend on, so Clean Architecture's dependency rule ("source code dependencies can only point inwards", Martin 2012)
becomes one checkable rule: each workspace crate has a ring, and a normal dependency points to the same ring or an
inner one. SOLID carries over without inheritance, through crates, traits, enums and constructors.

Sources: Martin, "The Clean Architecture" (blog.cleancoder.com, 2012); Cockburn, "Hexagonal Architecture";
Seemann, "Composition Root"; the Rust API Guidelines (C-OBJECT, C-GENERIC, C-SEALED); `DESIGN.md` sections 2, 5.2
and 12. The crates, traits and functions named here are the design's; only the four inner crates exist, without the
path manager, the control client and the DNS codec (project.md has the status of each).

## Contents
1. Rings: the dependency rule as a crate-graph rule
2. Checking the rule
3. The sans-IO rule
4. SOLID in Rust, with wgmesh examples
5. When a trait is warranted (the port rule)
6. Ports and adapters: where things live
7. Composition roots
8. Delivery crates only translate
9. Authority stays where the design puts it

## 1. Rings: the dependency rule as a crate-graph rule

| Ring | Crates | Holds | May link |
|---|---|---|---|
| 0 kernel | `wgmesh-proto`, `wgmesh-trust`, `wgmesh-policy` | Wire schemas and codecs, signed state and its acceptance rules, the policy compiler: pure functions of their inputs | pure crates only (prost, hashing and signature crates, `zeroize`, `thiserror`) |
| 1 use cases and their ports | `wgmesh-core` | The backend trait and its types, the netmap and its differ, the path manager, the control client, the DNS codec; time and seeds as parameters | the same |
| 2 adapters | `wgmesh-kernel`, `wgmesh-host`, `wgmesh-engine` | Code that owns a platform or a framework and implements inner ports: netlink, the Linux host, the userspace engine | tokio, sockets, the netlink crates, `gotatun`, `smoltcp` |
| 3 composition and delivery | `wgmesh-coord`, `wgmesh-ffi`, `wgmesh-sim`, the binaries `wgmeshd`, `wgmesh-coord`, `wgmesh` | Wiring, the runtimes, the coordinator and its store, the C ABI, the simulator, the command line | also `rusqlite`, tokio's multi-thread runtime |

- A normal dependency (not dev, not build) points to the same ring or an inner one. Dev-dependencies are not
  architecture.
- Ring 0 has two allowed internal edges and no others: `wgmesh-trust` → `wgmesh-proto` and `wgmesh-policy` →
  `wgmesh-proto`. Trust and policy do not know each other. Same-ring edges in rings 2 and 3 are allowed.
- The Swift app and extension are beyond ring 3. They reach the core only through `wgmesh-ffi`.
- An upward need means the type is in the wrong place. Move shared vocabulary down, or invert the edge with a port
  owned by the inner crate. `wgmesh-proto` is the only crate every other crate may depend on, so vocabulary that
  policy, trust and core all use lives there (DESIGN.md section 12.1 lists those types).
- The backend trait lives in `wgmesh-core`, not beside either implementation, so that the engine never depends on
  the netlink crates, which do not build for Apple targets (section 12.1).

## 2. Checking the rule

`python3 .claude/skills/rust-dev/scripts/check-layers.py` reads `cargo metadata --no-deps --offline`, and the gate
runs it on every run. It looks at normal dependencies only, optional and target-specific ones included, and
fails on:
- an internal dependency that points outward, or an edge inside ring 0 other than the two above;
- a workspace package with no ring: a new crate needs a line in the script's `RING` table (the crates of DESIGN.md
  section 12.1 are already there);
- a framework crate linked below its ring. Ring 2 is the lowest for `tokio`, `tokio-util`, `tokio-stream`,
  `async-std`, `smol`, `mio`, `socket2`, `rayon`, `getrandom`, `rand`, `netlink-packet-wireguard`,
  `nl-wireguard`, `rtnetlink`, `gotatun`, `smoltcp`, `tun-rs` and `portmapper`; ring 3 for `rusqlite`;
- a feature below its ring: tokio's `full` never, tokio's `rt-multi-thread` in ring 3 only, and `rand_core`'s
  `os_rng` or `getrandom` from ring 2 outward;
- `wgmesh-engine` or `wgmesh-ffi` depending on `wgmesh-kernel`, `wgmesh-host` or a netlink crate;
- a ring 0 or ring 1 crate whose own `clippy.toml` is missing, lacks one of the std paths the script lists
  (`SANS_IO_STD`), or has a `doc-valid-idents` that differs from the root `clippy.toml` (§3).

It sees direct dependencies only, not what they pull in, so a pure-looking crate that opens sockets inside is
yours to notice. There is no known-violations list: the first violation fails the gate. Its output is one
`VIOLATION  …` line each, or `layers ok (N package(s))`.

## 3. The sans-IO rule

`wgmesh-proto`, `wgmesh-trust`, `wgmesh-policy` and `wgmesh-core` never open a socket or a file, read a clock,
spawn a thread or task, or draw randomness. They do not depend on tokio. Everything they need arrives as an
argument, and everything they want done leaves as a value:
```rust
impl PathManager {
    pub fn new(seed: Seed, now: Mono) -> Self;
    pub fn step(&mut self, now: Mono, ev: Event) -> Vec<Action>;
    pub fn next_deadline(&self) -> Option<Mono>;
}
pub fn build_netmap(
    state: &TrustState,
    me: NodeId,
    psks: &BTreeMap<NodeId, Psk>,
    wall_now: WallTime,
) -> Result<(Netmap, Option<WallTime>), NetmapError>;
```
(DESIGN.md section 12.2.)

- **Why.** The Linux agent, the iOS engine and the deterministic simulator drive the same state machines, so a
  connectivity bug is a seed that reproduces (section 14). Expiry, freshness and time-out rules are tested by
  passing times, with no sleeping and no mocks.
- **Time is two parameters.** Monotonic time orders events and measures intervals; wall-clock time is compared with
  signed dates (`not_after`, `issued_at`). The driver reads both and passes them in.
- **Randomness is a seed.** A generator seeded from an argument is fine in rings 0 and 1: `rand_chacha`, and
  `rand_core` without its `os_rng` and `getrandom` features, pass the check. `rand` and `getrandom` do not.
- **Determinism includes iteration order.** std's `HashMap` seeds its hasher from the operating system for each
  process. Where the order of a map reaches an output, such as the `Vec<Action>` of a step or the operations of a
  `diff`, use `BTreeMap` or sort.
- **A wake-up is a return value.** The core never sleeps. It returns `next_deadline`, and the driver delivers a
  `Tick` then (section 12.2).
- **Logging is allowed.** `tracing` macros do no I/O of their own; the binary installs the subscriber. Do not make
  logic depend on whether a log call happened.
- **Tests obey it too.** A unit test in these crates passes its times and seeds. Clippy applies the crate's
  lists to test code; of `lint-edit.py`'s sans-IO checks only the clock one looks at test code.

What checks the rule:
- **Dependencies:** `check-layers.py` (§2) keeps runtimes, socket crates and OS randomness out of rings 0 and 1.
- **std calls:** std is no dependency, so each of the four crates carries a `clippy.toml` with
  `disallowed-methods` and `disallowed-types`: `Instant::now` and `elapsed`, `SystemTime::now` and `elapsed`,
  `thread::spawn`, `scope`, `sleep` and `Builder`, `fs::read`, `read_to_string`, `write`, `File` and
  `OpenOptions`, and the std TCP, UDP and Unix socket types. Clippy rejects them, so the gate fails (checked
  on 1.100.1 in all four crates). The lists apply to the crate's unit tests, integration tests and `build.rs`
  as well, so a test there reads a fixture with `include_bytes!` and passes its times in.
- **As you type:** `lint-edit.py` reports `Instant::now` and `SystemTime::now` anywhere in the four crates as
  an error, and notes, in their non-test code: socket types, `std::fs` and `fs::` calls; `thread::spawn`,
  `thread::sleep` and anything `tokio::`; OS random sources.
- **Not checked by any tool:** iteration order of a `HashMap` reaching an output, and a pure-looking dependency
  that does I/O inside. Those are yours and the reviewer's.

A crate-level `clippy.toml` replaces the root file for that crate, so the four copies repeat the root's
`doc-valid-idents`; the ring check fails when they differ. A new sans-IO crate copies the file from an existing
one. There is no escape hatch inside these crates. Code that needs I/O is an adapter in ring 2 or a driver in
ring 3.

## 4. SOLID in Rust, with wgmesh examples

**Single responsibility: gather what changes for the same reason.** Knowledge of one format or rule lives in
exactly one place, and others call it. Two copies drift, and in a VPN the drift is a security defect. Wire codecs
live in `wgmesh-proto`; acceptance rules for rosters and records in `wgmesh-trust`; policy compilation in
`wgmesh-policy`. The derivation of a node's addresses from `node_id` (section 7.1) is one function, and so is
candidate sanitisation (section 6.2). *Anti-pattern:* the coordinator re-deriving "is this roster newer" with its
own comparison instead of calling the trust crate.

**Open/closed: closed sets are enums.** In-band message types, candidate classes, path states, `PeerOp` and roles
are closed sets fixed by the design. They are enums matched exhaustively, so a new variant fails to compile
everywhere it matters. The design has no plugin registry, and none should appear without a second real use.

**Liskov substitution: contracts are written and tested for every implementor.** A port's rustdoc states its
contract. For `WgBackend` that is the table C1 to C7 of section 5.2, and one list of cases is run against every
implementation: the namespace rig pins each row on the kernel backend and the engine, and the simulator's model
backend asserts the same list (sections 5.2 and 14). Write a contract case once, generic over the port:
```rust
/// Contract C3: `snapshot` returns the endpoint that `SetEndpoint` wrote.
pub async fn snapshot_returns_the_written_endpoint<B: WgBackend>(mut backend: B) -> Result<(), WgError> {
    let key = WgPublicKey::from_bytes([7; 32]);
    let endpoint = SocketAddr::from(([192, 0, 2, 7], 51821));
    let ops = [PeerOp::Upsert { key, initial_endpoint: None }, PeerOp::SetEndpoint { key, endpoint }];
    backend.apply(&ops).await?;
    let stats = backend.snapshot().await?;
    let seen = stats.iter().find(|p| p.key == key).and_then(|p| p.endpoint);
    if seen == Some(endpoint) { Ok(()) } else { Err(WgError::Other(format!("endpoint is {seen:?}"))) }
}
```
(`PeerOp::Upsert` is cut down here.) Every port method is required. A default that returns "unsupported" or does
nothing lets an implementor compile while breaking the contract. Where backends legitimately differ, the
difference is data the caller reads, as `BackendCaps` is, not a silently different method.

**Interface segregation: traits sized to one client; crates depended on at the smallest grain.** `WgBackend` has
four methods; host changes go through a separate `HostNet::apply(&HostState)` (section 12.2). Depending on a crate
compiles and links all of it, frameworks included, so ISP applies to crates too: the engine must not pull in
netlink, and the coordinator must not pull in the path manager's adapters.

**Dependency inversion: the policy crate owns the port; the composition root injects the adapter.** Control flows
outward (the core asks for a peer to be upserted) while the source dependency points inward (`wgmesh-kernel`
depends on `wgmesh-core`). Injection is a constructor or a generic parameter.

**Composition over inheritance.** Structs own their parts. Shared behaviour is a free function or a default derived
from required methods. Never `impl Deref` to make one struct look like another.

## 5. When a trait is warranted (the port rule)

Add a trait only when at least one of these holds:
- **(a) Two or more real implementations exist now.** `WgBackend` has three planned: the kernel backend, the
  GotaTun engine and the simulator's model. `HostNet` has the Linux host and, on iOS, the `apply_settings`
  callback (section 12.2).
- **(b) It inverts what would otherwise be an outward crate edge.**

Otherwise use the concrete type, a closure for a one-method dependency, or an enum for a closed set. In the
sans-IO crates the usual third reason, a boundary tests cannot control, does not arise: a clock is a `now`
argument, randomness is a seed, the network is bytes in and `Action`s out. Reach for events and actions before a
trait. A trait written only so a struct can be mocked, a trait per struct, and generics "for flexibility" add
indirection and parallel types with no substitution to show for them.

## 6. Ports and adapters: where things live

- **The port lives in the crate with the policy**; its errors are an enum owned by the port, of what the caller
  decides on. The adapter maps its backend's errors into them (api-and-errors.md §6 covers `WgError::Other`). No
  `Result<T, String>`, `struct XError(pub String)` or `anyhow` on a port.
- **The adapter's impl lives in the adapter crate**, which depends inward on the port's crate, or in the
  composition root around a local newtype. Never in the crate that owns the port. The orphan rule decides this.
- **Never wire an adapter into an inner crate with a Cargo feature.** Features are unified across the graph, so a
  default or "optional" adapter feature is effectively always on, and the ring check sees the edge. `portmapper`
  stays a feature of an outer crate, off until M5 (section 12.3).
- **Static dispatch for backends.** Backends are used through generics, never as trait objects (section 5.2). The
  methods return `impl Future<Output = …> + Send`, which keeps the futures `Send` and makes the trait not dyn
  compatible on purpose. An implementation that awaits writes `async fn`. One that never waits, such as an
  in-memory model, returns a ready future from a plain `fn`, because clippy's `unused_async_trait_impl` rejects an
  `async fn` with no `.await` (checked on 1.100.1):
  ```rust
  impl WgBackend for ModelBackend {
      fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> + Send {
          std::future::ready(Ok(self.peers.clone()))
      }
  }
  ```
- **Seal what only the workspace may implement** (C-SEALED: a private `Sealed` supertrait), so methods can be added
  without breaking anyone.

## 7. Composition roots

The composition root is the only place that names concrete adapters (Seemann: unique, and as close as possible to
the entry point). wgmesh will have these; none exists yet:
- The `main` of each binary: `wgmeshd` (kernel backend, Linux host, the agent's runtime), `wgmesh-coord` (store,
  sessions, its runtime) and `wgmesh` (the command line, and `wgmesh admin`'s signing).
- `wgm_start` in `wgmesh-ffi`: the engine, its runtime, the Swift callbacks.
- The simulator's harness, and each test's set-up.

Inner crates never build a runtime, open a socket, read a configuration or key file, or install a `tracing`
subscriber. Keep the roots thin on policy: a rule that needs no socket or store belongs in rings 0 or 1, where it
is tested without a runtime and runs unchanged in the simulator.

## 8. Delivery crates only translate

`wgmesh-ffi` maps C arguments to core calls and core values to C results (unsafe-ffi.md). The `wgmesh` command
line maps arguments to core and trust calls and prints. Neither computes domain values, decides acceptance or
re-derives an address; they ask the inner crates. A rule found in a delivery crate is a rule the simulator and the
other platform do not have.

## 9. Authority stays where the design puts it

The trust boundaries of DESIGN.md section 2.2 are code-placement rules as much as protocol rules:
- **Signing with the authority key happens in the `wgmesh admin` process only.** The daemons never load that key
  (section 4.6), so no library function reachable from `wgmeshd` or `wgmesh-coord` takes it.
- **The coordinator stores and forwards signed objects and holds no authority** (section 0). It checks signatures
  before storing, by calling `wgmesh-trust`, and nodes check again (section 4.1). It never builds a roster, a
  record, a key or a filter of its own: a coordinator that produces no filter cannot widen one (section 8.2).
- **Every node compiles its own policy** from the verified roster (section 8.2). Nothing accepts a compiled result
  from the network.
- **Relays forward ciphertext.** There is no relay protocol to implement (section 13.5), and no code path hands a
  relay anything but WireGuard packets.
