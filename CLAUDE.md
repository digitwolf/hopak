# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Hopak: a self-hosted post-quantum mesh VPN in Rust (CNSA 2.0 PQC QUIC + X.509 `ML-DSA` mTLS primary default, with WireGuard selectable as fallback) that connects Linux, iOS, and Android devices. `DESIGN.md` is the source of
truth; `docs/architecture.md` is a short overview of it, with diagrams and pointers into its sections.

Milestone 1 (DESIGN.md section 16.2) is built and running on the hub (`tests/m1-netns.sh`). Spike S2 passed
(decision-log row 101), and spikes S7, S8, and S9 pass for the sibling CNSA 2.0 PQC QUIC backend
(`crates/hopak-quinn`, `tests/docker/quic-s9.sh`). M2 is built: joining, gossip and peer sync, policy with
port rules, the internet exit for devices, and mesh DNS (`tests/m2-netns.sh`, `tests/docker/m2.sh`). M3 is
wired end-to-end: `hopak-core::path`, `hopak-sim` (10,000 seeds), `hopak-host` non-destructive `nft` reloads
+ `NETLINK_NETFILTER` `@pinned` + `@relay_pairs` + `LinkMonitor`, `hopakd` `PathManager`/`NetlinkPinDriver`/
`LinkMonitor` integration, and `hopak netcheck`. M4's userspace engine (`hopak-engine`) and C ABI (`hopak-ffi`,
Miri clean) are built alongside `ios/spoke-engine` (now gated in `gate.sh`). M5 hardening and ops are built
across `hopak-coord` (backup/restore, bounded audit, metrics), `hopakd` (witness freshness, core-dump disable,
zeroized local frames, gateway teardown, listener re-handover), `hopak-kernel` (zero-secret dump parser),
`hopak-host` (exit/LAN firewall hardening), and `hopak` (admin backup/restore/log/authority/node set/bugreport
and pre-sign policy safety). The adaptive UDP port defense firewall (`DESIGN.md` §5.9,
`designs/udp-port-defense-firewall.md`) is implemented and verified end-to-end across Rings 0–3
(`hopak-core::defense`, `hopak-host` `raw_prerouting`/`raw_output` + `BanHandle` + `NflogReader`, `hopak-quinn`
`FastDropCache`, `hopak-engine` mobile `ShedMemory`, `hopakd` `DefenseRuntime`, and `hopak defense` CLI),
with full real-kernel `netns` (43/43), Docker attack lab (`tests/docker/defense.sh`, 19/19), sustained load
(`spikes/s8-defense-load`), and interactive HTML dashboard (`docs/defense-report.html`). The principal security
review (`review/README.md`: 56 findings across CRYPTO/CORE/WEB/HOST/KERN/UPD/ENGINE/IOS/CI/DEPLOY) is fully
remediated and profiled (`docs/perf-report.html`, including RFC 8452 `AES-256-GCM-SIV` NMR outer stealth and
QUIC SPKI pinning in `hopak-quinn`). Home Edge Shield (`DESIGN.md` §5.10, `designs/home-edge-shield.md`) also
includes curated Threat-IP CIDR blocklists across Rings 1–3 (`crates/hopak-core/src/edge/threat_feed.rs`,
kernel `nftables` `flags interval` sets `@edge_threat_cidr_v4`/`@edge_threat_cidr_v6` in `table inet hopak-edge`,
sans-HTTP `hopakd` live protected-prefix subtraction, privilege-separated TLS 1.3 `hopak edge feeds` CLI, and
`bin/hopak/systemd/hopak-edge-feeds.{service,timer}`).

Status lives in `README.md` (per crate), `tools/status.toml` (per milestone and spike) and `docs/architecture.md`
section 13, which also lists where the documents and the code disagree. They go stale quickly: check the code and
`git log` before relying on them. `ISSUES.md` holds the open problems.

## Layout

- `DESIGN.md`: the design to build from. Start with sections 0 (summary), 16 (spikes and milestones), 17 (risks) and 19 (review log).
- `docs/architecture.md`: the overview: system context, components and trust, crate rings, status. Where it and `DESIGN.md` differ, `DESIGN.md` wins.
- `README.md`: one-page index of this folder, with the install steps for the hub.
- `research/`: five fact-checked research reports the design cites as [R1] to [R5].
- `designs/`: the four proposals and three judge critiques the design was merged from. Historical; do not edit.
- `interim-star/`: shell scripts for a plain kernel-WireGuard star (hub plus stock-app spokes) that carries the phone until milestone 1.
- `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml`: the workspace, its lint wall and its licence policy.
- `crates/`: the library crates: the four sans-IO crates, `hopak-kernel`, `hopak-quinn`, `hopak-host`, `hopak-engine`, `hopak-ffi`, `hopak-sim`, and `hopak-coord`. `hopak-proto`, `hopak-trust` and `hopak-policy` each have a `fuzz/` package outside the workspace.
- `bin/`: the agent `hopakd` (with a `fuzz/` package and its unit file) and the command line `hopak`.
- `tests/m1-netns.sh`: milestone 1's exit criteria 1 to 4 inside `unshare -Urn`; not part of the gate.
- `tests/docker/defense.sh`: five-scenario rootless Docker E2E UDP attack simulation lab (`--json` output).
- `ios/`: the iOS app and packet-tunnel extension (see iOS below).
- `spikes/s2-nested/`: spike S2's harness (Python standard library, in unprivileged namespaces). Findings in `RESULTS.md`, raw output in `results/`.
- `spikes/s8-defense-load/`: standalone sustained high-PPS UDP defense load benchmark (`--json` output).
- `tools/dashboard.py`, `tools/status.toml`: a status page built from the repository and the hand-kept milestone and spike status.
- `tools/defense_report.py`, `docs/defense-report.html`: self-contained interactive HTML report generator and rendered UDP defense verification report.
- `ISSUES.md`: open cross-crate problems, numbered. It takes the place of TODO comments.
- `.claude/`: the `rust-dev` agent and skill, with the gate scripts.

The rest of the planned workspace (the other crates, `tests/netns`) is described in DESIGN.md section 12.1. Create its parts when a milestone needs them, not before.

## Architecture

The crates form four rings (DESIGN.md section 12.1, `docs/architecture.md` section 11). A dependency on another
Hopak crate points to the same ring or an inner one; `check-layers.py` enforces this as a gate step.

| Ring | Crates | Holds |
|---|---|---|
| 0, pure kernel | `hopak-proto`, `hopak-trust`, `hopak-policy` | wire schemas and bounded codecs; keys, signatures, sealed files and `TrustState`; the policy compiler. `trust` and `policy` depend on `proto` only. |
| 1, sans-IO core | `hopak-core` | the `WgBackend` port, the netmap builder, the differ, `DeviceSync`, control client, gossip, DNS codec, path manager, adaptive UDP port defense (`defense`), Home Edge Shield Threat-IP CIDR presets/parser/coalescer/subtractor (`edge/threat_feed.rs`) |
| 2, adapters | `hopak-kernel`, `hopak-quinn`, `hopak-host`, `hopak-engine` | kernel WireGuard over generic netlink; PQC QUIC + rustls mTLS backend (`AES-256-GCM-SIV` stealth, SPKI pinning) + `FastDropCache`; Linux links, addresses, routes, nftables (`raw_prerouting`/`raw_output`, `table inet hopak-edge` `@edge_threat_cidr_v4`/`v6`), netlink `@pinned`/`BanHandle`/`NflogReader`, `LinkMonitor`, doctor; userspace iOS mesh engine + mobile `ShedMemory` |
| 3, composition | `hopak-coord`, `hopak-ffi`, `hopak-sim`, `hopak-update`, `hopak-web`, `hopakd`, `hopak` | the coordinator, the iOS C ABI, the deterministic simulator, the PQC auto-updater & TLS 1.3 `FeedHttpClient`, the HTTPS/mTLS admin web UI, the agent (strictly sans-HTTP), the command line (`hopak edge feeds ...`, `hopak-edge-feeds.{service,timer}`) |

- Rings 0 and 1 are sans-IO: no runtime, clock, socket, file, thread or OS randomness. Time and seeds are parameters
  (`step(now, Event) -> Vec<Action>`) and output order is deterministic, so one core serves Linux, iOS and the
  planned simulator. Each of the four crates has its own `clippy.toml` that forbids std's clocks, sockets, files and
  threads. It replaces the root `clippy.toml`, so a change to `doc-valid-idents` there is repeated in all four (the
  gate fails when the copies differ).
- Ports live in `hopak-core` and their implementations in the adapters, used as generics (`B: WgBackend`).
- A new workspace crate needs a ring in `RING` of `.claude/skills/rust-dev/scripts/check-layers.py`, an entry in
  `[workspace.dependencies]`, and its source files in the same change.
- `hopak-coord` uses `proto` and `trust`, not `core`: it stores and distributes signed objects and holds no private
  key. Its daemon is a bin target of that crate, with its unit in `crates/hopak-coord/systemd/`. `hopak` links
  the agent crate `hopakd` as a library.
- At run time `hopak admin` is the only process that loads the sealed authority key. It reaches the agent over
  `agent.sock` and the coordinator over `admin.sock`. The agent (root, two capabilities) owns `hpk0` (the mesh),
  `hpk-gw0` (stock-app spokes) and the `inet hopak` nftables table. The coordinator runs unprivileged, on Unix
  sockets only. Signed objects are verified before they are decoded, and stored and forwarded as received.
- `crates/hopak-proto/build.rs` generates the protobuf types from `crates/hopak-proto/proto/` with prost-build, so
  building needs `protoc`.
- The gate does not build the 7 standalone `fuzz/` packages (`hopak-proto`, `hopak-trust`, `hopak-policy`,
  `hopak-core`, `hopak-host`, `hopak-coord`, `bin/hopakd`), which hold 19 fuzz targets. Nightly, Miri, and
  `cargo-fuzz` are installed (ISSUES #4 closed): Miri passes on `hopak-host` and `hopak-ffi`
  (`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p hopak-ffi`), and all
  19 fuzz targets pass under `cargo +nightly fuzz run`.

## iOS

`ios/` is a SwiftPM package: the UIKit app `Hopak` (no SwiftUI: its macros need a macOS-only plugin), the
packet-tunnel extension `HopakTunnel` and the shared `HopakShared`. `ios/rust-probe` is spike S4's Rust static
library, a Cargo project of its own outside the workspace and the gate; the engine's library replaces it in M4.

- Build the probe with `ios/rust-probe/build-ios.sh` (aarch64-apple-ios, packed into the gitignored `ios/CHopakProbe.xcframework`), then the app with `ios/scripts/deploy.sh build --sign --ipa`. Without arguments `deploy.sh` also installs and launches it on the USB-connected iPhone.
- Always go through `deploy.sh`: it uses the patched xtool (the Network Extension entitlement) and a shim that forces SwiftPM's native build system. Stock xtool cannot sign this app.
- xtool rewrites the bundle IDs and App Groups when it signs (`XTL-<team id>.…`). Code reads them at run time; never write the rewritten forms into this repository.

## How to work here

- **Rust:** follow the `rust-dev` skill (`.claude/skills/rust-dev/`), even for a one-line change. Release builds abort on panic, the lints deny `unwrap`, `expect` and `panic!` outside tests, the minimum Rust version is 1.95, and the four inner crates are sans-IO.
- **Agents:** the `rust-dev` agent (`.claude/agents/rust-dev.md`) preloads that skill and takes Rust work. It does not commit; the main session reviews and commits.
- **Gate:** run it before reporting, and quote failures and SKIP lines verbatim. A SKIP is a step that did not run.
  `.claude/skills/rust-dev/scripts/gate.sh <crates>` (`--workspace` after API or manifest changes, `--msrv` on the final run)
- **Shell:** the working directory is not kept between Bash calls. Start each command with `cd` into this repository.
- **Shared tree:** several agents may work here at once. Stay inside the files your task names, and never "fix" a file another agent is halfway through. Create a Cargo target's file in the same change that declares it.

## Hard requirements

- R1: iOS and Linux devices in one mesh. Other platforms do not shape version one.
- R2: the stock WireGuard iOS app can connect for testing, as a spoke of a gateway node.
- R3: Rust for coordinator, agent and shared core. Post-quantum QUIC with CNSA 2.0 (`ML-KEM-1024` + `ML-DSA-87`) and X.509 certificate-based mTLS (`hopak-quinn`) is the primary default data plane across Linux, iOS, and Android (DESIGN.md row 173); WireGuard (`hopak-kernel` / `gotatun`) remains compiled in (`protocols = both`) as the selectable fallback and for stock WireGuard app compatibility on `hpk-gw0` (R2).
- R4: personal deployment first (one owner, a home Linux hub), buildable by one developer, able to grow into a managed service.

## Rules

- A design decision that changes is changed in `DESIGN.md`, with a row in its decision log (section 18).
- Points tagged `[assumption: Sn]` are unverified. Do not build on them as facts; run the spike (section 16.1) and record the result in the document.
- No personal data in this repository: no real names, e-mail addresses, public IP addresses, hostnames or device identifiers. Use the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- Dependencies: no GPL, LGPL or AGPL code. MPL-2.0 is allowed for `gotatun` and `cbindgen` only (section 12.3).
- Never commit keys, PSKs or join tokens. `.gitignore` covers the usual file names; check before staging.
- `interim-star/*.sh` need sudo and change this machine's network and firewall configuration. Run them only when asked.
- The repository owner explicitly permits `sudo` / root commands when required for hub installation, package updates, service restarts, and diagnostics (keep changes scoped and reversible; still never commit personal data, real IPs, or hostnames into repository files). Tests that need root (the namespace rig, section 14) remain outside the default gate.
- iOS builds on this machine go through xtool on Linux, with no Mac (section 11.2).

## Commands

```
.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv   # the Rust gate: targets, rings, fmt, clippy, tests, docs, cargo-deny, MSRV
.claude/skills/rust-dev/scripts/gate.sh <crate>...           # the same for the crates you touched
.claude/skills/rust-dev/scripts/gate.sh --miri <crate>       # adds Miri for a crate with unsafe code (nightly + Miri installed)
cargo check -p <crate>                                       # fast loop while editing
cargo test -p <crate> --test <file> <name>                   # one integration test file (tests/<file>.rs), filtered by name
cargo test -p <crate> --lib <name>                           # unit tests, filtered by name
python3 .claude/skills/rust-dev/scripts/lint-edit.py <files> # the lint wall's quick check on edited files (the rust-dev agent's hook)
crates/hopak-kernel/tests/run-netns.sh [<test>]              # backend contract C1 to C5 on real kernel WireGuard, in unshare -Urn
crates/hopak-host/netns-test.sh                              # the host adapter's tests, each in its own unshare -Urn
tests/m1-netns.sh                                            # M1 exit criteria 1 to 4 end to end; KEEP=1 keeps the work directory
tests/docker/defense.sh --json /tmp/defense-docker.json      # 5-scenario rootless Docker UDP defense attack lab
cargo run --manifest-path spikes/s8-defense-load/Cargo.toml --release -- --json /tmp/defense-load.json  # sustained UDP defense load suite
python3 tools/defense_report.py --load /tmp/defense-load.json --docker /tmp/defense-docker.json --netns /tmp/defense-netns-host.log --gates /tmp/defense-gates.json --out docs/defense-report.html
bash -n interim-star/setup-wg.sh interim-star/add-peer.sh    # syntax check after editing the scripts
python3 tools/dashboard.py [--gate | --serve]                # writes the status page to target/dashboard/index.html
hopak edge feeds list | enable tier1 | update | status       # Home Edge Shield curated Threat-IP CIDR feeds (run via hopak-edge-feeds.timer)
```

The three namespace scripts need unprivileged user namespaces and the wireguard module, not sudo, and none of them
is part of the gate. The kernel and host `tests/netns.rs` tests are `#[ignore]`d in a plain `cargo test` and refuse
to run outside a namespace; run them through their scripts.
