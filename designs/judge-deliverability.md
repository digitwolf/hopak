# Judge report: implementability and delivery risk

2026-11-26. Lens: one developer, Rust, an always-on Linux laptop and an iPhone, iOS builds through xtool on Linux, no Mac.

## What I checked myself

- crates.io, for every crate the four proposals name (about 60): all versions and licences match. No proposal's licence stance is contradicted by its own table.
- GotaTun `main` (0.10.3): `Cargo.toml`, `src/lib.rs`, `device/configure.rs`, `device/mod.rs`, `noise/mod.rs`.
- sanstun `main`: `Cargo.toml`, README, CHANGELOG, `interface.rs`, `tunnel.rs`.
- xtool `main`: `EntitlementTypes.swift`, `DeveloperServicesCapability.swift`, `PackLib/Packer.swift`.
- Kernel `Documentation/networking/ip-sysctl.rst`, and read-only sysctls on this machine.

Five results change the picture:

1. GotaTun does not count keepalives in `rx_bytes` (it adds the decapsulated payload length, which is zero), and `modify_peer` does not take a prefix away from its previous holder. Both differ from the kernel. This hits B.
2. GotaTun's `Device` is compiled only with the feature `device`; tokio is a mandatory dependency; `Tunn` reads its own clock. This hits C's feature list and A's fallback.
3. sanstun `main` rejects a handshake initiation that arrived before the peer's `Tunnel` object existed (`Error::InitiationPredatesTunnel`). This hits A's "lazy" wording.
4. xtool builds through a generated wrapper package that depends on the user's package by path (`Packer.swift`), so the user's package is never the root package. This hits A's `unsafeFlags` reasoning; B has it right.
5. IPv6 has a per-interface `force_forwarding` flag, and it exists on this kernel. This hits C's IPv4-only spokes.

## Scores

| Criterion | A | B | C | D |
|---|---|---|---|---|
| crate_and_platform_realism | 6 | 8 | 6 | 6 |
| time_to_first_ios_linux_packet | 5 | 9 | 6 | 4 |
| ios_feasibility_on_this_toolchain | 7 | 7 | 4 | 5 |
| testability | 9 | 7 | 7 | 6 |
| scope_discipline | 6 | 9 | 4 | 3 |
| **Total** | **33** | **40** | **27** | **24** |

Ranking: **B, A, C, D**.

## Time to first packet

| | Stock iOS app to Linux, through wgmesh | Own iOS app as a member | On the critical path |
|---|---|---|---|
| A | M0 is one week; M1 has no duration (§14). My estimate: week 4 to 5 | After M2, no duration. My estimate: week 12 to 16 | sanstun-to-kernel interop (S2), own cryptokey routing, mio driver |
| B | Week 3 (§14: M0 one week, M1 two) | Week 12 (end of M4) | Reachability of the forwarded port (S1), netlink backend, `spoke add` |
| C | Week 4 (§14, M1); spikes are not scheduled | Week 13 (end of M3) | Chain, invite, Noise coordinator, two kernel interfaces, nft |
| D | Week 7 (§14: M0 one week, M1 six) | Week 17 to 19 | Tenant coordinator, snapshot and delta, policy plan and apply, nft |

The fastest packet of all is the prepared interim scripts, today; only C says so (§15).

## Per proposal

**A, 33.** §5 builds on sanstun from git `main`. What A states about it is correct (0.2.0, Apache-2.0, `ring` 0.17, the round-trip fix only on `main`); `main` also carries two unreleased breaking changes. So the security core and the R2 path (§9: the stock app handshakes with this engine, not the kernel) rest on an unreleased, unaudited crate plus A's own cryptokey routing. The fallback in §5 and §15, GotaTun's `Tunn`, brings a mandatory tokio dependency and an internal clock, and so removes two properties the thesis in §1 is built on. §14 gives a duration for M0 only. On iOS it has the best-shaped extension (§10: no tokio, one mio thread, capped collections, `Shed`, a memory table) and the right spike order (§14: S0 and S1 first "because the first two can invalidate the iOS half"). It also puts the most new code into the 50 MiB process (disco, relay client, rustls, snow, DNS, filter, log verification). Testability is clearly the best: sans-IO engine with time and seed as inputs (§13), a two-backend namespace rig against the kernel (§5, §14), a heap assertion in Linux CI (§10). The simulator with virtual NATs is unpriced. "Lazy sessions" (§6) must not mean lazy `Tunnel` objects, or each first inbound handshake costs a 5 s retry.

**B, 40.** Linux is the kernel plus three MIT netlink crates, and the GotaTun calls in §5 exist as written. §14 M1 is the interim star under management in two weeks, with measurable exit criteria, and the cut table with triggers is the only one of its kind. The weak part is the claim in §1 and §5 that one narrow trait ("peer edits plus counters") also covers an unmodified GotaTun on iOS. Three things do not carry over:

- §6.2 and §6.3 detect a direct path, and its loss, from `rx` rising on keepalives. GotaTun does not count them.
- `AssignPrefixes` "moves them from the current holder" (§13) is kernel behaviour. In GotaTun the old holder keeps the prefix in its own list and takes the route back on its next `modify_peer`.
- The probe starts with a keepalive toggle, a `netlink.c` behaviour. GotaTun offers `force_handshake` instead.

§10 also needs a TCP socket from the extension into its own tunnel ([memory], S6). Apple documents `createTCPConnectionThroughTunnel` and `virtualInterface`, so a route exists, but then Swift owns the connection and the Rust client needs a byte-stream transport. The `Suspect` echo (§6.3) has the same problem. None of this sits before M4. Tests: a pure `PathManager::step` and a namespace rig (§13, S2, S3); kernel behaviour cannot be simulated deterministically.

**C, 27.** The crates exist as stated and P-256 is the right choice for the Secure Enclave. But §14 puts the iOS spikes (S1 xtool, S2 `ring` and linking, S3 Secure Enclave from the extension, S4 GotaTun virtual endpoints) inside M3, after eight weeks of work, although decision 2 of §1 (the iPhone as signer) fails outright if S1 fails. The raw-socket path (§5, S5) names no crate and means hand-built IPv4 and IPv6 headers. M1 puts chain, invites, recovery words, a Noise coordinator, two kernel interfaces and nft before the first packet; four weeks is not credible. For a personal mesh the scope is heavy: witness freshness, chain gossip in probes, ML-KEM fields, TPM, a biometric signing UI. Its adversarial exit criteria are good.

**D, 24.** The most complete control-plane specification, and the least matched to R4. By §14, M5 (traversal) starts after 22 to 24 weeks and the own iOS app lands in week 17 to 19. M1 takes six weeks to reproduce the interim star with a policy pipeline. §13 has the widest dependency set. S2 and S3 are in M0 (good), but S4 (GotaTun virtual endpoints, [U] in §5) is not, and M3 also carries WebSocket control, an in-process filter, DNS and the signer role. Testing is strong for the map engine (`full_recompute` oracle, turmoil, differential filter tests) and thin for the data plane: no kernel interop rig is named. D says most of this itself in §15.

## Fatal flaws, with the smallest fix

- **B: the path state machine does not run on the iOS backend as specified.** Fix: define the trait's signals so both backends can give them (handshake age as proof; an explicit `force_handshake`; a two-peer prefix rewrite inside one `device.write`), and add all three to S2.
- **B: the only control channel on iOS depends on an unverified socket.** Fix: write the control client over an abstract byte stream, so S6 can pick `IP_BOUND_IF` or an `NWConnection` on `virtualInterface`.
- **A: R2 and the schedule hang on an unreleased crate, and the fallback breaks the thesis.** Fix: put a time limit on S2; if the rig is not green, M1 ships the spoke on kernel WireGuard. State which properties survive a GotaTun fallback (`mock_instant` in simulation, tokio compiled but not run).
- **C: iOS toolchain risk is discovered in week 9.** Fix: move S1, S2 and S3 to week 1 (six days by C's own figures).
- **D: no mesh member on the iPhone for four months, traversal after five.** Fix: run S4 in M0; cut accounts, the class matrix and deltas from M1.

## Grafts for the final design

1. A's spike order and gating: empty packet tunnel installs, `ring` and a static library link, idle memory, cellular reachability, all in week 1.
2. A's sans-IO core with time and seed as inputs, and the Linux CI heap ceiling as the iOS memory regression test.
3. A's interop rig against kernel WireGuard, configured through `nl-wireguard` because wireguard-tools is absent, with its named cases.
4. B's M1: the interim star under management on kernel WireGuard, with its exit criteria (`kill -9` of the agent, revoke under 2 s, `doctor` green with ufw).
5. B's cut table with named triggers.
6. B's and D's handshake-as-probe with a hub-observed endpoint for kernel nodes, behind D's `caps()`.
7. B's xtool notes: wrapper package, archive-copy fallback, UIKit.
8. B's per-interface forwarding (`conf.<if>.forwarding`, IPv6 `force_forwarding`) and a `doctor` that prints ufw rules and never edits them silently.
9. C's separate spoke interface and key, so mesh key rotation never invalidates a QR code; and C's adversarial exit criteria.
10. D's `netcheck --inbound`, `doctor` and `bugreport`; the `full_recompute` oracle wherever something is computed incrementally.

## Factual errors

- A §10: `unsafeFlags` is "legal in a root package". Under xtool the package is a path dependency of a generated wrapper.
- C §5: `gotatun` with `features = ["ring"]` only. `Device` needs `device` as well.
- C §9: "IPv6 forwarding is a global switch". `force_forwarding` is per interface and present here.
- B §1, §5: the iOS engine "asks nothing beyond a stock device". It asks for kernel counter and prefix semantics that GotaTun does not have.

## What the final design must resolve

1. Which data plane carries R2 in M1, and a dated go or no-go for the iOS WireGuard crate.
2. What the design becomes if each iOS spike fails.
3. The exact backend contract (liveness signal, prefix move, forced handshake, endpoint read-back) and the namespace test that pins it on both backends.
4. How the extension reaches the control plane: outside the tunnel or inside, and in Rust or Swift.
5. One privilege table for Linux: root or a service user, who writes sysctls, who calls systemd-resolved (a non-root agent needs a polkit rule; only A mentions it), who runs `nft`.
6. A duration for every milestone, and what is cut on a 50% overrun.
7. Which signed objects exist in M1 without putting a chain on the path to the first packet.
8. What changes if the forwarded port is not reachable from cellular.
9. How memory, logs and crashes of the extension are observed from Linux without Xcode.
10. Profile lifetime and reinstall cadence of a development-signed packet tunnel.
