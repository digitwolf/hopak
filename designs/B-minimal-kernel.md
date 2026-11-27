# Proposal B: the smallest thing that works. Kernel WireGuard and WireGuard-native relaying

Date: 2026-11-26. `[R1]`..`[R5]` are the five research reports. `[checked: URL]` means I fetched that source today. `[memory]` marks an assumption; each one the design depends on names the spike (S1..S6, section 14) that settles it.

## 1. Thesis and distinguishing decisions

One developer can finish a managed mesh if it adds nothing to WireGuard that WireGuard already does. Linux nodes run kernel WireGuard and the agent only edits peers over netlink. The relay is a mesh node forwarding between its WireGuard peers. The probe is a WireGuard handshake. The reflexive-address observer is the hub's kernel. The control channel is HTTP inside the WireGuard session to the hub. The coordinator is one binary with SQLite. Nothing touches the UDP socket, so one narrow backend trait (peer edits plus counters) is the whole data-plane seam on Linux (netlink) and on iOS (an unmodified userspace WireGuard device). The data plane never deviates from stock WireGuard, so the stock iOS app is simply a node whose path is permanently relayed. The price (section 15): the hub sees relayed traffic in clear, hard NATs stay relayed, and nothing works where UDP is blocked.

Three distinguishing decisions:

1. **The kernel owns the socket and nobody shares it.** No STUN, no disco protocol, no raw sockets. A direct path is tested by a real handshake on a peer entry that carries no AllowedIPs, so probing never disturbs traffic.
2. **Relay is cryptokey routing; a path switch is one atomic AllowedIPs move.** There is no relay protocol. The hub decrypts and re-encrypts relayed pairs; version one accepts and bounds that (6.5) and prices the fix, a nested end-to-end interface.
3. **Control runs inside WireGuard.** No TLS, no Noise code of ours, no certificate, no public TCP port. The join token pins the hub's WireGuard key.

## 2. Architecture

| Component | Runs on | Privilege |
|---|---|---|
| `wgmesh-coord`: registry, addresses, policy compiler, network map, hints | the hub (home laptop) | unprivileged system user |
| `wgmesh` agent: kernel backend, path manager, firewall, DNS stub, CLI | every Linux node | root, bounding set `CAP_NET_ADMIN CAP_NET_BIND_SERVICE` |
| iOS app and packet-tunnel extension (`libwgmesh_ios.a` plus Swift): same core, userspace engine | iPhone, milestone 4 | Network Extension entitlement |

```
 iPhone                 (untrusted Internet)        home LAN, one router port forward
   M1: stock WireGuard app (spoke) ----UDP 51820---> HUB: always-on laptop
   M4: wgmesh app and extension                        kernel wgm0 10.8.0.1, roles relay + gateway
     :                                                 wgmesh agent, wgmesh-coord on 10.8.0.1:8765
     :....direct when a candidate works.............> box2: Linux, kernel wgm0 10.8.0.2, wgmesh agent
 control: HTTP inside the WireGuard session to the hub; no other listener
 relay:   the hub forwards wgm0 to wgm0 for pairs without a direct path, and for spokes
```

Trust boundaries:

- **The hub host is the trust root in version one.** It holds the coordinator database, relays in clear, terminates spokes and answers mesh DNS. It is the owner's machine, and one custody boundary is easier to reason about than three.
- A managed node trusts the map received over its WireGuard session with the hub, and its own kernel.
- Router, ISP and Internet are untrusted; they see only WireGuard datagrams.
- Local Unix sockets (agent, admin) are authorised by peer credentials.

No VPS is needed. For growth, `tenant_id` on every row, a capability integer, a `PeerAuth` seam and a per-peer `via` field exist from the start; the upgrades have named triggers (section 14).

## 3. Identity, keys and enrolment

| Key | Where the private part lives | Purpose |
|---|---|---|
| Node key (X25519) | Linux: `/var/lib/wgmesh/key`, 0600 root. iOS: Keychain, shared by app and extension, this-device-only | WireGuard static key and device identity |
| Node token (32 random bytes) | same stores; the coordinator keeps a hash | bearer on control requests, so an unprivileged local process or another iOS app cannot act as the node |
| Invite key (temporary X25519) | in the join token until redeemed | single-use enrolment tunnel (innernet's method [R1 §4]) |
| Spoke PSK | coordinator database and spoke config | spoke to gateway, as in the interim scripts |

There is no coordinator key: the hub's node key authenticates the coordinator. Null fields are reserved for `identity_pub` (Ed25519), `record_sig` and a per-pair `psk`. One key per device is a conscious cut [R4 rec. 2 argues for three]; section 15 lists the loss.

**Join token** `wgm1.<base64url(JSON)>`: `mesh_id`, `hub_pub`, `hub_endpoints[]` (public `host:port` and LAN address), `coord`, assigned `addr4`/`addr6`, mesh prefixes, `invite_key`, `expires` (default 15 minutes).

**Headless Linux box.**

1. On the hub: `wgmesh-coord invite box2`. The coordinator allocates addresses, stores the invite public key and bumps the map; the hub agent installs a peer for it.
2. On the box: `wgmesh join --token-file -`. The agent generates its node key, brings up `wgm0` with the invite key and calls `POST /v1/enrol/redeem` in the tunnel.
3. The coordinator swaps invite key for node key in one transaction and returns node token and map. The agent sets its real private key and reconnects. The private key never leaves the box.

`wgmesh-coord node add --pubkey` enrols with no bearer secret.

**iPhone (own app).** `wgmesh-coord invite phone --qr` prints the token as a QR code. The app scans it and starts the extension, which runs the same redeem flow in Rust and hands the node key to Swift for the Keychain.

**Revocation.** `wgmesh-coord node revoke X` bumps the map. Online nodes learn it through the long-poll within a round trip and remove the peer, which destroys its session keys; the hub does too, so the device loses relay and control. Offline nodes keep the stale peer until they sync or their cached map expires (7 days by default). Addresses are never reused. Re-key is `POST /v1/rekey` over the old session, with a brief break because a kernel interface has one private key [R4 §3].

## 4. Control plane

**Responsibilities:** registry and invites; address allocation; policy compilation; per-node maps; candidates and observed endpoints; path hints between the ends of a pair; spoke configs; audit log.

**Transport and handshake.** HTTP/1.1 with JSON on `10.8.0.1:8765` (and the ULA address), reachable only through `wgm0`. The WireGuard handshake is the control handshake: `Noise_IKpsk2` against the pinned hub key gives server authentication, device-key client authentication and encryption. The coordinator maps the source address to a node (the hub's kernel accepts that source only from that node's key) and also requires the node token. The hub's own agent uses the Unix socket. Every request carries `X-Wgmesh-Cap: 1`; the coordinator enforces a minimum and answers overload with 503 and `Retry-After`. The `PeerAuth` trait isolates this, so an HTTPS listener can be added later.

| Message | Fields | Notes |
|---|---|---|
| `POST /v1/enrol/redeem` | `wg_pub, name, os, cap` | returns `node_id, token, map` |
| `GET /v1/poll?map=V&hint=S&wait=55` | | long-poll: `{map?, hints[], time}` at once on change, else 204 after 55 s; reconnect backoff 1 to 60 s with jitter |
| `POST /v1/report` | `net_epoch, candidates[], peers[{id, path, endpoint, hs_age_ms, rx_age_ms, direct_ok}]` | every 30 s and on change (500 ms debounce); the hub's report supplies observed endpoints |
| `POST /v1/hint` | `to, kind, epoch` | kinds `probe`, `go_relay`; the coordinator emits `go_direct` when both ends report `direct_ok` |

**Network map.** One latest-wins slot per node, never a queue [R4 rec. 5].

```rust
pub struct NetMap { pub version: u64, pub mesh: MeshInfo, pub me: SelfNode, pub peers: Vec<Peer> }
pub struct Peer { pub id: NodeId, pub name: String, pub wg_pub: [u8; 32], pub addrs: Vec<IpNet>,
                  pub kind: Kind /* Managed | Spoke { gateway } */, pub roles: Roles,
                  pub candidates: Vec<Candidate> /* Static | Local | Observed | Portmap */,
                  pub via: Option<NodeId>, pub extra_routes: Vec<IpNet>, pub probe_epoch: u64,
                  pub psk: Option<[u8; 32]>, pub cap: u32 }
```

A `MapUpdate` is `{version, base?, full?, patch[]}`. Version-one servers always send `full`; clients already apply `patch`, so server-side deltas need no protocol step. The agent writes each map to `/var/lib/wgmesh/netmap.json` by atomic rename and applies it at boot before contacting the coordinator. Kernel sessions outlive the agent, so an agent crash or upgrade drops nothing. Cache maximum age is 7 days; after that only relays are kept.

**Storage.** `/var/lib/wgmesh-coord/coord.db`: SQLite in WAL mode through `rusqlite`, writes in `BEGIN IMMEDIATE` [R4 §7]. Tables `mesh`, `node`, `invite`, `candidate`, `policy` (versioned text), `audit`; numbered SQL migrations with a file copy before each. `wgmesh-coord backup` uses `VACUUM INTO`; without the hub's node key as well, every device re-enrols.

**Admin interface.** `wgmesh-coord` subcommands over `/run/wgmesh-coord/admin.sock` (root or group `wgmesh-admin`): `init`, `invite`, `spoke add`, `node ls|set|revoke`, `policy check|apply`, `backup`. No web UI or remote API.

## 5. Data plane

**Linux: in-kernel WireGuard**, driven with `netlink-packet-wireguard` and `nl-wireguard`; link, address and route through `rtnetlink` (all MIT, async [R2 §1.2]). Reasons: it is already there (kernel 7.2), without `wireguard-tools`; hub forwarding stays in the kernel; tunnels survive agent restarts; every stock client interoperates with it. `wireguard-control` is avoided (LGPL).

**iOS: GotaTun 0.10.3 `Device`, unmodified** (MPL-2.0; `aarch64-apple-ios` is a tested library target [checked: https://raw.githubusercontent.com/mullvad/gotatun/main/README.md]). It is the thinnest engine because this design asks nothing beyond a stock device: `DeviceBuilder::with_default_udp().with_ip_pair(..)`; `modify_peer` with `set_endpoint`, `set_keepalive`, `clear_allowed_ips`, `add_allowed_ips`; `peers()` returning `last_handshake: Option<Duration>`, `rx_bytes`, `tx_bytes`; `suspend`, `resume` [checked: https://raw.githubusercontent.com/mullvad/gotatun/main/gotatun/src/device/configure.rs]. We write no WireGuard protocol code and no socket multiplexer. 0.10.3 is the minimum (TAI64N fix [R2 §2]) and is pinned. Fallback if S2 or S5 fails: `boringtun` 0.7.1 `Tunn` with our own loop.

**Backend abstraction and socket ownership.** `WgBackend` (section 13) has `configure`, `apply(&[PeerOp])` and `snapshot()`, and deliberately no "send from the WireGuard port". The socket belongs to the kernel on Linux and to GotaTun's default UDP factory on iOS; our code never reads or writes it.

**Packet flow.** Direct: route `10.8.0.0/24 dev wgm0`; the AllowedIPs lookup selects peer P; encrypt; UDP to P's endpoint. Relayed: the lookup selects relay R, which currently holds P's prefixes; R decrypts, checks the inner source, applies its forward chain and re-encrypts to P; P accepts because the sender's prefix sits on R's entry there. There is no relay framing: overhead is 60 bytes (IPv4) or 80 (IPv6) either way.

**MTU.** 1280 mesh-wide, a map field, also written into spoke configs [R2 rec. 6]; it survives PPPoE and NAT64 paths.

## 6. Connectivity

### 6.1 Endpoint discovery

| Candidate | Source |
|---|---|
| `Static` | admin-set `host:port` (port forward or public address); DNS names are re-resolved when the session is stale |
| `Observed` | any node with a static endpoint reads the kernel's endpoint for each peer and reports it: the peer's reflexive address for its WireGuard socket, without STUN (innernet's method [R3 §7]) |
| `Local` | interface addresses from rtnetlink plus the listen port |
| `Portmap` | UPnP, NAT-PMP or PCP mapping for the listen port (`portmapper`); a mapping belongs to a port, not a socket. Milestone 5, Linux only |

Two nodes are "same site" when the hub observes both from private addresses or from one public address.

### 6.2 NAT traversal

Both ends put the other's candidate as endpoint on a **bare peer entry** (no AllowedIPs) and change `persistent_keepalive` from 0 to 5. The kernel then sends a keepalive at once, which starts a handshake that it retries every 5 s [checked: https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/wireguard/netlink.c; R2 §6]. Those initiations are the punch packets: each opens its own NAT filter and the other side's next one passes. Only overlap within the filter lifetime (about 30 s [R3 §1]) is needed; the coordinator provides it by bumping the pair's `probe_epoch` in both maps. A handshake completes only after traffic in both directions, and keepalives are counted before the AllowedIPs source check [checked: https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/wireguard/receive.c]. So a fresh handshake and rising `rx_bytes` on the bare entry prove the direct path while data still flows through the relay.

This reaches every pair with one openly reachable side (static, port-mapped, endpoint-independent filtering) and pairs of endpoint-independent-mapping NATs. Pairs with endpoint-dependent mapping on one side and port-dependent filtering on the other stay relayed [R3 §1]. There is no birthday probing or NAT classification: a futile probe costs a few 148-byte packets and backs off (S3).

### 6.3 Path state machine

Per peer. Relays and gateways are always direct, because the role requires a static endpoint.

| State | Entry action | Leaves when |
|---|---|---|
| `Relayed` | peer's prefixes assigned to `via`; bare entry reset (no endpoint, keepalive 0) | new `probe_epoch`, or backoff timer (30 s, 2 min, 10 min, 1 h cap; reset when either side's candidates or `net_epoch` change) → `Probing` |
| `Probing` | endpoint = next candidate class, keepalive 5. Order: local if same site, then static or port-mapped, then observed; 5.5 s per step; snapshot every 250 ms | handshake younger than 10 s and `rx` advanced twice → report `direct_ok`; then `go_direct`, or 10 s without coordinator → `Direct`. Candidates exhausted → `Relayed` |
| `Direct` | one netlink `SET` assigns the peer's prefixes to its own entry; keepalive 10 s (25 s if either end is mobile); snapshot every 1 s | data sent but `rx` stalled 5 s, or `rx` stalled keepalive + 10 s, or local network change → `Suspect`; `go_relay` → `Relayed` |
| `Suspect` | three ICMP echoes to the peer's mesh address at 0, 400, 800 ms, over the direct session | a reply → `Direct`; none by 1.5 s → prefixes back to `via`, bare entry reset, post `go_relay`, → `Relayed` with a 5 s first retry |

Assigning a prefix that another peer holds moves it atomically: the trie node's peer pointer is reassigned under RCU [checked: https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/wireguard/allowedips.c], on every kernel with WireGuard.

Because AllowedIPs is also the inbound source filter, **both ends must be in the same mode**. During the skew between the two moves the pair's packets are dropped in both directions. `go_direct` reduces the skew to network jitter (tens of milliseconds); the fallback timer bounds it by one snapshot interval. A downgrade resets the direct session, so the other side's `rx` stalls and it follows within 6.5 s under traffic even with the coordinator down. Stale hints (older epoch) are ignored. WireGuard stays the single liveness authority; the echo only shortens detection.

### 6.4 Relay fallback

- **Protocol:** none. A relay is a Linux node with `net.ipv4.conf.wgm0.forwarding=1`, which allows forwarding only of packets received on that interface [checked: https://raw.githubusercontent.com/torvalds/linux/master/Documentation/networking/ip-sysctl.rst], so the laptop does not become a router for its Wi-Fi. IPv6 uses the per-interface `force_forwarding` flag of current kernels (same file), else the global switch restricted by our forward chain.
- **Authentication:** WireGuard peer keys from the map; the forward chain admits only the tuples that compiled policy assigned to this relay.
- **Who can run one:** any managed Linux node with a static endpoint and the admin-granted `relay` role. The coordinator assigns one `via` per pair, identical on both ends.
- **Failure:** relayed pairs and spokes stop; direct pairs continue from kernel state and the cached map; control is down too (same host).

### 6.5 The hub decrypts: accepted, bounded, and the price of the fix

Accepted in version one, with these bounds: (a) a relay must belong to the same owner as both endpoints, and the compiler refuses otherwise; (b) `wgmesh status` marks relayed pairs as hub-visible; (c) a rule can demand `e2e = true`, making the pair direct or down; (d) the relay is also the coordinator host, which could insert a peer anyway, so clear-text relaying adds no new trusted party; (e) the realistic relayed pair is phone to the second LAN host, relayed by the owner's laptop one LAN hop away.

The fix, when a relay leaves the owner's custody: a second interface `wge0` on managed nodes whose peer endpoints are the peers' `wgm0` addresses and whose AllowedIPs are a second address per node. It is a static full mesh over the version-one mesh; path machinery is untouched and the relay sees only inner WireGuard ciphertext. Cost: one more interface, key and address per node; double encryption on endpoints; `wgm0` MTU 1360 under `wge0` 1280; two tunnel layers in the iOS engine; about three weeks; spokes stay gateway-decrypted. Nested kernel WireGuard is `[memory]` (S2).

### 6.6 Network change, sleep and wake, power

- Linux: rtnetlink address and route events (1 s debounce), or a suspend gap between `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC`, raise `net_epoch`: candidates are reported again, direct peers go to `Suspect`, and an unconfirmed hub session rotates hub candidates every 5 s, remembering the winner per local subnet (this covers routers without hairpin).
- iOS: `NWPathMonitor`, `sleep` and `wake` map to the same event; the engine calls `suspend` and `resume` to rebind (S6).
- Phone budget, awake: one 25 s keepalive to the hub and one long-poll renewal per 55 s; at most four direct peers; a direct peer idle for 5 minutes returns to `Relayed`; probing only for peers with recent traffic. Asleep: no timers or wake-ups of ours; the phone is initiator-only until it wakes.

## 7. Addressing, naming, routes

- IPv4 `10.8.0.0/24` by default (continuity with the interim star, hub `.1`; `--cidr4` at `init`), plus a random RFC 4193 ULA /48 as a collision-free second address. Sequential allocation, never reused.
- Names: `<node>.mesh.internal` (`.internal` as private-use TLD is `[memory]`). Each Linux agent answers A, AAAA and PTR from its cached map on its own mesh address, port 53 (`hickory-proto` for the wire format), so names work with the hub down. The hub's instance also serves spokes and the iOS app, and forwards other names only for spokes created with `--dns`.
- Routes: one route per mesh prefix on `wgm0` in the main table. No fwmark or policy routing: endpoints are never inside the mesh prefix. Exit nodes and subnet routes are cut; the map already carries `extra_routes`.

## 8. Access policy

Model: default deny; allow rules from selectors (`*`, `node:x`, `tag:y`) to selectors with `proto:port` lists; tags and `[[test]]` cases in the same TOML file. The personal default is the single rule `* -> * : *`.

Compilation is a pure function. `wgmesh-coord policy check` runs the tests and prints a reachability diff against the active policy; `apply` refuses on failure [R4 rec. 6].

Enforcement points:

1. **Visibility.** A node receives only peers it shares a rule with, plus its relay and gateway (infrastructure peers get ICMP echo only, unless a rule says more). No peer entry means no key and no route.
2. **Destination filter on Linux.** Table `inet wgmesh`, chain `input` for `iifname wgm0`: established and related accept, compiled (source, proto, port) sets, ICMP echo from visible peers, then drop. Mesh sources on any other interface are dropped.
3. **Relay and gateway filter.** Chain `forward`, `wgm0` to `wgm0`: the only enforcement for a stock spoke, a second one for relayed pairs.
4. **iOS:** visibility only in version one.

## 9. Stock WireGuard app as a spoke (R2)

`wgmesh-coord spoke add phone --gateway hub [--pubkey K] [--dns] [--png file]`:

1. Allocates the next addresses and inserts a node of kind `Spoke{gateway}`.
2. Generates an X25519 key pair (`x25519-dalek`) and a PSK, unless `--pubkey` is given. The private key is shown once and not stored.
3. Emits the file the interim `add-peer.sh` writes, plus IPv6 and MTU:

```
[Interface]
PrivateKey = <shown once>
Address = 10.8.0.N/32, fdXX:XXXX:XXXX::N/128
MTU = 1280
[Peer]
PublicKey = <gateway node key>
PresharedKey = <psk>
Endpoint = <gateway static endpoint>:51820
AllowedIPs = 10.8.0.0/24, fdXX:XXXX:XXXX::/48
PersistentKeepalive = 25
```

4. Renders it as a terminal QR code (`qrcode`).
5. Bumps the map: the gateway adds the peer; other nodes receive the spoke's addresses as `extra_routes` on the gateway peer.

Routing and filtering: all spoke traffic crosses the gateway's forward chain, where the spoke's compiled rules apply; destination nodes filter on its address again. Policy changes and revocation therefore need no change on the phone.

What it cannot do: direct paths; receive key, endpoint or peer updates (a changed gateway key means a new QR code; a DNS name as endpoint absorbs address changes); work at home on a router without hairpin (remedy: a second profile with the LAN endpoint, or the app's on-demand rule excluding the home network); fail over between gateways.

Security cost: the gateway reads the spoke's mesh traffic and vouches for its identity; the private key crosses a terminal and a camera unless `--pubkey` is used; the app has had no commits since 2023-02 [R2 §7]. This is the interim star under management, so milestone 1 delivers R2.

## 10. iOS client

**Architecture.** A UIKit app (scan, status, settings; UIKit avoids the unavailable `State` macro) and one `NEPacketTunnelProvider` extension that hosts everything needing the background: GotaTun device, path manager, control client. The app talks to it through `sendProviderMessage`; both share an App Group container (cached map, logs) and a Keychain access group.

**Memory budget.** Limit 50 MiB as measured by Apple DTS, undocumented [R5 §2]. Target 20 MiB steady `phys_footprint`, test gate 30 MiB. What keeps it low: no TLS, QUIC, relay client or DNS server in the extension; system allocator; a two-worker tokio runtime; `opt-level = "z"`, LTO.

**Rust-to-Swift boundary.** A hand-written C ABI (header from `cbindgen`) passing JSON strings: `wgm_start(state_dir, tun_fd, callbacks)`, `wgm_stop`, `wgm_suspend`, `wgm_resume`, `wgm_network_changed(json)`, `wgm_status()`, `wgm_enrol(token)`, `wgm_free`. Callbacks into Swift: `apply_settings(json)`, `keychain_load`, `keychain_store`, `log`.

**Lifecycle.** `startTunnel`: load the key; find the utun file descriptor (the scan every shipping client uses [R5 §2]); `wgm_start`; apply settings (addresses, mesh routes, MTU 1280, `NEDNSSettings` with `matchDomains = ["mesh.internal"]`); complete after the first hub handshake or 5 s. The control client's TCP socket is bound to the utun interface (`IP_BOUND_IF`) so that it enters our own tunnel. That provider sockets otherwise bypass the tunnel is `[memory]`; the alternative is an `NWConnection` restricted to the provider's virtual interface (S6). `sleep` and `wake` call suspend and resume.

**Build and sign on this Linux machine.**

1. `rustup target add aarch64-apple-ios`; build `wgmesh-ios` as a `staticlib` with GotaTun features `device, ring`, no defaults. `ring` compiles C and assembly, so the `cc` crate needs `SDKROOT` set to xtool's iOS SDK and a clang targeting `arm64-apple-ios17.0`. A static library needs no final link from cargo. Untried: S5.
2. SwiftPM targets: `WGMesh` (app), `WGMeshTunnel` (extension), `CWgmesh` (header, module map, `linkedLibrary("wgmesh_ios")`, `linkedFramework("Security")`). xtool builds through a generated package that depends on ours by path, so either `unsafeFlags(["-L", ..])` is accepted for a path dependency (`[memory]`), or the existing wrapper script copies the archive into the build directory (S5).
3. `xtool.yml`: `extensions: [{product: WGMeshTunnel, infoPath: Tunnel-Info.plist, entitlementsPath: Tunnel.entitlements}]`; the plist declares `com.apple.networkextension.packet-tunnel` and the principal class. xtool already links app extensions with the `_NSExtensionMain` entry point.
4. **xtool patch**, shaped like the local notification patch: in `Sources/XKit/Model/Entitlements/EntitlementTypes.swift` change `NetworkExtensionEntitlement.rawValue` from `Bool` to `[String]` and uncomment it in `supportedTypes`; its mapping to the `NETWORK_EXTENSIONS` capability already exists; add a test. Without the patch the profile lacks the entitlement and installation is refused. Both App IDs get the capability and the App Group. S4 also confirms the profile carries `packet-tunnel-provider`.
5. `xtool dev` signs and installs over USB. A paid individual membership suffices for the owner's devices [R5 §2]; App Store distribution is out of scope.

## 11. Linux agent

- **Daemon.** `wgmesh-agent.service`: `Type=notify`, root, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`, `NoNewPrivileges`, `ProtectSystem=strict`, `StateDirectory=wgmesh` (0700), `RuntimeDirectory=wgmesh`. Root because `resolvectl` and sysctl writes need it. No `CAP_NET_RAW`: ICMP uses a datagram ping socket, and `ping_group_range` is open on this machine. Stopping the agent leaves `wgm0` up; `wgmesh down` removes it.
- **Routing.** As in section 7. A single interface satisfies the strict `rp_filter` set on this machine. An optional drop-in marks `wgm0` unmanaged for NetworkManager.
- **ufw coexistence.** Our chains run at priority `filter - 10`. A drop there is final, an accept is not [R5 §1], so ufw must accept too, with exactly the three rules of the interim script: `ufw allow 51820/udp`, `ufw allow in on wgm0` and, on relays, `ufw route allow in on wgm0 out on wgm0`. The agent never edits ufw silently: `wgmesh doctor` prints the rules, `wgmesh setup --ufw` applies them. Our table is replaced atomically with `nft -f -` (nftables 1.1.7 is installed).
- **DNS.** `resolvectl dns wgm0 <own mesh address>` and `resolvectl domain wgm0 '~mesh.internal'` (routing-only domain [R5 §1]); `resolvectl revert wgm0` on stop. Without systemd-resolved: a managed `/etc/hosts` block.
- **CLI** over `/run/wgmesh/agent.sock`: `join`, `status` (path, via, endpoint, handshake age, counters per peer), `probe`, `rekey`, `doctor`, `setup`, `down`, `leave`.

## 12. Security analysis

| Adversary | Gets | Does not get |
|---|---|---|
| Network attacker | endpoints, timing, volume; can block UDP and with it the mesh | content; any TLS or HTTP surface; any reply from the one open port without a valid key |
| Malicious enrolled peer | what policy allows; false reports about itself; hints for its own pairs | other source addresses (cryptokey routing); peers outside its view; admin functions |
| Stolen device | its node key and token until `revoke` (no expiry). A stolen hub is total loss; disk encryption is the control | other nodes' keys |
| Compromised relay | clear text of relayed pairs and spokes; injection as any node routed through it, within the destination's filter for that source | direct pairs; node private keys. After `wge0`: metadata only |
| Compromised coordinator | can add a node, change policy, routes, `via` and DNS, and so intercept future traffic; spoke keys it generated | managed nodes' private keys; past traffic (WireGuard forward secrecy) |

Relay and coordinator are one host in version one, so the last two rows are one event. Both upgrades (nested interface, signed node records) share one trigger: either function leaving the owner's custody.

## 13. Rust implementation

Workspace: `wgmesh-proto` (serde types, token), `wgmesh-core` (path manager, map-to-ops diff, policy compiler, DNS answers; no I/O, time passed in), `wgmesh-kernel` (netlink, nft, resolvectl), `wgmesh-engine` (GotaTun backend, utun adapter), `wgmesh-agent` (binary `wgmesh`), `wgmesh-coord`, `wgmesh-ios` (staticlib), `tests/netns`.

```rust
pub trait WgBackend: Send {
    async fn configure(&mut self, dev: &DeviceSpec) -> Result<()>;   // key, port, mtu
    async fn apply(&mut self, ops: &[PeerOp]) -> Result<()>;         // ordered
    async fn snapshot(&mut self) -> Result<Vec<PeerStats>>;          // endpoint, handshake age, rx, tx
}
pub enum PeerOp {
    Upsert { key: PublicKey, psk: Option<Psk>, endpoint: Option<SocketAddr>, keepalive_s: u16 },
    AssignPrefixes { key: PublicKey, prefixes: Vec<IpNet> }, // moves them from the current holder
    Reset { key: PublicKey },                                // drop session and timers, keep entry
    Remove { key: PublicKey },
}
pub enum Event  { Tick(Vec<PeerStats>), Map(NetMap), Hint(Hint), EchoReply(NodeId), NetChanged }
pub enum Action { Wg(PeerOp), Echo(NodeId), Post(Hint), Report(PathReport), Host(HostOp) }
impl PathManager { pub fn step(&mut self, now: Instant, ev: Event) -> Vec<Action>; } // pure

pub fn compile(p: &Policy, nodes: &[NodeRow]) -> Result<BTreeMap<NodeId, NodeView>, PolicyError>;
pub trait PeerAuth { fn authenticate(&self, req: &Parts, from: SocketAddr) -> Result<NodeId, AuthError>; }
```

`HostNet::apply(&HostState)` is the matching seam for addresses, routes, DNS and filter.

| Crate, version | Licence | Purpose | Risk |
|---|---|---|---|
| `netlink-packet-wireguard` 0.5.1, `nl-wireguard` 0.3.1, `rtnetlink` 0.24.0 | MIT | kernel backend | one coordinated 1.0 break [R2 §1.2] |
| `gotatun` 0.10.3 | MPL-2.0 | iOS engine | ten 0.x series in a year; audit predates this code [R5 §11]; used unmodified |
| `tokio` 1.54.1, `axum` 0.8.9, `hyper` 1.13.0, `rusqlite` 0.43.0 (bundled), `tracing` 0.1.44 | MIT | runtime, coordinator, control client, storage, logs | low |
| `serde` 1.0.229, `serde_json` 1.0.154, `toml` 1.2.3, `qrcode` 0.15.0, `clap` 4.6.10, `socket2` 0.6.5 | MIT OR Apache-2.0 | encoding, QR, CLI, ping socket | low |
| `x25519-dalek` 3.0.0, `zeroize` 1.9.2 | BSD-3-Clause; Apache-2.0 OR MIT | key generation | low |
| `hickory-proto` 0.26.4 | MIT OR Apache-2.0 | DNS wire format | pre-1.0 churn |
| `portmapper` 0.20.2 | MIT OR Apache-2.0 | milestone 5 | dependency weight |
| `cbindgen` 0.29.4 | MPL-2.0 | build tool | not shipped |

Versions are from crates.io today. No GPL, LGPL or AGPL code is linked.

**Threads and async.** Agent: one current-thread tokio runtime (netlink, long-poll, 1 s tick), never on the packet path. Coordinator: tokio, one SQLite connection on `spawn_blocking`. iOS: one two-worker runtime shared by GotaTun and the core. Path manager and compiler are deterministic (`proptest`); real kernels are tested in network namespaces.

## 14. Roadmap

**M0, spikes (one week).** S4 to S6 do not block M1 to M3.

- S1: forwarded UDP 51820 reachable from cellular (the home address is "not obviously CGNAT", unverified); router hairpin.
- S2: namespace rig: bare-peer probe, prefix move under load, per-interface forwarding with strict `rp_filter`, GotaTun-to-kernel interop, nested kernel WireGuard.
- S3: two port-restricted NATs in namespaces: handshake-as-punch success and time.
- S4: xtool entitlement patch; an empty packet-tunnel extension installs and starts.
- S5: `ring` and a Rust archive linked into that extension from Linux.
- S6: utun descriptor; utun-bound TCP socket; iOS answering ICMP echo (`[memory]`); suspend and resume; footprint.

**M1, managed star with the stock iPhone app (two weeks).** Coordinator (`init`, `spoke add`, `revoke`) and the hub agent with the kernel backend. Exit: the stock app on cellular reaches the hub's sshd at 10.8.0.1 and answers ping; `kill -9` of the agent does not drop the tunnel; `revoke` cuts access within 2 s; `wgmesh doctor` is green with ufw active; no `wireguard-tools`.

**M2, second Linux node, relayed mesh (two weeks).** Invite, join, in-tunnel control, map cache, relay role. Exit: one command joins the second host; the stock iPhone reaches it through the hub; with coordinator and hub agent stopped, tunnels stay up and the node restarts from cache.

**M3, direct paths (three weeks).** Candidates, path manager, hints. Exit: the namespace matrix passes (cone to cone direct, cone to symmetric relayed, same LAN local); killing a direct path under traffic recovers through the relay within 7 s; an upgrade loses at most 0.5 s of a 10 Hz ping.

**M4, iOS app (four weeks).** Exit: the app replaces the stock profile; the phone reaches the second host through the hub on cellular and directly on the home LAN within 10 s; a Wi-Fi to cellular handover interrupts under 10 s; footprint under 25 MiB after an hour.

**M5 (two weeks).** Port rules with tests and diff, DNS, `rekey`, port mapping, backup.

| Cut from version one | Trigger for adding it |
|---|---|
| STUN, disco, raw-socket port sharing, NAT classification | measured relayed pairs that a same-socket prober would fix; a second observer comes first |
| TCP 443 relay or carrier | the first network the owner uses that blocks UDP |
| Blind relay (`wge0`), signed node records, separate identity key | a relay or the coordinator outside the owner's custody (VPS, second tenant) |
| HTTPS control endpoint, OIDC, key expiry, web UI | a second human user, or a node that cannot reach a hub over UDP |
| Server-side map deltas; second relay | more than 100 nodes; a VPS exists |
| Exit node, subnet routes | the owner needs a LAN device that cannot run the agent |
| iOS inbound filter, in-engine DNS, UniFFI | a rule restricting an iOS node; Android |
| Make-before-break rotation, hardware-bound keys, replication | shared or hosted use |

## 15. Weaknesses, and what I would take from other approaches

1. **One machine is everything**: coordinator, relay, gateway and DNS on a Wi-Fi laptop. Its outage stops enrolment, relayed pairs and spokes; its compromise is total.
2. **Clear text at the relay** for relayed pairs, and always for spokes. The bounds in 6.5 are custody arguments, not cryptography.
3. **Weak NAT traversal.** Hard NATs relay permanently; the hub is the only observer; a LAN node needs a port mapping or a second forward to be reached directly. If S1 finds CGNAT at home, a VPS must be the hub, which fires the custody trigger at once.
4. **No UDP, no mesh.** There is no TCP 443 path.
5. **Path switches drop packets** for the skew between the two ends, and failure detection takes 6.5 s under traffic and 20 to 35 s idle, from 1 Hz polling.
6. **Two backends anyway.** iOS still needs a userspace engine; the thesis only keeps it stock.
7. **In-tunnel control couples control to data.** Enrolment needs UDP to the hub; a hosted coordinator needs a second transport; the iOS through-tunnel socket is unverified.
8. **One key per device**: rotation breaks sessions, no hardware binding or expiry, and the coordinator can add nodes unseen.
9. **The iOS path rests on three untried steps** (S4 to S6); the stock app is unmaintained.
10. **Multi-tenancy is seams, not a design**: per-tenant interfaces on shared relays are not worked out.

What I would take from the others. From an own-the-socket userspace design: same-socket probing with STUN classification and a TCP 443 relay, if S3 or field use shows too many relayed pairs. From a security-first design: device-signed node records and a separate identity key, as soon as the coordinator leaves the hub. From a relay-first design: the blind relay as default once a rented relay exists. The sans-IO path manager carries over to any of them.
