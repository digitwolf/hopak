# Proposal A: one userspace engine everywhere, shaped by iOS first

2026-11-26. Tags as in the research: [verified] (research, or a primary source read today), [memory], [unverified]. Spikes S0 to S4 (section 14) settle the unverified items the design leans on.

## 1. Thesis

wgmesh is one sans-IO Rust engine that speaks stock WireGuard on a UDP socket it owns; the same engine and the same single-threaded event loop run in the Linux daemon and in the iOS packet-tunnel extension. That extension is the least forgiving host we will have: about 50 MiB for the whole process [verified: Apple DTS measurement, undocumented], timers that stop during sleep, a process iOS kills at will. Its constraints define the engine: no threads, runtime or clock inside it, no allocation per packet, lazy sessions, one UDP port and one TCP connection per device. What a kernel data plane would make us build twice (port sharing, relay injection, probe demultiplexing, packet filter) is built once, and Linux becomes the daily test bed for code that ships on a phone without Xcode behind it.

Three distinguishing decisions:

1. **No kernel WireGuard in v1, not even for the stock iOS app.** The gateway for stock-app spokes (R2) is the same engine on the same UDP port and forwards between spoke and mesh internally. The home machine keeps `ip_forward=0` and ufw's FORWARD DROP; no nftables rule, no `CAP_NET_RAW`.
2. **The engine is built on `sanstun`** (Firezone's sans-IO WireGuard: time and RNG are inputs; no buffers, no locks) behind a narrow facade, with GotaTun's `noise::Tunn` as a test-only second backend; both are tested against kernel WireGuard.
3. **One hub connection carries everything that is not UDP, and the hub is not an authority.** A TLS stream on port 443, authenticated by Noise IK with the node's WireGuard key, carries relay frames addressed by public key, probe signalling and control. Membership and policy are signed by an owner-held authority key; every node verifies them and compiles its own filter. A compromised hub can deny service and see metadata, nothing more.

## 2. Architecture

```
 iPhone                                     Home LAN (consumer router, two port forwards)
+--------------------------+  UDP 51820    +--------------------------------------------+
| M1: stock WireGuard app  |==============>| Home laptop: wgmeshd                        |
| M3: wgmesh app           |  WireGuard    |  driver thread: Engine, TUN wgmesh0,        |
|  PacketTunnel.appex:     |               |    UDP 51820 (WireGuard, disco, STUN)       |
|   Swift shim +           |  TCP 443      |  management thread: hub (coordinator +      |
|   libwgmesh_ffi.a        |-------------->|    relay, TCP 8443, SQLite), netlink, DNS   |
|   (driver + Engine)      |  TLS, Noise   |  roles: node, hub, gateway; authority key   |
+--------------------------+               +--------------------------------------------+
     <== direct WireGuard to any node ==>  | Second Linux host: wgmeshd, node only       |
         (from M3)                         +--------------------------------------------+
```

Engine and driver (one thread, a `mio` loop) are the same code on Linux and iOS; **hub** (coordinator plus relay) and **gateway** (accepts stock spokes) are roles of `wgmeshd`.

In the user's deployment the home laptop is node, hub, gateway and authority holder; the router forwards UDP 51820 and TCP 443 (to 8443) and a dynamic-DNS name points at it. The second LAN host is a plain node. The iPhone is a stock-app spoke in M1 and a full node from M3. A VPS is optional: a second relay now, a new home for the hub later, without re-enrolment, because nothing trusts the hub.

Trust boundaries: **authority keys** (owner-held) are the root; a **device** is trusted for the traffic of its own addresses within policy; the **hub** for availability only; a **gateway** fully by its spokes (it sees their plaintext) and by other nodes for the source addresses of spokes the authority attached to it; network and relays not at all. Today hub, gateway and authority key share one laptop, so the separation is real only once the hub moves or the phone holds a second authority key (M4).

## 3. Identity, keys and enrolment

| Key | Type | Private key lives |
|---|---|---|
| Authority | Ed25519 | `/var/lib/wgmesh/authority.key`, encrypted (Argon2id, XChaCha20-Poly1305) under a passphrase asked by each signing command; a recovery key printed once at `init` |
| Device (identity; signs the node record) | Ed25519 | Linux: `device.key`, 0600, state directory 0700; iOS: Keychain (after first unlock, this device only, App Group) |
| Node (WireGuard static; Noise static to the hub; relay address) | X25519 | same stores |
| Spoke key, PSK | X25519, 32 bytes | the stock app; PSK also on the gateway |

No disco key exists: probes are sealed with `HKDF-BLAKE2s(X25519(nk_a, nk_b), "wgmesh/disco/1")`. An iOS extension restarts often, and Tailscale's per-start disco key complicated its netmap cache [verified]; with a derived key a restart changes nothing a peer must learn.

**Authority log.** An append-only hash chain per network; `net_id` is the hash of its genesis entry. Entries, each signed by a current authority key: `Genesis`, `AddAuthority`, `RemoveAuthority`, `AdmitDevice{device_key, addrs, tags, expires}`, `AdmitByCredential{cred_pub, addrs, tags, expires}`, `AdmitSpoke{wg_pub, gateway, addrs, expires}`, `Revoke{subject}`, `SetPolicy{hash}`, `SetRelays`, `Checkpoint{state_hash}`. Every 64 entries a checkpoint is written and nodes discard what precedes the previous one; the rule is fixed in the format so that all clients compact identically. A **node record** `{device_key, node_key, name, seq, capver, features, static_endpoints}` is signed by the device key, so rotating the node key needs no human and no authority.

**Join, headless Linux.** On the authority box, `wgmesh token create --tag server` makes a throwaway Ed25519 credential, appends `AdmitByCredential` with a pre-assigned address, and prints `wgm1:<base32>`: hub URL, hub node key, `net_id`, the credential's private key, expiry (15 minutes). On the new box, `wgmesh join wgm1:...` generates device and node keys locally, dials the hub (Noise IK pinned to the token's hub key), sends `Enroll{node_record, credential_use}` (the credential's signature over the device key) and verifies the returned log from `net_id`. The hub forwards the credential use but cannot mint one; a credential binds one address, so a second use is a conflict peers reject. Without a token, `wgmesh join --request` shows a code and `wgmesh admit <code>` on the authority box signs `AdmitDevice`.

**Join, iPhone (own app).** The same token as a terminal QR code (`token create --qr`); the app scans it, creates its keys in the Keychain and runs the same exchange before installing the VPN configuration. A token that pins a key has no precedent in the systems studied [verified] and gets its own review.

**Revocation.** `wgmesh revoke <name>` appends `Revoke`; the hub pushes it; online nodes drop the peer's sessions and keys within one round trip and the hub closes its stream. A node whose last verified sync is older than `netmap_max_age` (default 7 days) stops talking to peers until it syncs: the worst-case revocation latency.

## 4. Control plane

**Responsibilities.** The hub stores and serves the authority log, node records, signed policy and relay set; checks credentials at enrolment; proposes addresses (the authority signs them); fans out presence and endpoint hints; relays frames.

**Transport and handshake.** TCP to the hub (443 outside, 8443 on the laptop); TLS 1.3; `GET /wgmesh` with `Upgrade: wgmesh/1` (parsed with `httparse`); then `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`snow`), prologue `"wgmesh/stream/1" || net_id`, initiator static = node key, responder static = hub node key, pinned at enrolment and stored. TLS is camouflage only: the certificate is self-signed (`rcgen`) and not validated, so a home hub needs neither ACME nor a public CA. An unknown static key is answered only if message 1 carries a valid `Enroll`; per-source rate limit (`governor`).

**Messages.** Frames inside Noise transport messages: `Send{dst_key, payload}`, `Recv{src_key, payload}`, `Gone{key}`, `Ping`, `Pong`, `Ctl{bytes}`. Control messages are `prost`-derived structs (no `protoc`). Node to hub: `Hello{capver, net_id, log_head, map_seq, session, node_record}`, `Enroll`, `Endpoints{epoch, candidates[], nat_varies}`, `Ack{seq}`. Hub to node: `Welcome{capver_min, server_time, session}`, `Snapshot{seq, log[], records[], credential_uses[], policy, relays, dns_suffix}`, `Delta{base_seq, seq, log_append[], records_upsert[], records_remove[], online[], endpoints[]}`, `Retry{after_ms}`, `Reject{code}`.

**Network map.** `seq` is one u64 per network. On reconnect the node sends `map_seq` and `session`; the hub replies with a `Delta` if it still holds that base, else a `Snapshot`; one latest-wins pending slot per node, never a queue. `capver` is one integer starting at 1 with a dated changelog; the hub rejects clients below `capver_min`. Signed objects travel as the exact bytes that were signed, so no canonical encoding is needed.

**Offline cache.** After each verified change the engine emits `PersistNetmap` and the driver writes it atomically (`/var/lib/wgmesh/netmap.bin`; on iOS the App Group container). A restarted node, or an extension relaunched by iOS, is on the mesh from cache before the hub answers and stays on it while the hub is down, up to `netmap_max_age`.

**Storage and admin.** SQLite (`rusqlite`, bundled), `BEGIN IMMEDIATE`, explicit migrations after a copy; every row is keyed by `net_id`; presence and endpoints stay in memory. A lost database can be rebuilt from any node's cache: everything in it is signed. Admin is the `wgmesh` CLI over `/run/wgmesh/wgmeshd.sock` (JSON lines, `SO_PEERCRED`); signing commands run in the CLI process, never in the daemon.

## 5. Data plane

**One implementation, the engine, on Linux and on iOS.** Candidates for the crate under it:

- `boringtun` 0.7.1 (BSD-3-Clause): no. Unpadded data, small replay window, global handshake counter, predictable indices, wrong TAI64N offset, internal clock [verified].
- `gotatun` 0.10.3 (MPL-2.0): fallback and test oracle. It fixes all of that, but its intended surface is a tokio `Device`, tokio is a non-optional dependency, `Tunn` keeps its own clock, and the audit predates 0.3.0 [verified; manifest read today].
- NepTUN (git only, boringtun's shape) and an own Noise IKpsk2 (one developer, no reviewer): no. `ts_tunnel` 0.7.1: reading material; sans-IO but "partial" [verified].
- **`sanstun`, git `main` pinned by commit (0.2.0-dev, Apache-2.0): chosen.**

Why: time is an argument, so the driver feeds a clock that keeps counting during sleep (`mach_continuous_time`, `CLOCK_BOOTTIME`); Rust's `Instant` on Apple platforms does not [memory], and a state machine that believes no time passed keeps sending on dead sessions. The RNG seed is an argument, so a simulated mesh is deterministic. It has no buffer, lock or task of its own, so memory is what we allocate. Firezone's connlib has been built on it since 2026-10-20 [verified].

What we accept: it is eight weeks old and unaudited. crates.io has only 0.1.0, while the fix for round-trip times above `REKEY_TIMEOUT` is on `main` [verified today: its changelog], hence a pinned, vendored commit. It needs `ring` 0.17, C and assembly (S1). Cryptokey routing, inner-packet validation, padding removal and endpoint updates become our code. Mitigations: the facade; a network-namespace rig running both backends against kernel WireGuard and each other; `proptest` on the caller duties. If sanstun stalls, GotaTun's `Tunn` ships instead.

**Backend abstraction.** `WgBackend` (section 13) is the only seam: per-peer sessions in, ciphertext out, time passed in. There is no kernel backend trait. A later Linux fast path would replace `wgmesh-wg` and the driver's UDP half on that node (NetBird's raw-socket filter and loopback proxy [verified]); the rest stays.

**Socket ownership.** The driver binds an IPv4 and an IPv6 UDP socket to one port: 51820 on hub and gateway, otherwise random and persisted. Demultiplexing by content, in order: STUN if bytes 4 to 7 are `2112A442`; disco if bytes 0 to 3 are `D7 57 47 4D`; WireGuard if the first word is 1 to 4 little-endian; else drop.

**Packet flow.** Out: TUN read; route lookup; `seal` in place; the path manager sends to the direct address, the relay, or both. In: demultiplex; rate limiter; `open`; source-address check against the sending peer (or a spoke attached to it); stateful ingress filter; TUN write or, on a gateway, re-encryption. One buffer per packet from a fixed pool.

**MTU.** 1280 inside the tunnel everywhere, spokes included: at most 1360 bytes outside over IPv6, leaving room for the later UDP relay header (38 bytes). `Ping` reserves padding for path-MTU probing.

## 6. Connectivity

**Disco frame** (UDP datagram or relay payload): `D7 57 47 4D | ver | type | pair_hint[8] | nonce[24] | XChaCha20-Poly1305(body)`. `pair_hint` selects the pairwise key without exposing a node key. Types: `Ping{txid[12], padding}` and `Pong{txid, observed ip:port}` on UDP; `CallMeMaybe{epoch, candidates[]}` through the relay only.

**Endpoint discovery.** At most eight candidates: local addresses; reflexive, from the `Pong` to a `Ping` sent to the hub's UDP port (an authenticated STUN equivalent); static (`advertise = ["hub.example.net:51820"]` on the port-forwarded gateway); peer-reflexive, from any `Pong` or authenticated WireGuard packet; port-mapped via `portmapper` on Linux (M4). A STUN client (`stun-types`) on the same socket can ask extra servers. A node whose mapping differs between two destinations reports `varies` (hard NAT); two such nodes stay relayed without probing.

**Traversal.** Sessions are lazy. The first packet for peer B makes A send the WireGuard initiation through the relay (and to B's last good address if younger than 120 s), send `CallMeMaybe` through the relay, and ping B's candidates; B pings A's candidates when `CallMeMaybe` arrives. Traffic flows over the relay at once and moves to the first address that returns a `Pong`. No ICE: WireGuard already authenticates peers, and ICE would be a second liveness authority, the failure Firezone is moving away from [verified].

**Path state machine, per peer.**

```
Idle --data--> Relayed --pong--> Direct --trust lapses--> Degraded --pong--> Direct
any state --45 s quiet--> Idle             Degraded --10 s without proof--> Relayed
```

| Timer | Value | Effect |
|---|---|---|
| `ACTIVE` | 45 s without data | Idle: no probes or keepalives; last good address kept 120 s |
| `PROBE_SILENCE` | 3 s sending without inbound proof | `Ping` on the best path |
| `TRUST` | 6.5 s since inbound proof | Degraded: mirror to relay, ping all candidates (5 s timeout) |
| `UPGRADE` | 60 s while Relayed; doubling to 30 min after three failures; reset on link change | re-gather, `CallMeMaybe`, ping |
| `STREAM_PING` | 50 s, pong within 5 s | else redial, backoff 0.5 to 30 s |
| `WAKE_GAP` | clock jump over 10 s | treated as a link change |

The values start from Tailscale's constants [verified], with two differences. Inbound proof is a `Pong` or any authenticated WireGuard packet from that address, so a busy path sends no probes. And disco never ends a session, it only moves it between paths: WireGuard's timers are the single liveness authority. A trusted path is replaced only for a round-trip time better by both 20% and 10 ms; mirrored duplicates die in the replay window.

**Relay.** The protocol is section 4's frames; a client is authenticated by its Noise static key against the admitted set before any state is kept. Payloads are WireGuard ciphertext or sealed disco frames. Each client has a send queue of 256 frames; when full, data frames are dropped, `Ctl` never. `Gone{key}` tells a sender that the destination is not connected. Who can run one: the hub always; from M4 any Linux node tagged `relay` and listed in the signed `SetRelays`. M4 also adds a UDP carrier on a relay node's WireGuard port (`Fwd{key}` after a disco-authenticated bind), which removes TCP head-of-line blocking for hard-NAT pairs. If a relay is lost, direct paths continue and relayed peers stall until the stream returns.

**Network change, sleep, wake.** Linux reports rtnetlink events; on iOS Swift forwards `NWPathMonitor`. On `Link(change)` the engine requests `RebindUdp`, moves all paths to Degraded, redials the stream if needed, re-learns reflexive addresses and sends `CallMeMaybe` with a higher epoch to active peers. iOS `sleep` maps to `Suspend`, `wake` to `Resume`, which is a link change; wake bursts are debounced over 1 s.

**Mobile power budget.** Idle and awake: zero UDP packets, one stream ping per 50 s. No persistent keepalive to any peer; the hub stream is the wake-up path. Probing is bounded: eight pings per peer per round, rounds backing off to 30 minutes. While the phone sleeps its timers do not run [memory]; it is reachable only while the carrier keeps the TCP mapping, which we do not promise.

## 7. Addressing, naming, routes

- **Addresses.** Per network an IPv6 ULA /48 derived from `net_id` and an IPv4 /20 picked at random inside 100.64.0.0/10 at `init` (configurable). A node gets one /32 and one /128, fixed in its admission entry and never reused. Only the /20 and /48 are routed into the tunnel, so a carrier's CGNAT collides only if it uses that exact /20.
- **Names.** `<name>.wg.internal` from signed node records. The engine answers A, AAAA and PTR over UDP at a sentinel address in each prefix (`hickory-proto` for the wire format). Split DNS only: the OS sends just the suffix there, so the engine forwards nothing and needs no upstream resolver.
- **Routes.** Engine: a longest-prefix table of peer addresses, and spoke addresses via their gateway. OS: two prefix routes on `wgmesh0` in the main table. As v1 routes only mesh prefixes, the engine's own UDP cannot loop into the tunnel, so no fwmark or policy rule exists. Subnet routes and exit nodes (M5) add `routes[]` to the node record and only then bring fwmark rules and kernel forwarding.

## 8. Access policy

**Model.** A TOML document signed by an authority key (`SetPolicy` pins its hash). Subjects are tags from admission entries (`owner`, `server`, `spoke`), device names and `*`; rules are allow-only with default deny, `{src, dst, proto, ports}`. A `[[test]]` table must pass before `wgmesh policy sign` signs, and `policy diff` prints the reachability change first. `init` writes "`owner` devices reach each other; spokes reach `owner` devices": the user's "all devices can talk to each other".

**Compilation.** `compile(policy, nodes, me) -> Compiled{visible, ingress, forward}` is a pure function in the shared core, run on every node over signed inputs. The hub cannot widen access because it never produces a filter; it can withhold nodes, not add one.

**Enforcement.** (1) Visibility: tunnels exist only for peers in `visible`. (2) Destination filter: after decryption, a stateful 5-tuple table (4096 flows on iOS, 65,536 on Linux) admits packets that match `ingress` or answer a flow this node opened. (3) Gateways apply `forward` in both directions for their spokes. The host firewall is not an enforcement point and is never modified.

## 9. Stock WireGuard app as a spoke (R2)

`wgmesh spoke add phone-test --qr`, run on the gateway:

1. generates an X25519 key pair and a 32-byte PSK in the CLI process (or takes `--pubkey` for a key created in the app);
2. takes the next free addresses and has an authority key sign `AdmitSpoke` (expiry 30 days by default: this path is for testing);
3. hands the PSK to the local daemon (`/var/lib/wgmesh/spokes/<id>.psk`, 0600);
4. prints a QR code (`qrcode`) of:

```
[Interface]
PrivateKey = <generated; shown once, never stored>
Address = 100.x.y.20/32, fdxx:xxxx:xxxx::20/128
MTU = 1280
[Peer]
PublicKey = <gateway node key>
PresharedKey = <psk>
Endpoint = hub.example.net:51820
AllowedIPs = 100.x.y.0/20, fdxx:xxxx:xxxx::/48
PersistentKeepalive = 25
```

The spoke talks to the gateway's ordinary node key on the ordinary port. The engine recognises the initiator's static key as a spoke, creates a tunnel whose allowed sources are exactly its two addresses, and follows its endpoint from authenticated packets; no disco, no relay. Other nodes derive from the signed `AdmitSpoke` that those addresses are reached through the gateway and may arrive from it. Traffic between mesh and spoke is decrypted on the gateway, passed through `forward` and re-encrypted, never touching kernel forwarding.

**Cannot do:** direct paths (everything crosses the home uplink twice); relay fallback (a network that blocks UDP blocks the spoke); follow a changed home address until the tunnel is toggled, since the app resolves `Endpoint` at start [memory]; receive policy, peer or DNS updates; rotate keys without a new QR code; resolve mesh names (the app's `DNS=` is global, so it is omitted; a gateway forwarder is M4). It fails if the ISP turns out to be CGNAT.

**Security cost:** spoke traffic is plaintext inside the gateway process, not end to end. Other nodes trust the gateway for spoke source addresses, bounded to those the authority attached to it. The private key crosses a terminal and a camera unless `--pubkey` is used. The key is static, hence expiry and PSK. The open UDP port is silent to anything unauthenticated.

## 10. iOS client

**Architecture.** One SwiftPM package, two bundles. The app scans the token, enrols, installs an `NETunnelProviderManager` (on-demand rules, `disconnectOnSleep = false`) and shows peers and path types fetched with `sendProviderMessage` (UI state in an `ObservableObject`, since the `State` macro is unavailable here). `PacketTunnel.appex` subclasses `NEPacketTunnelProvider`; its Swift is a thin shim: read keys from the Keychain, call `setTunnelNetworkSettings` (addresses, two prefix routes, `matchDomains = [suffix]`, MTU 1280), hand the utun descriptor to Rust, forward `NWPathMonitor`, `sleep`, `wake` and app messages. Rust owns the packet path: the driver reads the utun descriptor directly (as WireGuardKit, Mullvad and Firezone do [verified]; `packetFlow` is the fallback) and owns the UDP sockets and the TLS stream.

**Memory budget.** Target under 20 MiB steady, shed at 30, against a ceiling of 50. Estimates until S3 measures: Swift runtime and frameworks about 10 MiB [unverified]; driver stack 512 KiB; packet pool 128 KiB; peers (cap 256) 1.5 MiB; netmap and filter 512 KiB; flow table 256 KiB; `rustls` and stream buffers 512 KiB. What keeps it true: the system allocator (Firezone avoids mimalloc on iOS for this reason [verified]), a cap on every collection, no tokio in the extension, and Swift sampling `os_proc_available_memory()` to send `Shed` below 8 MiB. Linux CI runs the same driver with 256 simulated peers and asserts the heap ceiling.

**Rust-to-Swift boundary.** A hand-written C ABI with a `cbindgen` header (UniFFI is pre-1.0 with breaking minors [verified]; it arrives with a second mobile platform): `wgm_start(cfg, len, tun_fd, callbacks, ctx)`, `wgm_stop`, `wgm_link_changed`, `wgm_suspend`, `wgm_resume`, `wgm_shed`, `wgm_status`, and for the app `wgm_token_parse`, `wgm_enroll`. Calls enqueue a command and wake the driver (`mio::Waker`); callbacks (`on_settings`, `on_persist`, `on_event`, `on_log`) fire on the driver thread.

**Lifecycle.** `startTunnel`: Keychain, cached netmap, settings, `wgm_start`; the tunnel works from cache before the hub answers. The extension can be killed at any moment; only the netmap cache is durable. Its sockets bypass its own tunnel [memory].

**Build and sign on this Linux machine.**

1. **S0 first.** Patch the local xtool so `com.apple.developer.networking.networkextension` is in its supported table as an array of strings (`packet-tunnel-provider`), not a Bool, following the existing local notification-entitlement patch. xtool strips capabilities outside its table on every install, so enabling it by hand in the developer portal is no workaround. App Groups are already supported; the capability is open to any paid membership, and only an App Store listing needs an organisation account [verified].
2. `rustup target add aarch64-apple-ios`; a `staticlib` needs no Apple linker. `ring`'s C and assembly are built by the Swift toolchain's `clang` via `CC_aarch64_apple_ios`, `CFLAGS_aarch64_apple_ios="--target=arm64-apple-ios17.0 -isysroot <iPhoneOS SDK in the SwiftPM Darwin SDK bundle>"` and `SDKROOT` (S1, [unverified]). Fallback: fork sanstun's `crypto` module onto `chacha20poly1305` and take the TLS stream from `NWConnection`.
3. The existing wrapper script first runs `cargo build -p wgmesh-ffi --target aarch64-apple-ios --release`. SwiftPM gets a C target `CWgmesh` (`wgmesh.h`, `module.modulemap`) with `linkerSettings: [.linkedLibrary("wgmesh_ffi"), .unsafeFlags(["-L", "<cargo target dir>"])]`, legal in a root package; untried here (S1).
4. `xtool.yml`: an `extensions:` entry for `PacketTunnel` with its `Info.plist` (`NSExtensionPointIdentifier = com.apple.networkextension.packet-tunnel`) and an entitlements file per bundle (network extension, App Group, keychain group). Logs come over USB with `idevicesyslog` [memory].

## 11. Linux agent

**Daemon.** `wgmeshd.service`, a system unit (`Type=notify`): `User=wgmesh`, `AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`, `ProtectSystem=strict`, `StateDirectory=wgmesh` (0700), `RuntimeDirectory=wgmesh`, `DeviceAllow=/dev/net/tun rw`. No root, no `CAP_NET_RAW`, no `nft` binary. Two threads: the driver, identical to iOS, and a management thread (current-thread tokio) for rtnetlink, D-Bus, the admin socket and the hub, joined by bounded channels and a `mio::Waker`.

**Interface and routes.** TUN `wgmesh0` (`tun-rs`), MTU 1280, the node's /32 and /128, two prefix routes in the main table via `rtnetlink`, all removed on stop (`ExecStopPost=wgmeshd --cleanup`). A NetworkManager drop-in marks `wgmesh0` unmanaged [memory]. `ip_forward` stays 0.

**ufw.** The daemon never edits firewall state; `wgmesh doctor` detects ufw and prints what is missing. Hub and gateway: `ufw allow 51820/udp`, `ufw allow 8443/tcp`. A node offering services to the mesh: `ufw allow in on wgmesh0`, or per port (22/tcp), because decrypted packets enter through INPUT; mesh policy was already applied by the engine, so that rule delegates to it. Probes a node initiates pass ufw's established-flow rule, so ordinary nodes open nothing; FORWARD DROP is irrelevant because the kernel forwards nothing.

**DNS.** systemd-resolved over D-Bus (`zbus`): `SetLinkDNS`, `SetLinkDomains([(suffix, routing_only)])`, `SetLinkDefaultRoute(false)`, `RevertLink` on stop; a polkit rule grants the `wgmesh` user these actions [memory; confirm in M2]. Nodes with another resolver work by address in v1.

**CLI.** `wgmesh init | up | down | status [--json] | peers | ping <peer> | netcheck | doctor`; `token create [--qr] | join | admit | revoke`; `spoke add | list | rm`; `policy check | diff | sign`.

## 12. Security analysis

- **Network attacker.** Gets sizes, timing and addresses; can block UDP (forcing the relay) or TCP 443 (cutting control and relay while direct paths continue from cache). Gets no payload, no control content (the hub key is pinned at enrolment and stored, which ts2021 does not do [verified]) and no answer to an unauthenticated probe.
- **Malicious peer.** Gets what signed policy allows, plus names and addresses of visible peers; can load a relay path up to its queue cap. Cannot use a source address that is not its own, or move a victim's path: disco frames are sealed per pair, and a path is trusted only after a `Pong` to a fresh `txid` or an authenticated WireGuard packet.
- **Stolen device.** Gets what that device could reach until `Revoke` propagates: seconds for online peers, at most `netmap_max_age` for offline ones. Linux keys are plain files. No authority unless it held an authority key (the recovery key removes it), and no earlier traffic.
- **Compromised relay.** Gets who talks to whom and how much; can drop or delay. No plaintext, no forged frames, no say in membership.
- **Compromised hub.** Gets all metadata; can refuse service, withhold records, presence or revocations (bounded by `netmap_max_age`) and replay stale endpoint hints. It cannot add a member, change an address or tag, widen policy or introduce a relay: each needs an authority signature that every node verifies.

Limits: today the authority key sits on the hub machine under a passphrase, so an attacker who waits there for the next signing command gets it. Probe keys derived from static keys lack forward secrecy (past endpoint lists, not traffic); the construction is ours and needs review, as does `snow` [verified: unaudited]. Post-quantum: node records carry a handshake-suite bit and a PSK slot; owning the userspace handshake everywhere keeps an ML-KEM hybrid handshake possible later.

## 13. Rust implementation

```
crates/
  wgmesh-proto    disco, stream frames, control messages
  wgmesh-trust    authority log, signed records, policy compiler
  wgmesh-wg       WgBackend over sanstun; feature "gotatun" for the rig
  wgmesh-engine   sans-IO core: peers, routes, filter, paths, relay/control client, DNS
  wgmesh-driver   mio loop: TUN, UDP, TCP+rustls, timer, buffer pool
  wgmesh-ffi      staticlib with the C ABI (iOS)
  wgmesh-linux    tun-rs, rtnetlink, resolved, link monitor
  wgmesh-hub      coordinator and relay server (tokio), SQLite
  wgmesh-sim      deterministic simulator
bin/  wgmeshd, wgmesh          ios/  SwiftPM package, xtool.yml
```

```rust
// wgmesh-engine: no sockets, clock, threads or per-packet allocation.
impl Engine {
    pub fn new(cfg: Config, cache: Option<&[u8]>, seed: [u8; 32], now: Instant, unix: Duration) -> Self;
    pub fn handle_input(&mut self, input: Input<'_>, now: Instant);
    pub fn poll_output<'b>(&mut self, buf: &'b mut [u8]) -> Option<Output<'b>>;
    pub fn poll_timeout(&self) -> Option<Instant>;
    pub fn handle_timeout(&mut self, now: Instant);
}
pub enum Input<'a> {
    Tun(&'a mut [u8]),
    Udp { src: SocketAddr, data: &'a mut [u8] },
    Stream(StreamIn<'a>),            // Opened | Bytes | Closed
    Link(LinkChange), Suspend, Resume, Shed, Command(Command),
}
pub enum Output<'b> {
    Tun(&'b [u8]),
    Udp { dst: SocketAddr, data: &'b [u8] },
    Stream(StreamOut<'b>),           // Dial | Bytes | Close
    Os(OsRequest),                   // SetAddrsRoutesDns | RebindUdp | PersistNetmap
    Event(Event),
}
// wgmesh-wg: the only place a WireGuard crate is named.
pub trait WgBackend {
    fn upsert_peer(&mut self, id: PeerId, key: PublicKey, psk: Option<Psk>, now: Instant);
    fn seal<'b>(&mut self, to: PeerId, ip: &[u8], out: &'b mut [u8], now: Instant) -> Result<Sealed<'b>, WgError>;
    fn open<'b>(&mut self, dgram: &'b mut [u8], now: Instant) -> Result<Opened<'b>, WgError>;
    fn poll_timeout(&self) -> Option<Instant>;
    fn handle_timeout(&mut self, now: Instant, send: &mut dyn FnMut(PeerId, &[u8]));
}
pub enum PathState { Idle, Relayed { next_upgrade: Instant }, Direct { addr: SocketAddr, trust_until: Instant }, Degraded { addr: SocketAddr } }
// wgmesh-trust: verify, then parse; the filter is a pure function of signed inputs.
pub struct Signed<T> { bytes: Box<[u8]>, sig: [u8; 64], signer: KeyId, _t: PhantomData<T> }
impl<T: Decode> Signed<T> { pub fn verify(&self, keys: &KeySet) -> Result<T, TrustError>; }
pub fn compile(policy: &Policy, nodes: &NodeSet, me: NodeId) -> Compiled;
```

| Crate, version | Licence | Purpose | Risk |
|---|---|---|---|
| `sanstun`, git `main`, pinned | Apache-2.0 | WireGuard protocol | unaudited, young, git dependency |
| `gotatun` 0.10.3 | MPL-2.0 | test oracle, fallback | churn; not shipped |
| `ring` 0.17.14 | Apache-2.0 AND ISC | AEAD for sanstun and rustls | iOS cross-build (S1) |
| `snow` 0.10.0 | Apache-2.0 OR MIT | Noise IK on the stream | unaudited; last release 2025-07 |
| `rustls` 0.23.46 | Apache-2.0 OR ISC OR MIT | TLS wrapper, verification off | misuse-prone; one module |
| `x25519-dalek`, `ed25519-dalek` 3.0.0; `chacha20poly1305`, `blake2` 0.11.0 | BSD-3-Clause; MIT OR Apache-2.0 | keys, signatures, disco sealing | low |
| `mio` 1.2.5, `prost` 0.14.6, `httparse` 1.10.1, `hickory-proto` 0.26.4, `stun-types` 2.0.5 | MIT, Apache-2.0 or both | loop, messages, upgrade, DNS, STUN | hickory breaks in minors |
| `tun-rs` 2.8.18, `rtnetlink` 0.24.0, `zbus` 6.5.0 | Apache-2.0; MIT; MIT | Linux TUN, routes, resolved | rtnetlink 1.0 transition |
| `tokio` 1.54.1, `tokio-rustls` 0.26.6, `rusqlite` 0.43.0, `rcgen` 0.14.10, `governor` 0.10.4, `qrcode` 0.15.0 | MIT, or MIT OR Apache-2.0 | hub, management thread, CLI | never on iOS |
| `cbindgen` 0.29.4; `proptest` 1.12.0, `patchbay` 0.8.0, `portmapper` 0.20.2 | MPL-2.0; MIT OR Apache-2.0 | header; tests; port mapping (M4) | patchbay is young |

Versions and licences were read from crates.io today; nothing GPL, LGPL or AGPL is linked (`cargo-deny`).

**Threading and async.** The engine has no threads. The driver is one thread blocked in `mio::Poll` with `poll_timeout()` as its deadline. Linux adds the management thread (tokio, current-thread). The simulator runs N engines and virtual NATs under one seed and one virtual clock: every connectivity bug is a reproducible seed.

## 14. Roadmap

**M0, spikes (about a week), in this order because the first two can invalidate the iOS half.** S0: the patched xtool installs and starts an empty packet-tunnel extension on the iPhone. S1: `ring` and a ten-line `staticlib` cross-compile for `aarch64-apple-ios` and a Swift call into it runs inside that extension. S2: pinned sanstun handshakes both ways with kernel WireGuard in network namespaces (configured through `nl-wireguard`, since wireguard-tools is absent). S3: idle memory of the S1 extension. S4: from cellular, confirm the forwarded UDP port is reachable, which rules out CGNAT.

**M1, "the star in one engine": a Linux machine and an iPhone with the stock app.** `wgmesh init`; `wgmeshd` with TUN, one UDP port and the engine; an authority log with `Genesis` and `AdmitSpoke`; `wgmesh spoke add --qr`. Exit: the stock iOS app scans the QR code, connects over cellular, pings the laptop's mesh address and opens SSH to it; the tunnel survives 24 hours of Wi-Fi and cellular changes; the interop rig (handshake both ways, rekey, cookie under load, padding, replay, roaming, one-hour soak) is green for both backends; `ip_forward` is still 0 and ufw holds only the documented allow rules; LAN throughput is measured. This replaces the prepared kernel star and delivers R2.

**M2, mesh between Linux nodes.** Hub, tokens, disco, path manager, relay, policy, resolved, simulator. Exit: the second LAN host joins by token and reaches the laptop directly; the iPhone spoke reaches it through the gateway; with UDP blocked between two nodes traffic flows through the relay and returns to a direct path within 60 s of unblocking; with the hub stopped and nodes restarted, the mesh is up from cache; the simulator's NAT matrix passes 10,000 seeds.

**M3, the iPhone as a full node.** FFI, extension, app with QR enrolment. Exit: on cellular the iPhone reaches the gateway directly and the LAN host directly or relayed; handover needs no user action; 24 hours on demand under 30 MiB; revocation cuts it off within 5 s.

**M4, hardening.** UDP relay carrier, `portmapper`, relay on a VPS, the phone as second authority, spoke DNS forwarder, packaging.

**M5, towards a service.** A hub serving many networks (accounts, OIDC, HTTP admin API, shards per tenant), subnet routes and exit nodes, an organisation Apple account, a measured decision on a kernel fast path.

## 15. Weaknesses, and what I would take from other approaches

1. **The sanstun bet.** The security core is an eight-week-old, unaudited crate, and the duties it leaves to us (cryptokey routing, validation, endpoint updates) are where WireGuard implementations have gone wrong. Rig and simulator reduce the risk; they are not an audit.
2. **The always-on Linux node pays for the phone.** The hub runs single-threaded userspace crypto and every spoke packet crosses it twice. The research found no throughput figure for any Rust WireGuard crate, so "faster than the home uplink" is unproven until M1. A kernel-first design gives the hub kernel speed and the most proven partner for the stock app.
3. **Three unproven steps on the iOS path**: the xtool patch, cross-compiling `ring`, linking a static library under xtool. If S0 fails, this proposal shrinks to a Linux userspace mesh with stock spokes, which a kernel design reaches more cheaply.
4. **Custom disco makes every edge case ours.** Hard-NAT pairs sit on a TCP relay until M4; there is no birthday probing and no library underneath.
5. **One hub is a single point of failure** for control, relay and discovery, on a dynamic residential address. The cache keeps existing direct pairs alive, not new or relayed ones.
6. **Authority separation is nominal** while authority key and hub share a laptop.
7. **Own protocol surface**: a hand-parsed HTTP upgrade, TLS without certificate validation (weak camouflage; TLS-inspecting proxies break it), our own probe-key construction, and `snow`. All need outside review.
8. Every node sees the full node set and policy; a sleeping phone is not reliably reachable.

What I would take from other proposals: a kernel WireGuard backend for Linux hubs and gateways once the cost is measured; the `is` ICE agent if our path manager proves fragile; hub-compiled per-node filters where policy privacy outweighs hub distrust; GotaTun as the shipping backend if sanstun has no release and no audit by M3; an HTTP admin API with OIDC when the first second user appears.
