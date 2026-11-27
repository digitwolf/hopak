# Proposal C. Untrusted coordinator: a security-first design for wgmesh

2026-11-26. **[R1]..[R5]**: verified in research file 01..05. **[T]**: checked today against the primary source (crates.io, man7.org, kernel, rustc, Apple and xtool sources). **(S1)..(S8)**: unverified; the spike of that number in section 14 settles it.

## 1. Thesis and distinguishing decisions

Start from the threat model. The coordinator, relays, DNS and every network between devices are hostile for confidentiality and for membership. Authority lives only in keys the owner holds: a hash chain of signed entries decides who is a member, what each may reach, what it is called, which node may relay and which server is the coordinator. Every node verifies that chain and derives its own WireGuard configuration; the coordinator shrinks to a sequencer and mailbox for bytes it cannot forge. Tailnet Lock stops at node keys and leaves policy, DNS and routes to the server, and none of the systems studied signs policy [R4]. This proposal signs them from the first schema; Headscale still lacks Tailnet Lock after three years [R4].

Distinguishing decisions:

1. **One owner-signed chain carries membership, policy, names, routes, relay roles and the coordinator's appointment.** Nodes compile their own map; with no admin API, the server holds nothing worth stealing.
2. **Hardware-rooted identity, three separated keys.** A P-256 device identity key (Secure Enclave on iOS, TPM opt-in on Linux) signs the WireGuard and mesh keys. The iPhone is the signing device, one Face ID per change, backed by a paper recovery key.
3. **End to end between agents without exception, and one named exception for R2.** Kernel WireGuard on Linux, blind relays, sealed signalling, a post-quantum pre-shared key the peers derive themselves. The stock-app spoke is a signed, expiring delegation to one gateway, visible in the audit log.

## 2. Architecture

- **`wgmesh-coord`**, home Linux machine, own user, TCP 8443 forwarded: orders and stores chain entries and node records, forwards sealed signals. No authority.
- **`wgmeshd`**, home machine and second Linux host: the agent. Verifies the chain, compiles the map, drives WireGuard, firewall, DNS and paths; roles `gateway`, `relay`, `witness` are granted by the chain (the home machine holds all three).
- **`wgmesh`**, Linux nodes: CLI; admin signing runs in the CLI process.
- **iOS app and packet-tunnel extension**: member; from M4 the signing device. Until M3 the iPhone is a stock-app spoke of the home gateway.

```
        OWNER AUTHORITY (never on the coordinator)
   [iPhone app: admin key in Secure Enclave]   [paper recovery key]
                  | signed chain entries
 ....................... UNTRUSTED ...............................
 : wgmesh-coord  TCP 8443  Noise IK   sequencer, store, mailbox  :
 : relay role    UDP 51822            blind forwarder            :
 : home router, Wi-Fi, ISP, DNS, mobile carrier                  :
 .................................................................
        | chain + node records (verified), signals (sealed)
 [home Linux: wgmeshd]--wgmesh0 UDP 51821 (mesh, kernel WG)
        |    \--wgmesh-gw0 UDP 51820 (spokes, kernel WG)
        |           \\== plain WireGuard ==[iPhone: stock app]   (R2)
        ||== WireGuard, end to end ==[Linux host 2: wgmeshd]
        ||== WireGuard, end to end, direct or via blind relay ==
                                     [iPhone: wgmesh extension]
```

Trust boundaries. **Authority**: admin and recovery keys; nothing else changes membership or policy. **Device**: its own keys and its verified copy of the chain. **Gateway**: trusted by its spokes for their traffic and by other nodes for its spokes' source addresses only. **Untrusted**: coordinator, relays, DNS, routers.

## 3. Identity, keys and enrolment

| Key | Type | Private key lives | Purpose, lifetime |
|---|---|---|---|
| Admin (AK) | P-256 | iPhone Secure Enclave, `biometryCurrentSet`; Linux: file sealed with Argon2id + XChaCha20-Poly1305, passphrase per use | Signs chain entries |
| Recovery (RK) | P-256 from a 256-bit seed | 24 words on paper | Adds and removes admins; each use alarms every device |
| Witness | P-256 | Always-on Linux node, file 0600 | Signs freshness statements only |
| Device identity (DIK) | P-256 | Secure Enclave (no user presence, after first unlock, this device only); Linux: 0600 file, TPM 2.0 opt-in | Signs the node record; device lifetime |
| Mesh (MK) | X25519 | Keychain or state file | Noise key to the coordinator, relay binding, pairwise boxes |
| WireGuard (WK) | X25519 | Keychain or state file; kernel or engine memory | Tunnels; self-rotated every 30 days |
| Coordinator (CK) | X25519 | Coordinator state | Noise responder; pinned in the join token, then tracked by the chain |

Signatures are P-256 throughout: the Secure Enclave signs with nothing else [R5] [T]. WireGuard needs its key in process memory, so hardware binding is a second key vouching for it [R4]. TPM stays opt-in: Tailscale withdrew default-on sealing on Linux [R4].

**Signed objects.** Each is an envelope `{domain, payload_bytes, key_id, sig}`, signed over `SHA-256("wgmesh/" || domain || "/v1" || net_id || payload_bytes)`. Verifiers check the bytes as received, then decode strictly.

- **Chain entry** `{seq, prev_hash, time, op}`; `net_id` is the genesis hash. Ops: `Genesis`, `AdminAdd`, `AdminRemove`, `WitnessSet`, `DeviceAdd{dik_pub, name, addr4, tags, static_endpoints, expires}`, `DeviceUpdate{roles, routes, tags, min_record_seq}`, `DeviceRemove`, `SpokeAdd`, `PolicySet{toml}`, `CoordinatorSet{urls, ck_pub}`, `Checkpoint{state}`. Signers: an admin; RK for admin ops; an invite key for one pre-described `DeviceAdd`.
- **Node record**, signed by DIK: `{device_id, record_seq, wk_pub, mk_pub, caps{cap_version, pq}, not_after}`; `not_after` at most 45 days ahead, `record_seq` only grows.
- **Freshness**, signed by a witness or admin: `{head_seq, head_hash, time}`.

Two valid entries with one `seq` make a node stop applying the chain and alert; an RK-signed `Checkpoint` names the surviving branch. Checkpoints come every 64 entries or 14 days, and nodes keep 24 entries behind one, Tailscale's rule [R4].

**Join, headless Linux.**

1. Admin device: `wgmesh admin invite --name box2 --tag server --ttl 15m` signs `Invite{invite_pub, name, tags, addr4, valid_until_seq}` and prints a token of about 300 bytes (base32 or terminal QR): `net_id`, coordinator URL, `ck_pub`, current head, the invite and its private key.
2. New machine, over SSH: `sudo wgmesh join <token>` creates DIK, MK and WK locally, connects to the pinned CK and verifies the chain to the pinned head.
3. It appends `DeviceAdd` signed with the invite key. Every node checks: invite signed by a current admin, unused, `seq <= valid_until_seq`, fields as invited.
4. It publishes its node record; admin devices show "box2 joined by invite".

The coordinator never sees the invite key: it can refuse a join, not redeem one.

**Join, iPhone (M3).** The same token as a QR code on the admin's terminal; the app scans it, creates the DIK in the Secure Enclave and runs steps 2 to 4.

**Signing experience.** Until M4 the admin key is the passphrase-sealed file on the home machine. In M4 it signs `AdminAdd` for a key created in the phone's Secure Enclave, and `wgmesh admin retire` deletes the Linux key from the internet-facing machine. A change is then one screen and one Face ID: the app shows a diff computed by the Rust core from the exact bytes to be signed. To admit a device directly, the phone scans its DIK fingerprint as a QR code.

**Revocation** is an admin-signed `DeviceRemove`. Latency:

- Honest coordinator, peer connected: 2 s.
- Coordinator withholds it: discovery pings carry `(head_seq, head_hash)`, and a node seeing a newer head pulls the entries from that peer; 3 s on active paths, 60 s on idle.
- Peer cut off from every updated node: `fresh_ttl`, default 72 h; a node with no freshness statement that recent for its own head removes all peers. The home witness signs hourly.
- Stock spoke: when its gateway learns.
- Copied WireGuard key: `not_after` (45 days), or at once by `DeviceUpdate{min_record_seq}`.

**Phone lost.** On any Linux member, `wgmesh admin recover` takes the 24 words and signs `DeviceRemove{phone}` and `AdminRemove{phone AK}`; every device shows "recovery key used". The new phone joins by invite and is promoted; a fresh recovery key replaces the used one. The thief's AK needs the owner's face (re-enrolling Face ID invalidates it [T]); the DIK works while the phone stays on, so the phone is a member until the removal propagates. With phone, paper and every Linux AK lost, no authority remains and the network must be recreated.

## 4. Control plane

**Coordinator responsibilities.** Order chain appends by compare-and-swap on `prev_hash`; store entries, the latest node record per device and freshness statements; forward sealed signals through one latest-wins slot per sender, receiver and kind, never a queue [R4]; report presence; rate-limit. It does not allocate addresses, compile policy, generate keys, choose peers or serve DNS.

**Transport and handshake.** TCP, `wgmesh+tcp://host:8443`; `Noise_IK_25519_ChaChaPoly_BLAKE2s` as in ts2021 [R4], prologue `"wgmesh-control/1" || net_id`, initiator key MK, responder key the pinned CK. CK is stored with node state, where Tailscale re-fetches its control key over TLS at every start [R4]. No TLS is used or trusted, which keeps a TLS stack out of the iOS extension; a later `wgmesh+wss://` wrapper adds only proxy traversal. Frames: 16-bit length plus ciphertext, 16 KiB at most. An unknown MK may only fetch the chain and submit one invite-signed `DeviceAdd`, rate-limited by `governor`.

- Client to server: `Hello{cap_version, device_id, head_seq, head_hash, record_seqs[], session_handle}`; `ChainAppend{envelope}`, answered by `Appended{seq}` or `Conflict{envelope_at_seq}`; `SignalSend{to, kind, ttl, sealed}`.
- Server to client: `Welcome{server_time, session_handle, retry_after}`; `Signal{from, kind, sealed}`; `Presence{device_id, online, last_seen}`.
- Both ways: `ChainEntries{from_seq, envelopes[]}`, `NodeRecords{envelopes[]}`, `Freshness{envelopes[]}`, `Ping`/`Pong` every 60 s.

A `Conflict` must carry the competing signed entry, so an honest admin never signs two entries for one `seq`.

**Network map.** Computed on the node by `compile(chain_state, node_records, self)`. Snapshot: latest checkpoint, later entries, current records. Deltas: chain entries, totally ordered, and record replacements, rollback rejected. Resume: `Hello` carries head and record sequence numbers; the server sends what is newer. Versioning: one integer `cap_version` with a dated log [R1], plus `policy.version`; the minimum capability is a chain parameter, so the coordinator cannot force a downgrade. An unknown op or policy version stops chain application: "upgrade required". Offline cache: an append-only envelope file and a snapshot in `/var/lib/wgmesh/` (app-group container on iOS), re-verified at start, used at once, bounded by `fresh_ttl`, the staleness limit Tailscale's cache lacks [R4].

**Storage.** `rusqlite` 0.43.0, WAL, `BEGIN IMMEDIATE` [R4], `net_id` on every row; tables `chain(net_id, seq, hash, bytes)`, `records`, `freshness`, `events`. The database is disposable: `wgmesh-coord restore --from <node state>` rebuilds it, and `CoordinatorSet` moves the mesh to another server without re-enrolment.

**Admin interface.** The CLI and the iPhone app build entries, show a reachability diff, run the policy's tests, sign and submit; the coordinator has only a read-only status socket.

## 5. Data plane

**Linux: kernel WireGuard** through `netlink-packet-wireguard` 0.5.1 and `rtnetlink` 0.24.0 [R2]. The internet-facing port runs the most reviewed implementation and the agent holds no data-path crypto. Costs [R2]: no events (poll every 1 s for active peers, 5 s otherwise); the kernel owns the socket and roams by itself.

**iOS: `gotatun` 0.10.3** with `default-features = false, features = ["ring"]` [T], a custom `UdpTransportFactory` and our own utun reader; userspace is forced there [R3]. boringtun keeps known protocol gaps [R2]; the published sanstun is superseded and unaudited [R5]. GotaTun's audit predates the code we would run [R2], so the version is pinned and CI runs an interoperability rig against kernel WireGuard [R2]. Linux can select this backend too.

**Backend abstraction.** `WgBackend` (section 13) follows research 02's list [R2]: incremental peers, endpoint set and read-back, PSK, clock-neutral stats, forced handshake, and a capability for out-of-band datagrams on the WireGuard port.

**Socket ownership.** Kernel backend: the kernel owns UDP 51821. At start the agent opens raw sockets (IPv4, IPv6) with a classic BPF filter "UDP to port 51821, payload starting with the discovery magic", sets `SO_LOCK_FILTER` and drops `CAP_NET_RAW`: the use socket(7) describes [T], and NetBird's Linux default [R3]. (S5) Userspace backend: the engine owns one UDP socket and demultiplexes by magic.

**Packet flow.** Linux: route, `wgmesh0`, kernel encrypt, UDP 51821; inbound: kernel decrypt, AllowedIPs source check, nftables table `inet wgmesh`, socket. A relayed peer gets the endpoint `127.0.0.1:p`: one ordinary UDP socket per peer, NetBird's unprivileged fallback [R2], adds relay framing. iOS: utun descriptor, engine filter, GotaTun, direct or relay framing, UDP.

**MTU.** 1280, fixed in v1 [R2]: 1280 + 32 (WireGuard) + 12 (relay) + 8 + 40 = 1372 bytes worst case.

**Post-quantum hook.** Node records carry `caps.pq`, signed by the DIK; the chain carries `pq = off | preferred | required`. Two peers listing `psk-mlkem768` run an ephemeral ML-KEM-768 exchange in the pairwise-authenticated discovery channel (`PskInit{epoch, ek}`, `PskResp{epoch, ct}`), set `PSK = HKDF(kem_secret || X25519(mk_a, mk_b), ids || epoch)` and renew daily. A new PSK affects only the next handshake, so retransmission within the 120 s rekey window repairs a lost `PskResp`. Shape (b) of research 04: it keeps kernel and stock WireGuard and the 148-byte handshake (hybrid: 1348), the coordinator never generates a PSK, and no server switch turns it off [R4]. It answers record-now-decrypt-later only. Fields ship in v1, the exchange in M5.

## 6. Connectivity

**Endpoint discovery.** Candidates: `Static` (admin-signed name or address with port; the home forward is one [R3]), `Local`, `Reflexive` (from a relay's `AddrResp` and peers' pongs), `Portmapped` (`portmapper` 0.20.2, M5), `Relay`. Volatile candidates travel only in sealed `CallMeMaybe` messages: the coordinator never learns UDP endpoints, and no third-party STUN server is used.

**Discovery protocol**, sent from the WireGuard port: 6-byte magic, sender short id (8), nonce (24), XChaCha20-Poly1305 under `HKDF(X25519(mk_a, mk_b), "wgmesh/disco/v1")`. Types: `Ping{txid, head_seq, head_hash}`, `Pong{txid, observed_addr, head_seq, head_hash}`, `CallMeMaybe{candidates}`, `ChainReq`/`ChainResp` (1100-byte fragments), `PskInit`/`PskResp`. Envelopes also travel as coordinator signals and in relay frames. Custom probing, not ICE, keeps WireGuard the only liveness authority [R3]. NAT traversal is simultaneous probing triggered by `CallMeMaybe`; hard-NAT pairs stay relayed, with no port prediction in v1 [R3].

**Path state machine per peer**, timers from Tailscale's field-tuned values [R3]:

```
Idle -> Probing         outbound packet or CallMeMaybe
Probing                 send CallMeMaybe (coordinator + relay); ping every candidate
                        5 times, 200 ms apart; endpoint := relay at once if bound
Probing -> Direct(c)    pong from candidate c
Probing -> Relayed      5 s without pong, relay bound
Probing -> Unreachable  5 s, no relay; retry after 5, 10, 30, 60 s
Relayed -> Direct       pong; re-probe every 5 s for 30 s, then every 60 s
Direct -> Suspect       no pong for 6.5 s; ping every 3 s while traffic in the last 45 s
Suspect                 endpoint := relay (userspace backend mirrors to both); re-probe all
Suspect -> Direct       pong
Suspect -> Relayed      10 s
any -> Idle             45 s without traffic; stop pings, phones unbind
```

Probe loss never tears a tunnel down. Direct beats relayed; among direct paths the lower round-trip time wins, with 10% hysteresis. On the kernel backend the kernel's roamed endpoint is authoritative.

**Relay.** A blind single-port UDP forwarder in the peer-relay style [R3], run by any Linux member whose `relay` role an admin signed: the home machine now, a VPS with an empty policy later. The coordinator cannot introduce one.

- Binding: `BindReq{short_id, nonce}`; `Challenge{cookie}` (stateless HMAC over source address and a 10 s bucket, never larger than the request); `BindAuth{cookie, proof sealed under the pairwise MK key}`; `BindOk{observed_addr, ttl 30 s}`. Only devices in the relay's own verified chain are admitted.
- `Data`: 4-byte prefix, 8-byte peer short id, payload; forwarded only between bound peers that policy connects, rate-limited.
- Mains-powered nodes refresh every 10 s and stay reachable without the coordinator; phones bind on demand.
- Binding loss moves the peer to `Suspect` and the next signed relay; the WireGuard session survives.

**Network change, sleep and wake.** Triggers: rtnetlink address or route events (Linux), `NWPathMonitor` and `wake()` (iOS), a jump over 10 s between monotonic and wall clock [R3]. Reaction: rebuild local candidates, re-ask relays for the reflexive address, send `CallMeMaybe` to peers active in the last 5 minutes, mark direct paths `Suspect`, reconnect control with jittered backoff (1 to 60 s).

**Mobile power budget.** No persistent keepalive, probes or relay binding toward idle peers. One control TCP stream with a 60 s ping is the wake path [R3]. Timers stop in `sleep()`; a sleeping phone is not promised reachable. Sleep behaviour and battery cost are unmeasured (S8).

## 7. Addressing, naming, routes

- **IPv6**: ULA `fd` + 40 bits of `net_id`, a /48. A device address is that prefix plus the first 64 bits of `SHA-256(dik_pub)`: self-certifying, no allocation.
- **IPv4**: genesis parameter `net4`, default `10.8.0.0/24` (the interim star's range), assigned by the admin device in `DeviceAdd`, never reused [R4]. `100.64.0.0/10` is avoided: carriers use it [R3].
- **Names**: `<name>.mesh.internal`, only from the signed chain, so the coordinator cannot repoint one. Linux: the agent answers on its mesh address, port 53, and sets `SetLinkDNS` plus the routing-only domain `~mesh.internal` on `wgmesh0` through systemd-resolved [R5]. iOS: `NEDNSSettings.matchDomains = ["mesh.internal"]`, answered inside the engine [R5].
- **Routes**: the two mesh prefixes on `wgmesh0` in the main table. Subnet routes and exit nodes need a signed `DeviceUpdate{routes}`; not in v1.

## 8. Access policy

**Model.** A TOML document in `PolicySet`: allow-only rules, default deny, selectors `tag:x`, device name or `*`, ports such as `tcp:22`, and in-file tests that must pass before the admin tool signs. Tags belong to the signed device entry. The personal default is one rule, `* -> *`.

```toml
version = 1
[[allow]]
src = ["tag:personal"]
dst = ["tag:server"]
ports = ["tcp:22", "tcp:443", "icmp"]
```

**Compilation.** A pure function run on every node and in the admin tools: `compile(state, records, self) -> NodeView{peers, filter, dns, routes}`. NetBird is moving the same computation to its clients [R4].

**Enforcement points.**

1. Peer set: a WireGuard peer exists only for devices with an allowed flow in either direction.
2. Destination filter, the authoritative one [R4]: nftables table `inet wgmesh` on Linux (stateful, source sets, final drop); an in-engine filter with a 4096-entry flow table on iOS.
3. The gateway's forward chain for spokes.
4. Relay admission by pair.

## 9. Stock WireGuard app as a spoke (R2)

**Producing the config.** On the gateway: `wgmesh admin spoke add phone --gateway home --expires 90d`.

1. The CLI generates an X25519 key pair and a 32-byte PSK.
2. The admin signs `SpokeAdd{wk_pub, via: home, addr4, tags: [spoke], expires}`. The PSK goes only into the gateway agent's state.
3. The CLI prints the configuration as a terminal QR code (`qrcode` 0.15.0) and wipes the private key: never on disk, never at the coordinator. `--pubkey` accepts a key generated in the app instead.

```
[Interface]
PrivateKey = <generated>
Address = 10.8.0.20/32
MTU = 1280
[Peer]
PublicKey = <gateway spoke key>
PresharedKey = <psk>
Endpoint = <home name>:51820
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
```

**Routing and filtering.** Spokes terminate on their own kernel interface, `wgmesh-gw0`, UDP 51820 as in the interim star. Its key is long-lived and listed in the gateway's node record, so mesh key rotation never invalidates a QR code. Forwarding is enabled per interface (`net.ipv4.conf.wgmesh-gw0.forwarding`, and for `wgmesh0`), which the kernel applies to packets received on that interface [T]: the laptop does not become a general router. Spokes are IPv4-only in v1, because IPv6 forwarding is a global switch (S6). The forward chain passes only traffic between the two interfaces that the spoke's tags allow. Other nodes add the spoke's address to the gateway's AllowedIPs solely because the signed entry names `via`, and filter by the spoke's source address.

**What a spoke cannot do.** Direct paths, relays, key rotation, policy or peer updates, chain verification, PSK renewal. Mesh names need a `DNS =` line, which routes all its queries through the gateway: off by default. Any change means a new QR code [R2].

**Security cost.**

- Traffic is decrypted and re-encrypted on the gateway: not end to end.
- The gateway can impersonate its spokes; its AllowedIPs stop it impersonating anyone else.
- No hardware binding, a private key that crossed a screen, a static key bounded only by the signed `expires`.
- The static PSK resists a later quantum attacker only if the QR code stayed private.

**What survives.** The coordinator still cannot add a spoke: gateways accept spokes only from the signed chain, and the PSK never leaves the gateway. The exception is one audit-log line with an expiry.

## 10. iOS client

**Architecture.**

- `WgmeshApp` (UIKit, no macros): QR scanning, enrolment, signing screens, audit log, `NETunnelProviderManager` setup. Holds the admin key; links the Rust core for verification and diffs.
- `WgmeshTunnel.appex` (`NEPacketTunnelProvider`): the Rust engine with GotaTun, path manager, control client, chain verifier, filter and DNS responder.
- Shared: an app-group container for the chain cache, and the app group as keychain access group [R5] for DIK, MK and WK. Apple documents less restrictive protection than "when unlocked" for Secure Enclave keys of background apps [T]. (S3)

**Memory budget.** The limit is 50 MiB, measured, not documented [R5]; the target is 25 MiB after an hour with five peers. Means: system allocator, as Firezone chose [R5]; one current-thread runtime; queues bounded at 256 packets; a 1 MiB buffer pool; no TLS, QUIC, SQLite or resolver library.

**Rust-to-Swift boundary.** A hand-written C ABI of about ten functions with a `cbindgen` 0.29.4 header, not UniFFI: the smallest surface to audit and no generated Swift under Swift 6 concurrency checking. Functions: `wgm_start(cfg, tun_fd, callbacks)`, `wgm_stop`, `wgm_network_changed`, `wgm_sleep`, `wgm_wake`, `wgm_app_message`, `wgm_status`. Callbacks: `apply_settings(json)`, and `sign(key_ref, digest, out_sig)`, which Swift implements with `SecKeyCreateSignature`.

**Lifecycle.** `startTunnel` finds the utun descriptor as WireGuardKit does [R5] (`packetFlow` as fallback) and calls `wgm_start`. Rust reports addresses, routes, DNS match domain and MTU; Swift applies them with `setTunnelNetworkSettings`. `NWPathMonitor`, `sleep` and `wake` map to the calls above; `handleAppMessage` carries status and signed entries. An on-demand rule keeps the tunnel up.

**Build and sign on this Linux machine.**

1. **Patch xtool.** In `Sources/XKit/Model/Entitlements/EntitlementTypes.swift` re-enable `NetworkExtensionEntitlement.self` and change its `rawValue` from `Bool` to `[String]`, encoded as a single value like `AppGroupEntitlement`. Upstream has both defects; the capability mapping `.networkExtensions` already exists [T]. Keep it beside the notification patch. A paid individual membership may use the capability [R5]. (S1)
2. **Build Rust.** `rustup target add aarch64-apple-ios` (tier 2 [T]); `cargo build -p wgmesh-ffi --release --target aarch64-apple-ios` yields `libwgmesh_ffi.a`, which needs no Apple linker. `ring` contains C and assembly, so `CC_aarch64_apple_ios` and `AR_aarch64_apple_ios` point at the Swift toolchain's clang and llvm-ar, with `-target arm64-apple-ios17.0 -isysroot <xtool's iPhoneOS SDK>`. (S2)
3. **Link.** SwiftPM target `CWgmesh` holds header and module map; `WgmeshApp` and `WgmeshTunnel` add `linkerSettings`: `.unsafeFlags(["-L", "rust-out"])`, `.linkedLibrary("wgmesh_ffi")` and whatever `cargo rustc -- --print native-static-libs` reports. (S2)
4. **Describe.** `xtool.yml`: `product: WgmeshApp`, `entitlementsPath`, `extensions: [{product: WgmeshTunnel, infoPath, entitlementsPath}]` [T]. The extension's Info.plist sets `NSExtensionPointIdentifier = com.apple.networkextension.packet-tunnel`; both entitlement files carry `packet-tunnel-provider` and the app group. The existing wrapper script runs cargo and cbindgen before `xtool dev`.

## 11. Linux agent

**Daemon model and privileges.** `wgmeshd.service` is a system unit (a user unit cannot hold `CAP_NET_ADMIN`): `Type=notify`, `User=wgmesh`, `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE` with the same bounding set, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX`, `StateDirectory=wgmesh` (0700). `CAP_NET_RAW` is dropped once the raw sockets are locked. The daemon never loads admin keys. `wgmesh-coord.service` is a second unit: `DynamicUser=yes`, no capabilities, its own state directory.

**Routing.** Interfaces and routes through rtnetlink; routes carry a private protocol number, so the agent removes only its own. No fwmark rules until exit nodes exist.

**Firewall coexistence with ufw.** A drop in any base chain is final and an accept is not [R5], so the agent's table can restrict but not open what ufw drops. The agent never edits ufw; `wgmesh doctor` prints, or with `--fix` and confirmation applies:

```
ufw allow 51820:51822/udp
ufw allow 8443/tcp
ufw allow in on wgmesh0
ufw allow in on wgmesh-gw0
ufw route allow in on wgmesh-gw0 out on wgmesh0
ufw route allow in on wgmesh0 out on wgmesh-gw0
```

Fine-grained filtering stays in `inet wgmesh`, replaced atomically in one `nft -f` transaction through the `nftables` 0.6.3 crate (no GPL code linked; needs the `nft` binary [R5]). The ruleset is never flushed. (S6)

**DNS.** Section 7: only a routing domain is added; `RevertLink` runs on stop [R5].

**CLI.** Unix socket `/run/wgmesh/wgmeshd.sock`, authorised by `SO_PEERCRED` (root or group `wgmesh`). `wgmesh status`, `ping`, `log`, `doctor`, `join`, `leave`; `wgmesh admin init`, `invite`, `approve`, `revoke`, `spoke add`, `policy edit`, `add-admin`, `retire`, `recover`, `coordinator set`. `wgmesh log` prints the chain as the audit trail: who signed what, when.

## 12. Security analysis

| Adversary | Gets | Does not get |
|---|---|---|
| Network attacker | Timing, sizes, addresses; can block | Plaintext; membership changes; an interceptable control channel (no TLS or DNS trust to subvert) |
| Malicious peer | What policy allows; roster and policy text; relay capacity within its bucket | Other pairs' traffic; flows the destination filter denies; authority |
| Stolen device | Membership until revoked. Linux without TPM: copies of all its keys. With a hardware DIK: WK and MK copies that die at `not_after` | Admin power on iOS without the owner's face; anything after revocation |
| Compromised relay | Who talks to whom and how much; can drop | Plaintext; injection; admission of devices |
| Compromised coordinator | Roster, public keys, policy text, presence, TCP source addresses, who signals whom. Can refuse service, withhold entries from cut-off nodes for at most `fresh_ttl`, serve an old node record until `not_after` | Adding a device or spoke; changing policy, names, routes, relays or its own identity; reading traffic; learning UDP endpoints or PSKs; disabling the post-quantum mode |

A stolen admin key gets everything except secrecy: each entry shows in every device's log, and RK can evict the key. Denial of service is out of scope, as for Tailnet Lock [R4].

## 13. Rust implementation

Workspace: `wgmesh-chain` (envelopes, chain rules, freshness), `wgmesh-policy` (compile, tests, diff), `wgmesh-crypto` (Signer, Noise, pairwise keys, PSK), `wgmesh-proto` (messages, prost derive), `wgmesh-conn` (sans-IO path manager, relay), `wgmesh-dataplane` (`WgBackend`: kernel, gotatun), `wgmesh-linux` (rtnetlink, nft, resolved, raw socket, TPM), `wgmesh-ffi` (engine, C ABI, staticlib); binaries `wgmeshd`, `wgmesh`, `wgmesh-coord`.

```rust
pub trait Signer: Send + Sync {             // Secure Enclave, TPM, sealed file
    fn sign(&self, domain: Domain, payload: &[u8]) -> Result<[u8; 64], SignError>;
}

impl ChainState {
    pub fn from_checkpoint(pinned: Head, cp: &Envelope) -> Result<Self, ChainError>;
    pub fn apply(&mut self, e: &Envelope) -> Result<Applied, ChainError>;
}
pub fn compile(state: &ChainState, records: &Records, me: DeviceId) -> NodeView;

pub trait WgBackend: Send {
    fn caps(&self) -> BackendCaps;          // oob_on_wg_port, mirror, events
    async fn apply(&mut self, peers: &[PeerCfg]) -> Result<()>;
    async fn set_endpoint(&mut self, peer: WgPub, ep: PathEndpoint) -> Result<()>;
    async fn set_psk(&mut self, peer: WgPub, psk: Option<Psk>) -> Result<()>;
    async fn stats(&mut self) -> Result<Vec<PeerStats>>;
    async fn force_handshake(&mut self, peer: WgPub) -> Result<()>;
    fn oob(&self) -> Option<Arc<dyn OobSocket>>;
}

impl PathManager {
    pub fn handle(&mut self, now: Instant, input: Input) -> Vec<Output>;
    pub fn poll_timeout(&self) -> Option<Instant>;
}
```

| Crate | Version | Licence | Purpose | Risk |
|---|---|---|---|---|
| `tokio`, `prost` | 1.54.1, 0.14.6 | MIT; Apache-2.0 | Runtime; message encoding | Low |
| `snow` | 0.10.0 | Apache-2.0 OR MIT | Noise IK | No formal audit; last release 2025-07 [R4] |
| `p256`, `ecdsa` | 0.14.0, 0.17.0 | Apache-2.0 OR MIT | Chain signatures | Audit status not checked |
| `sha2`, `hkdf`, `chacha20poly1305`, `x25519-dalek` | 0.11.2, 0.13.0, 0.11.0, 3.0.0 | MIT OR Apache-2.0; `x25519-dalek` BSD-3-Clause | Hash, KDF, pairwise boxes | `snow` pulls older lines of these [T] |
| `rusqlite` | 0.43.0 | MIT | Coordinator store only | Bundled C SQLite |
| `netlink-packet-wireguard`, `rtnetlink` | 0.5.1, 0.24.0 | MIT | Kernel WireGuard, links, routes | Breaking 1.0 ahead [R2] |
| `nftables` | 0.6.3 | MIT OR Apache-2.0 | Filter table | Spawns `nft`; last release 2025-08 [R5] |
| `zbus`, `hickory-proto` | 6.5.0, 0.26.4 | MIT; MIT OR Apache-2.0 | systemd-resolved; DNS wire format | hickory pre-1.0 churn [R5] |
| `gotatun`, `ring` | 0.10.3, 0.17.14 | MPL-2.0; Apache-2.0 AND ISC | Userspace WireGuard and its AEAD backend | Audit predates code; days old on iOS [R5]; iOS cross-compile untested (S2) |
| `libcrux-ml-kem`, `tss-esapi` | 0.0.12, 7.7.0 | Apache-2.0 | ML-KEM-768 (M5); TPM DIK (opt-in) | 0.0.x API; links C tpm2-tss [R4] |
| `argon2`, `qrcode`, `clap`, `governor` | 0.6.0, 0.15.0, 4.6.10, 0.10.4 | MIT OR Apache-2.0; `governor` MIT | Key file, QR, CLI, rate limits | Low |
| `cbindgen`, `patchbay`, `cargo-deny` | 0.29.4, 0.8.0, 0.22.1 | `cbindgen` MPL-2.0; others MIT OR Apache-2.0 | Header, NAT lab, licence gate | `patchbay` is young [R5] |

MPL-2.0 is accepted for unmodified `gotatun` and build tools only; `cargo-deny` enforces the list.

**Threading and async.** The chain, policy and path-manager crates are sans-IO with time as an input, hence testable by `proptest` 1.12.0 and fuzzing [R5]. Agent: one current-thread tokio runtime plus a blocking thread for `nft`. Coordinator: multi-thread runtime, a task per connection. iOS: one engine thread, bounded channels.

## 14. Roadmap

| Milestone | Content | Exit criteria |
|---|---|---|
| **M1 Signed star** (4 weeks) | `wgmesh admin init` (admin key, recovery words, genesis); chain with `DeviceAdd`, `SpokeAdd`, `DeviceRemove`, allow-all policy; invite join; `wgmesh-coord` over Noise IK; kernel backend, static endpoints; `wgmesh-gw0`, spoke QR; nft table; `doctor` | The iPhone on cellular, with the stock app, pings the home machine and a second Linux member (a network namespace until the host exists) through the UDP 51820 forward. A device edited into the coordinator database is rejected and logged by both agents. `revoke` cuts the spoke within 5 s. The home machine reboots with the coordinator stopped and the mesh returns from cache. ufw stays enabled |
| **M2 Mesh between agents** (4 weeks) | Signals, discovery, raw socket + BPF, path manager, relay, freshness, chain gossip, port rules, DNS | `patchbay` matrix: easy NAT pairs go direct, hard pairs relay; a withheld `DeviceRemove` arrives by gossip within 60 s; a stale node fails closed |
| **M3 iOS member** (5 weeks) | Spikes S1 to S4 first; GotaTun backend, FFI, extension, QR enrolment, DIK in Secure Enclave | The iPhone as a member reaches both Linux nodes end to end on Wi-Fi and cellular; 25 MiB after an hour; survives a handover |
| **M4 iPhone as signer** (3 weeks) | Admin key with biometry; approve, revoke and policy screens; `retire`; recovery | Recovery drill passes with the phone switched off; no admin key left on the home machine |
| **M5 Hardening** | ML-KEM PSK, TPM option, key rotation, TCP relay, port mapping, fuzzing, external review of chain and token formats | `pq = required` works between all agents |
| **M6 Hosted coordinator** | Tenant-sharded SQLite, accounts separate from authority, transparency log of chain heads [R4], VPS relays each tenant signs in, organization Apple account | Two tenants on one coordinator; the operator cannot join either |

Spikes, two days each:

- **S1** Patched xtool installs a packet-tunnel extension on this team; profile lifetime, device limits (unverified [R5]).
- **S2** A static library containing `ring` cross-compiles for `aarch64-apple-ios` on Linux and links under xtool.
- **S3** The extension signs in the background with a Secure Enclave key shared through the app group (fallback: software DIK).
- **S4** GotaTun takes virtual per-peer endpoints and live PSK changes (unverified [R2]).
- **S5** Locked raw socket on the kernel's WireGuard port, capability dropped, ufw active.
- **S6** ufw beside `inet wgmesh`; forwarding switches for the spoke path; `nft` present.
- **S7** The stock app imports `PresharedKey` and `MTU` by QR and re-resolves a DNS endpoint (unverified [R2]); the home address is not CGNAT.
- **S8** Extension memory and idle battery drain on the real phone.

## 15. Weaknesses, stated honestly

- **Until M4 the thesis is a data model, not a deployment property.** In M1 the home machine is coordinator, admin, gateway, relay and witness; root there owns the network, as in the plain star.
- **The owner can lock themselves out.** Losing every admin key and the paper means a new network. A wrong signed policy is enforced faithfully.
- **Fail-closed freshness trades availability for revocation.** A node cut off for 72 hours drops its tunnels although nothing is wrong.
- **Client-side compilation shows roster and policy to every member** and makes policy semantics a wire contract. Large tenants will need per-node signed views.
- **Much is new and unreviewed**: chain rules, token, invite redemption, policy signing (no prior art [R4]), the PSK exchange; `snow` has no audit. Until the M5 review, "security-first" describes architecture, not assurance.
- **Two backends, four forwarded ports and a raw socket** are more moving parts than a userspace-only design with one socket; the spoke remains a real hole, bounded and logged.
- **Connectivity is the least developed part**: no TCP 443 relay until M5, no hard-NAT techniques, one relay on a residential uplink behind a dynamic address.
- **Enterprise convenience is absent by design**: single sign-on can gate who may ask to join, not replace a signature from a customer-held key.

What I would take from other approaches: a DERP-style TCP 443 relay that doubles as signalling, as early as M2 if the user's networks block UDP; a single userspace engine with one socket if S5 or kernel polling proves fragile; the interim star scripts, used today, since M1 reproduces their layout.
