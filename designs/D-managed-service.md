# Proposal D: control plane as a product (self-hosted first, managed service later)

Date: 2026-11-26. R01 to R05 are the research files. **[U]** marks a claim resting on memory, inference or an untested local step, with the spike that settles it. Crate versions are in section 13; those absent from the research were read from crates.io today.

## 1. Thesis and distinguishing decisions

WireGuard is a commodity; "managed" is the coordinator: enrolment, network map, policy, relays, upgrades, diagnostics. This proposal designs the coordinator as it must look when it hosts other people's networks, runs that same binary with one tenant on the home laptop, and borrows the simplest working data plane (kernel WireGuard) until the control plane is proven. The honest price: real hole punching arrives last.

1. **A tenant is one SQLite file, one actor, one control key and one authority chain.** Moving to the managed service is export, import and one signer-signed redirect: no rewrite, no re-enrolment.
2. **The operator is not trusted with membership.** Device certificates are signed by owner-held signer devices from schema version 1; policy revisions are signed. A hosted operator can deny service and (detectably) widen policy, but cannot add a device.
3. **Control plane first, data plane borrowed.** M1 ships the coordinator, the policy pipeline (tests, reachability diff, plan and apply) and an incremental map engine over kernel WireGuard driven by netlink, with the stock iOS app as a managed "spoke" object. The userspace engine comes with the iOS app (M3), blind relays in M4, NAT traversal in M5. In the user's topology forwarded ports already give direct paths.

## 2. Architecture

- **Coordinator** `wgmesh-coord`: directory, tenant actors, enrolment, IPAM, policy compiler, map engine, admin API, relay registry; optional embedded relay and STUN responder.
- **Agent** `wgmeshd` with CLI `wgmesh`: control client, WireGuard backend, routes, nftables, DNS; optional roles `gateway` (terminates spokes) and `signer`.
- **Relay** `wgmesh-relay`: blind forwarder addressed by node key.
- **iOS**: app plus `WGMeshTunnel.appex`, a Swift shell around the Rust engine.
- **Spoke**: the stock WireGuard app as a static peer of one gateway.

```
  iPhone, stock app ---WG----------+          (M4+) VPS: wgmesh-relay
  iPhone, wgmesh app --WG + Noise--+
  Home router: forwards UDP 51820, TCP 8443
 +---------------------------------v------------------------------+
 | Laptop (always on)                                             |
 |  wgmesh-coord: one tenant, SQLite, admin socket, relay + STUN  |
 |  wgmeshd: kernel backend, gateway + signer; wgmesh0 UDP 51820, |
 |           nft table `inet wgmesh`, DNS :53                     |
 +----------^-------------------------------^---------------------+
            | WireGuard over the LAN        | Noise/WebSocket control
 +----------v-------------------------------+---------------------+
 | Linux host 2: wgmeshd (kernel backend)                         |
 +----------------------------------------------------------------+
```

Trust boundaries: (1) device to coordinator: Noise IK to a pinned key; the coordinator is trusted for availability, addressing and policy compilation, not membership. (2) Device to relay: ciphertext and metadata only. (3) Signer devices and a paper recovery key root membership. (4) A gateway sees its spokes' plaintext. (5) Admin API: unix-socket peer credentials, a device key, or a console session.

## 3. Identity, keys and enrolment

**Keys.** Private halves live in `/var/lib/wgmesh/keys/` on Linux (0700/0600) and in the iOS Keychain (app-group access group, this-device-only).

- *Device key* (Ed25519): identity; signs `NodeBinding`; a signer if the authority chain lists it. *Control key* (X25519): Noise static towards the coordinator.
- *Node key* (X25519): WireGuard, relay address and authentication. *Disco key* (X25519): path probes, persisted so cached maps stay usable.
- *Recovery signer* (Ed25519): paper only. *Spoke key* (X25519): generated in the admin CLI, shown once, never stored.
- *Tenant control key* (X25519): in the tenant database, wrapped by a shard key file; pinned in join tokens. *Fleet ticket key* (Ed25519): signs relay tickets.

**Signed objects.** `Signed{type, payload, signer_pub, sig}` over `"wgmesh-sig-v1" || type || payload`; payload bytes are forwarded verbatim and never re-encoded, so no canonical encoding is needed.

- `AuthorityUpdate{seq, prev_hash, op}`, with `op` one of `Genesis{tenant_id, signers[], recovery_pub}`, `AddSigner`, `RemoveSigner`, `Revoke{device_pub}`, `SetControlPlan{urls[], control_pub}`, `Checkpoint`: a BLAKE2s chain that every client compacts identically (24 updates and 14 days behind a checkpoint; Tailscale's rule, R04).
- `DeviceCert{tenant_id, device_pub, kind, owner, tags[], not_after}`, by a signer; 180 days, renewed by any online signer agent.
- `Delegation{ephemeral_pub, kind, tags[], not_after, max_uses}`, by a signer; its ephemeral private key rides in a join token and signs one `DeviceCert`.
- `NodeBinding{device_pub, node_pub, control_pub, disco_pub, epoch}`, by the device key: rotation needs no human.
- `SpokeCert{node_pub, gateway_device_pub, addrs[], not_after}` and `PolicyRev{n, prev_hash, source_hash}`, by a signer.

Peers verify authority head, `DeviceCert`, `NodeBinding`. Tenant setting `authority = warn | enforce`: one-signer genesis in `warn` at M1, `enforce` at M4.

**Join token** (QR payload): `wgmesh://join/v1?u=<url>&t=<tenant>&ck=<control_pub>&ah=<genesis_hash>&s=<256-bit secret>[&d=<delegation, ephemeral key>]`. The server stores `SHA-256(s)` with prefix `wgm-join-`; single use, 15 minutes.

**Headless Linux, device-authorization flow** (RFC 8628 shape):
1. `sudo wgmesh join https://coord.example/t/home`: the agent generates keys, reads the tenant control key from `/.well-known/wgmesh/t/home` over TLS (trust on first use) and opens the Noise channel.
2. `EnrolBegin{device_pub, node_binding, hostinfo}` returns `EnrolPending{user_code, verification_uri, expires_in: 600, interval: 5}`; the terminal prints the URI, its QR code and a four-word fingerprint of `(control_pub, device_pub)`.
3. On a signer device: `wgmesh admin approve <user_code>`, or scan the QR in the iOS app. The approver compares the four words (closing the first-use gap) and signs the `DeviceCert`. At most 64 pending per tenant, then 503 with `Retry-After`.
4. `EnrolPoll` returns `EnrolComplete{device_cert, authority_chain, node_id, addrs}`; control key and genesis hash are pinned in `/var/lib/wgmesh/state.json`.

A token pins step 1; with a `Delegation` inside, steps 2 and 3 disappear.

**iPhone, own app:** scan the token QR; keys go to the Keychain; `EnrolWithToken`; the app saves an `NETunnelProviderManager`. **Stock app:** section 9. **Bootstrap:** `wgmesh-coord init` prints a one-time token; the first device joining writes `Genesis` with itself as signer and prints the recovery words.

**Console accounts** (web UI and hosted service only): passkeys (`webauthn-rs`) plus Argon2id-hashed recovery codes; no passwords. WebAuthn needs a hostname and TLS, so at home the console is reached at `https://localhost` over an SSH forward. OIDC per tenant (`openidconnect`): authorization code with PKCE, `allowed_domains`, `allowed_groups`; group claims become `group:` selectors. A login authorises API calls and never replaces a signer signature.

**Revocation:** a signer signs `Revoke`; the coordinator sends `PeerRemove` to every peer that saw the device (under 2 s online) and kicks it from relays; gateways drop revoked spokes. Partitioned peers are bounded by cached-map age (7 days) and `DeviceCert.not_after`.

## 4. Control plane

**Responsibilities:** registry, IPAM, enrolment, authority-chain storage, policy compilation, map computation and fan-out, route approval, DNS records, relay registry and tickets, audit, admin API. It forwards no user traffic unless the embedded relay is on.

**Transport and handshake.** `wss://host/t/{tenant}/control`; plain `ws://` is acceptable self-hosted, since Noise authenticates and encrypts. The tenant id in the path selects the responder key. First binary frame: message 1 of `Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue `"wgmesh-control/1" || tenant_id`, initiator static = control key, responder static = pinned tenant control key, payload `Hello`. Unknown initiators get an enrolment-only session. Each transport message carries one protobuf `Envelope`. Keep-alive 60 s; reconnect back-off 1 to 60 s with jitter.

**Messages.** Client: `Hello{cap, device_pub, node_binding, resume{handle, seq}, hostinfo}`, `EndpointUpdate{candidates[]}`, `RouteAdvertise{prefixes[]}`, `MapAck{seq}`, `Signal{to, bytes}`, `PathReport`, the `Enrol*` messages, `AuthoritySubmit`, `AdminRpc{method, body}`. Server: `HelloAck{server_time, session_handle, min_cap, observed_addr}`, `MapSnapshot`, `MapDelta{base_seq, seq, ops[]}`, `Signal`, `Notice{code, retry_after_s, text}`, `AdminReply`.

**Network map.** `MapSnapshot{seq, tenant_gen, self, peers[], policy_rev, filter[], dns, relay_map, authority_updates[], control_plan, server_time, max_age_s}`; `Peer{node_id, device_cert, node_binding, addrs, allowed_ips[], endpoints[], home_relay, online, cap, kind, via_gateway}`. Delta ops: `PeerUpsert`, `PeerRemove`, `PeerPatch{endpoints?, home_relay?, online?, binding?}`, `FilterReplace`, `DnsReplace`, `RelayMapReplace`, `SelfPatch`, `AuthorityAppend`. Versioning: `seq` counts per session, `tenant_gen` is the tenant's commit counter, and a client resumes with `resume{handle, seq}`.

**Computation without recomputing the world** (Headscale's documented failure, R04):

1. Every node has a *class*: (owner, sorted tags, kind, groups). Policy compiles to a matrix `allow[src_class][dst_class] -> PortSet`; A sees B iff `allow[A][B]` or `allow[B][A]` is non-empty.
2. Each mutation commits to SQLite, then yields a change:

| Change | Policy work | Recipients |
|---|---|---|
| endpoint, online state, home relay of X | none; one `PeerPatch` encoded once | sessions in classes visible to X |
| node added, removed, retagged | class lookup; a new class adds one row and column | visible classes and X |
| policy applied | recompile matrix; diff per class pair | nodes whose row or column changed |
| DNS, relay map | none | all sessions, one shared encoding |

3. Fan-out is latest-wins. The tenant actor publishes each node's target `Arc<NodeView>` into a `tokio::sync::watch` slot; the session task wakes, debounces 100 ms, diffs its last acknowledged view against the target and sends one delta. Slow clients skip intermediate states; there is no queue. Endpoint flaps are damped to one patch per source node per 2 s. Views are kept 10 minutes after disconnect for resume; otherwise a snapshot is sent.
4. `full_recompute()` stays as the oracle: `proptest` asserts incremental equals full after random mutation sequences; production samples one change in a thousand.

**Offline cache.** The last verified snapshot is kept at `/var/lib/wgmesh/map.bin` (iOS: app-group container) with `received_at` and `max_age_s` (tenant setting, default 7 days). An agent starting without the coordinator loads it if fresh and the chain verifies; past the limit it removes peers and reports `stale`.

**Tenancy and storage.** `Account`, `Tenant`, `Membership{role: owner|admin|member|auditor}`. Isolation per tenant: database file, actor with bounded inbox, control key, authority chain, `governor` rate limits, quotas (devices, enrolments per hour, relay bytes), tenant-bound relay tickets.

- `directory.sqlite`: accounts, credentials, tenants (shard, `min_cap`, quotas), memberships, relays.
- `tenants/<id>.sqlite`: nodes, signed objects, policy revisions, IPAM, routes, DNS, token digests, hash-chained audit events.
- `rusqlite` with bundled SQLite: WAL, `synchronous=FULL`, `BEGIN IMMEDIATE`. Numbered SQL migrations, `VACUUM INTO pre-migrate-<version>.sqlite` before each; CI upgrades fixture databases from every released schema.
- A shard is one coordinator process plus a volume; the directory maps tenant to shard and the edge redirects. Live migration: freeze the actor, `VACUUM INTO`, copy, flip the directory entry, send `Notice{reconnect}`; an unchanged view resumes with an empty delta.
- Self-hosted to hosted: `wgmesh-coord tenant export`; a signer signs `SetControlPlan{new urls, new control_pub}`; the old coordinator serves it; devices follow.

**Backup and restore.** `wgmesh-coord backup create` writes online `VACUUM INTO` copies and the wrapped keys into one passphrase-encrypted archive (Argon2id, ChaCha20-Poly1305). Hosted: Litestream 0.5.x per tenant file; it is asynchronous, so the last commits can be lost (R04). That is tolerable: endpoints are re-reported, and a device whose row is missing after `restore` presents its signer-signed `DeviceCert` and is re-admitted. Losing the tenant control key forces every device to re-pin, so it is in every backup.

**Admin interface.** HTTP and JSON under `/api/v1`, OpenAPI 3.1 from `utoipa`: tenants, devices, spokes, tokens, policy, routes, DNS, relays, audit, events (SSE). Authentication: (a) unix socket `/run/wgmesh-coord/admin.sock` with `SO_PEERCRED`; (b) scoped API tokens `wgm-api-…`, stored as SHA-256 digests; (c) console session; (d) `AdminRpc` from a device certified with `tag:admin`. Operations changing membership or policy return `SigningRequest{bytes, summary}`; the CLI signs inline on a signer. A web UI needs only this API, SSE, the WebAuthn endpoints and a QR rendering of signing requests. CLI: `wgmesh-coord init|serve|migrate|backup|restore|tenant|relay`; `wgmesh admin device|policy|spoke|token|relay`.

**Upgrades and version skew.** One integer `CAP` with a dated log in `wgmesh-proto/src/cap.rs`. The coordinator holds a global and a per-tenant `min_cap`; a client below it gets `Notice{upgrade_required}` and a self-only map and is flagged in the admin view, never a silent failure. Twelve months of capability versions are supported. `Peer.cap` gates features per peer; signed objects carry `min_reader_cap`; protobuf tolerates unknown fields. Upgrade order: coordinator, relays, agents.

**Observability.** Prometheus metrics: `sessions`, `fanout_lag_seconds`, `slot_overwrites_total`, `map_oracle_mismatch_total`, `policy_compile_seconds`, `relay_bytes{tier}`, and `direct_ratio` from `PathReport`. Tenant ids stay out of metric labels.

**User-run diagnostics.** `wgmesh netcheck`: UDP reachability, mapping variance against two STUN responders, UPnP/NAT-PMP/PCP presence, relay latencies, captive-portal probe, and `--inbound`, which asks a relay or peer to probe the claimed static endpoint. `wgmesh doctor`: forwarding sysctls, ufw rules, `nft` presence, resolved state, clock skew. `wgmesh bugreport`: a tar with version, redacted config, recent logs, path states, netcheck output, firewall and route dumps, and the map without keys.

**Coordinator down.** Still working: established tunnels and re-handshakes; roaming towards static endpoints; restarted agents (cached map, up to `max_age`); relays (tickets verify offline for 72 h, refreshed every 24 h); mesh DNS. Not working: enrolment, approval, revocation; policy, route, DNS and relay-map changes; endpoint updates between two roaming peers (until M5 signalling over relays).

## 5. Data plane

- **Linux, from M1:** kernel WireGuard through `netlink-packet-wireguard` and `rtnetlink`. No data-plane code to write, and right for the gateway role (R02). The agent detects `WGALLOWEDIP_F_REMOVE_ME` (present on kernel 7.2) and otherwise uses the dummy-peer move.
- **iOS, M3:** `gotatun` 0.10.3 `Device` with our `UdpTransportFactory` and an IP sink on the utun descriptor; it is in Mullvad's iOS app since 2026.7 (R05), and 0.10.3 is the minimum for the TAI64N fix beside kernel peers (R02).
- **Linux roaming nodes, M5:** the same engine on `tun-rs`, so probes share WireGuard's socket.

Rule: **a kernel-backend node must have a reachable endpoint** (forward, port mapping, public address or LAN) or it relays. Gateways satisfy this anyway, and the kernel path never needs raw sockets, BPF or `CAP_NET_RAW`; where the backend's `caps()` reports no out-of-band packets, WireGuard handshakes serve as probes.

Socket ownership: the kernel owns UDP 51820 on kernel nodes. On userspace nodes the engine owns one UDP socket per address family and gives GotaTun a stable virtual address per peer, mapped to the current path. **[U]** GotaTun's behaviour with virtual endpoints is unprototyped (R02); fallback: drive `gotatun::noise::Tunn` from our own loop (spike S4).

Gateway packet flow: spoke to `wgmesh0` (decrypt), forward hook of `inet wgmesh`, back out `wgmesh0` (encrypt to the mesh peer). MTU 1280 everywhere, configurable per tenant (R02); UDP-relay framing adds 8 bytes.

## 6. Connectivity

**Candidates** in `EndpointUpdate`: `Static{host, port}` (names re-resolved, R03), `PortMapped` (`portmapper`), `Local` (`netwatch`), `Reflexive` (`stun-types` on the data socket; userspace, M5), `Relay`.

**Probes.** `HandshakeProbe`: set the path, force a handshake, watch handshake age; used when either side lacks out-of-band packets. From M5 `DiscoProbe`: ping and pong boxed with disco keys, plus `CallMeMaybe{candidates[]}` over the relay connection, so endpoint exchange stops depending on the coordinator.

**Path state machine per peer.** WireGuard is the only liveness authority; probes promote or demote paths and never remove peers (R03).

- `Idle`, on outbound packet or peer signal: `Relayed` (gateway route before M4); probing starts.
- `Relayed`, probe succeeds: `Direct`.
- `Direct`, no proof of life for 6.5 s: `Unsure`; mirror to the relay, re-probe all candidates.
- `Unsure`, probe succeeds: `Direct`; 5 s without: `Relayed`.
- Any state, 45 s without traffic: `Idle`; no heartbeats, no keepalives.

Timers (Tailscale's field-tuned values, R03): heartbeat 3 s on the active path, trust 6.5 s, probe timeout 5 s, re-probe every 60 s while relayed or above 5 ms RTT, idle 45 s, candidate freshness 27 s, 10% RTT hysteresis. Kernel backend: poll every 5 s, 1 s while probing, one candidate per 5 s step.

**Relay fallback.** Before M4 the fallback is the gateway route (`via_gateway`): simple, but the gateway sees plaintext. From M4:

- *TCP tier.* WebSocket (TLS on 443 when hosted) carrying `Noise_IK`, prologue `"wgmesh-relay/1"`, initiator static = node key, responder = relay key from the relay map. Frames `type(1) len(3)`: `Auth{ticket}`, `Send{dst_node_pub, payload}`, `Recv{src_node_pub, payload}`, `PeerGone`, `Ping`, `Pong`, `Kick`. Senders use the destination's home relay (DERP's rule). It reuses the control transport (`iroh-relay` drags in QUIC, DERP needs a Go server, R03).
- *UDP tier (M5).* One port; `magic(4) pair_tag(4) payload`; pairs are allocated over the TCP tier and bound with a MAC keyed from that Noise session; 30 s unbound, 5 minutes steady.
- *Authentication.* `RelayTicket{tenant_id, node_pub, not_after, rate_bps}`, signed by the fleet ticket key, verified offline. A relay forwards only between tickets of one tenant and drops unknown keys at the handshake, before allocating state.
- *Kernel nodes* attach relayed peers through one loopback UDP socket per peer, the unprivileged variant (R02).

**Who runs relays; fleet management.** (a) Embedded in the coordinator. (b) `wgmesh-relay` on a VPS, registered by `wgmesh-coord relay add --region`, which issues its identity and the ticket verification key. (c) Later, tenant-private relays on agents holding a `relay` grant. Registry row: `{id, region, urls, noise_pub, udp_port, state: active|draining|down, cap, capacity}`. Relays report load every 10 s; three missed reports mean `down`. `relay drain` republishes the map, clients re-home, the relay closes after 10 minutes. Clients pick a home relay by latency and move only for a gain of 10 ms and one third (R03); on relay loss they reconnect to the next best without re-keying.

**Network change, sleep, wake.** Triggers: `netwatch` events on Linux, `NWPathMonitor` in Swift on iOS, or a clock jump over 10 s. Actions: rebind sockets, clear every trust window, refresh port mappings and STUN, send `EndpointUpdate`, resume control and relay sessions, re-probe only peers that were active.

**Mobile power budget.** No keepalive or heartbeat towards idle peers; sessions are lazy. One control ping and one relay ping per 60 s, aligned to one wake. While the device sleeps the extension's timers do not run **[U]** (R05, memory), so a sleeping phone is reachable only if inbound relay traffic wakes it; measure in M3.

## 7. Addressing, naming and routes

- IPv6: a per-tenant ULA `/48`, `fd` plus the first 40 bits of BLAKE2s(tenant_id); a node is a `/128`.
- IPv4: a per-tenant pool, default `100.64.0.0/10` (can collide with real CGNAT, R03). The personal deployment sets `10.8.0.0/24` with the gateway at `10.8.0.1`, so the interim star's plan and port forward carry over. Addresses are not reused for 30 days.
- Names: `<host>.<suffix>`, default `mesh.internal`. Linux: the agent answers on its mesh address, port 53 (`hickory-proto`), and registers `SetLinkDNS` plus a routing-only `SetLinkDomains` on `wgmesh0` through `zbus` (`RevertLink` on stop). iOS: an in-engine responder on a sentinel address with `NEDNSSettings.matchDomains`. Spokes: `DNS = <gateway mesh address>`; the gateway forwards other names with `hickory-resolver` to upstreams captured before any override.
- Routes: mesh prefixes only in v1. Subnet routes are advertised with `RouteAdvertise` and approved by an admin or `auto_approve`; one owner per prefix (cryptokey routing, R02). A spoke's addresses are added to its gateway's `allowed_ips` on every peer allowed to reach it. Exit nodes are deferred.

## 8. Access policy

**Model.** One TOML file: default deny, allow-only, stateful, directional. Selectors: `user:`, `group:`, `tag:`, `node:`, `kind:spoke|agent|gateway`, `cidr:`, `self` (same owner), `*`.

```toml
[[rule]]
src = ["kind:spoke"]
dst = ["tag:home"]
ports = ["tcp:22", "tcp:443", "icmp"]

[[test]]
src = "node:phone-test"
allow = ["node:home:tcp:22"]
deny = ["node:host2:tcp:22"]
```

**Compilation** is a pure function in `wgmesh-policy`: `compile(doc, inventory)` yields the class matrix, per-destination `FilterRule{src_prefixes[], proto, dst_ports[]}` and visibility sets.

**Pipeline.** `policy check` parses and runs `[[test]]` offline. `policy plan` compiles against the live inventory and prints the **reachability diff** per class pair with node counts (`+ kind:spoke -> tag:home tcp:22 (1 x 1)`), the number of nodes whose peer set changes, and warnings such as "this revision disconnects the device you are using". It returns `Plan{rev, inventory_gen, diff_hash}`; `policy apply --plan <hash>` fails if the inventory has since changed the diff. A failing test rejects the apply; a stored revision whose tests later fail (a node was deleted) only warns at boot. Revisions are immutable and signed; `rollback` applies an older one.

**Enforcement points.** (1) Visibility: a node receives only peers it may talk to. (2) Destination filter, the place a compromised source cannot bypass: nftables table `inet wgmesh` on kernel nodes, replaced atomically; an in-process stateful filter in `wgmesh-core` on userspace nodes. (3) Gateways filter both directions for spokes. (4) Relays admit by ticket. The two filter implementations are tested differentially from one rule set.

## 9. Stock WireGuard app as a spoke (R2)

`wgmesh admin spoke add phone-test --gateway home --qr [--ttl 90d]`:

1. The CLI generates the X25519 key pair and a 32-byte preshared key locally; the coordinator never sees the private key. The preshared key is sealed to the gateway's control key (Noise `N` pattern), so the coordinator stores ciphertext.
2. IPAM allocates a `/32` and a `/128`; a signer signs the `SpokeCert`.
3. The CLI renders the file and a terminal QR code (`qrcode`) for the app's "Create from QR code":

```
[Interface]
PrivateKey = <generated, shown once>
Address = 10.8.0.20/32, fdxx:xxxx:xxxx::14/128
DNS = 10.8.0.1
MTU = 1280
[Peer]
PublicKey = <gateway node key>
PresharedKey = <generated>
Endpoint = <gateway static endpoint>:51820
AllowedIPs = 10.8.0.0/24, fdxx:xxxx:xxxx::/48
PersistentKeepalive = 25
```

4. The gateway's next delta carries `Peer{kind: spoke}`. It installs the kernel peer with only the spoke's two addresses as AllowedIPs (no source spoofing) and per-spoke nft rules: `iifname wgmesh0 ip saddr <spoke>` jumps to a chain compiled from policy; the reverse direction is filtered too, because the spoke cannot filter; `ct state established,related accept`.
5. Forwarding: only `net.ipv4.conf.wgmesh0.forwarding=1` and the IPv6 equivalent, so the laptop does not become a general router. **[U]** That the per-interface flag suffices for same-interface forwarding is from memory; test in M1. Full-tunnel spokes (global forwarding, masquerade) are out of scope.

**A spoke cannot:** use direct paths (everything transits its gateway), relays or traversal; rotate keys or receive any update without re-import; learn of revocations; split DNS by suffix; follow a changed endpoint unless the app re-resolves the name **[U]** (app behaviour beyond the config format is untested, R02).

**Security cost:** the gateway reads the spoke's plaintext; the private key was created off-device and crossed a screen; the key is long-lived, bounded only by `SpokeCert.not_after`; filtering exists only at the gateway. If the home address is CGNAT **[U]**, R2 needs a VPS gateway (spike S1).

## 10. iOS client

**Shape.** App: UIKit-hosted SwiftUI with state in `ObservableObject` models (the State macro is unavailable in this toolchain); QR scanner, status, peers, signer approvals. Extension `WGMeshTunnel.appex`: an `NEPacketTunnelProvider`, extension point `com.apple.networkextension.packet-tunnel`. Both carry `com.apple.developer.networking.networkextension = ["packet-tunnel-provider"]`, the app group and the keychain access group.

**Rust boundary.** A hand-written C ABI (header from `cbindgen`), JSON across it: `wgm_start(cfg_json, tun_fd, callbacks)`, `wgm_stop`, `wgm_network_changed(path_json)`, `wgm_sleep`, `wgm_wake`, `wgm_status_json`, `wgm_enrol(token)`, `wgm_sign(request)`; callbacks `apply_os_config(json)` and `log`. UniFFI (R05) waits for a second mobile platform.

**Lifecycle.** `startTunnel` reads keys from the Keychain and the cached map from the app-group container, finds the utun descriptor with the WireGuardKit scan (undocumented; `packetFlow` is the fallback, R05) and calls `wgm_start`. The engine emits desired addresses, routes, DNS and MTU; Swift applies them with `setTunnelNetworkSettings`. `sleep`, `wake` (treated as a network change) and `NWPathMonitor` updates map to the functions above; `handleAppMessage` returns status JSON.

**Memory budget** against the 50 MiB limit measured by Apple DTS, undocumented (R02, R05): target 20 MiB steady, 30 MiB peak. Engine heap at most 8 MiB: 64 packet buffers of 2 KiB, a map capped by `hostinfo.max_peers = 500` (the coordinator trims for memory-limited clients), a 4,096-entry flow table. System allocator, two named threads with current-thread tokio runtimes, no QUIC, no compression, TLS only for hosted `wss://`. CI asserts the heap bound on a Linux build of the engine.

**Build and sign on this machine.**
1. Patch xtool like the existing local notification-entitlement patch: in `Sources/XKit/Model/Entitlements/EntitlementTypes.swift` re-enable `NetworkExtensionEntitlement.self` in the supported list and change its `rawValue` from `Bool` to `[String]`. Its mapping to the App ID capability `NETWORK_EXTENSIONS` already exists in `DeveloperServicesCapability.swift`, so xtool should then enable it on both App IDs and stop stripping it. **[U]** Spike S2: an empty packet-tunnel extension installs and `startTunnel` logs.
2. `rustup target add aarch64-apple-ios` (listed, not installed), then `cargo build -p wgmesh-ffi --release --target aarch64-apple-ios` gives `libwgmesh_ffi.a`. GotaTun's AEAD back ends (`aws-lc-rs` or `ring`) contain C and assembly, so `CC_aarch64_apple_ios` must point at the system `clang` with `--target=arm64-apple-ios -isysroot <SDK inside xtool's darwin.artifactbundle>`. **[U]** Spike S3.
3. SwiftPM: a C target `WGMeshFFI` holding the header and `module.modulemap`; app and extension targets depend on it with `linkerSettings: [.linkedLibrary("wgmesh_ffi"), .unsafeFlags(["-L", "rust/target/aarch64-apple-ios/release"])]`. The existing wrapper script runs cargo first; `xtool.yml` lists the extension under `extensions`. **[U]** Never tried here.

App Store listing needs an organization account (guideline 5.4, R05); development signing does not.

## 11. Linux agent

**Daemon.** System service `wgmeshd.service`: `Type=notify`, user `wgmesh`, `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE` (bounding set equal), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `StateDirectory=wgmesh` (0700), `RuntimeDirectory=wgmesh`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX`. Not root, no `CAP_NET_RAW`. **[U]** Writing the forwarding sysctl with only `CAP_NET_ADMIN` is from memory.

**Routing.** Interface `wgmesh0`; routes in table 51821 behind one rule `lookup 51821` at priority 5270; fwmark `0x6d73` on the WireGuard socket from day one, so an exit node later only adds the `not fwmark` and `suppress_prefixlength 0` rules (R05). NetworkManager is told to leave `wgmesh0` unmanaged; deleted rules are re-added on netlink events.

**Firewall and ufw.** The agent owns only `inet wgmesh` and never flushes anything else; rules go through the `nftables` crate, which spawns `nft` (present here; the local `iptables` is the nf_tables variant). Our base chains use priority -10, ahead of ufw; our drops are final, so mesh policy is ours. An accept is not final (R05), so ufw must not drop what we accept. The daemon never edits ufw. `sudo wgmesh doctor --fix` adds three commented rules: `ufw allow 51820/udp`, `ufw allow in on wgmesh0`, and on gateways `ufw route allow in on wgmesh0 out on wgmesh0`. The default forward policy stays DROP.

**CLI** over `/run/wgmesh/wgmeshd.sock` (root or group `wgmesh`, by `SO_PEERCRED`): `join`, `up`, `down`, `status [--json]`, `peers`, `ping <peer>` (shows the path), `netcheck`, `doctor`, `bugreport`, `logout`, `admin …`.

## 12. Security analysis

| Adversary | Gets | Does not get |
|---|---|---|
| Network attacker | endpoints, timing, tenant id on plain `ws://`; can block | content; the control channel (Noise IK to a pinned key; first use is closed by the four-word check) |
| Malicious peer | what policy allows; relay bandwidth within its ticket rate | other addresses (one `/32` and `/128` per key); peers it cannot see; ports the destination filter denies |
| Stolen device | its keys until revoked; if a signer, the power to add devices until `RemoveSigner` | anything after removal; with a single signer the paper key is the only remedy |
| Compromised relay | who talks to whom, volumes; can drop or delay | plaintext; injection; other tenants' traffic |
| Compromised coordinator or hosted operator | metadata; denial of service; stale maps up to `max_age`; relay tickets; **wider policy and altered DNS or routes among legitimate devices**, detectable through signed `PolicyRev` and `policy verify` (an admin device recompiles and compares) but not preventable | a new device or swapped node key (once `enforce` is on); spoke private and preshared keys; signer keys |
| Compromised gateway | plaintext of its spokes and of `via_gateway` fallback traffic | traffic between other agents |

Admin-signed policy has no prior art (R04); clients recompiling policy themselves (NetBird's direction) would turn detection into prevention at the cost of shipping policy data to every client.

## 13. Rust implementation

**Workspace.** `wgmesh-proto`, `wgmesh-crypto`, `wgmesh-policy` and `wgmesh-map` (pure), `wgmesh-store`, `wgmesh-relay`, `wgmesh-coord`, `wgmesh-core`, `wgmesh-backend-kernel`, `wgmesh-backend-gotatun`, `wgmesh-os-linux`, `wgmeshd`, `wgmesh`, `wgmesh-ffi`, `wgmesh-sim` (`turmoil` for the control plane, `patchbay` for NAT matrices).

```rust
pub trait WgBackend: Send {
    fn caps(&self) -> BackendCaps;                       // oob_packets, make_before_break
    fn set_peer(&mut self, p: &PeerCfg) -> Result<()>;   // key, psk, allowed_ips, keepalive
    fn set_path(&mut self, k: &NodeKey, p: Path) -> Result<()>;  // Direct(SocketAddr) | Relay(RelayId)
    fn force_handshake(&mut self, k: &NodeKey) -> Result<()>;
    fn poll(&mut self, now: Instant) -> Vec<PeerStat>;   // handshake_age, rx, tx, endpoint
    fn send_oob(&mut self, to: SocketAddr, pkt: &[u8]) -> Result<()>;  // Unsupported on kernel
}

pub enum Change { NodeUpsert(Node), NodeRemove(NodeId), Endpoints(NodeId, Vec<Candidate>),
                  Online(NodeId, bool), Policy(Compiled), Dns(DnsConfig), Relays(RelayMap) }
impl TenantState {
    pub fn apply(&mut self, c: Change) -> Dirty;         // which NodeViews changed
    pub fn full_recompute(&self) -> HashMap<NodeId, NodeView>;   // test oracle
}

pub fn compile(doc: &PolicyDoc, inv: &Inventory) -> Result<Compiled, Vec<Diagnostic>>;
pub fn reach_diff(old: &Compiled, new: &Compiled, inv: &Inventory) -> ReachDiff;

pub trait TenantStore: Send {
    fn commit(&mut self, m: &[Mutation], audit: AuditEvent) -> Result<u64>;  // returns tenant_gen
    fn backup_into(&self, path: &Path) -> Result<()>;                         // VACUUM INTO
}

impl<T: SignedType> Signed<T> { pub fn verify(&self, trust: &Authority) -> Result<T, TrustError>; }
```

| Crate and version | Licence | Purpose | Risk |
|---|---|---|---|
| `tokio` 1.54.1, `axum` 0.8.9, `tokio-tungstenite` 0.30.0 | MIT | runtime, HTTP, WebSocket, SSE | low |
| `rustls` 0.23.46, `rustls-acme` 0.15.4 | Apache-2.0/ISC/MIT | TLS (console, hosted) | C crypto back end when cross-compiling |
| `snow` 0.10.0 | Apache-2.0 OR MIT | Noise IK and N | unaudited, last release 2025-07 |
| `ed25519-dalek`, `x25519-dalek` 3.0.0; `blake2` 0.11.0, `sha2` 0.11.2, `argon2` 0.6.0, `chacha20poly1305` 0.11.0 | BSD-3-Clause; MIT OR Apache-2.0 | signatures, key agreement, hashes, backup encryption | low |
| `prost` 0.14.6, `rusqlite` 0.43.0 | Apache-2.0, MIT | wire schema, storage | SQLite blocks; own threads |
| `webauthn-rs` 0.6.2, `openidconnect` 4.1.0 | MPL-2.0, MIT | passkeys, OIDC | OIDC integration bugs, as Headscale reports (R04) **[U]** |
| `governor` 0.10.4, `utoipa` 6.0.0, `metrics` 0.24.6, `tracing` 0.1.44, `toml` 1.2.3, `clap` 4.6.10, `qrcode` 0.15.0 | MIT or MIT/Apache-2.0 | limits, OpenAPI, telemetry, policy file, CLI, QR | low |
| `netlink-packet-wireguard` 0.5.1, `rtnetlink` 0.24.0 | MIT | kernel backend, routes | 1.0 break pending (R02) |
| `nftables` 0.6.3 | MIT OR Apache-2.0 | filter | spawns `nft`; last release 2025-08 |
| `zbus` 6.5.0, `hickory-proto`, `hickory-resolver` 0.26.4 | MIT; MIT OR Apache-2.0 | resolved, DNS | hickory breaks on minors |
| `gotatun` 0.10.3 | MPL-2.0 | userspace WireGuard | audit predates 0.3.0; remote DoS fixes in 2026-10; days of iOS exposure |
| `tun-rs` 2.8.18; `portmapper`, `netwatch` 0.20.2; `stun-types` 2.0.5 | Apache-2.0; MIT OR Apache-2.0 | TUN, mappings, link changes, STUN | `netwatch` on iOS unverified |
| `cbindgen` 0.29.4, `proptest` 1.12.0, `turmoil` 0.7.2, `patchbay` 0.8.0 | MPL-2.0 (build tool); MIT or MIT/Apache-2.0 | header, tests | `patchbay` is young |

No GPL, LGPL or AGPL code; `cargo-deny` enforces the list.

**Threading and async.** Coordinator: multi-thread tokio; one actor task per loaded tenant owning `TenantState` (no locks; an LRU unloads idle tenants); SQLite on four dedicated threads; commit, then mutate memory, then publish views; one task per session reading a `watch` slot. Agent: one current-thread runtime on kernel nodes; on userspace nodes named threads `wgm-engine` and `wgm-control` with bounded channels (R05). Path manager, policy compiler and map engine are pure or sans-IO and take time as an input.

## 14. Roadmap

**M0, spikes (1 week).** S1: is the home address publicly reachable and stably named (WAN address against a STUN answer; inbound UDP from cellular)? S2: the xtool entitlement patch with an empty packet tunnel. S3: a Rust static library linked into an xtool SwiftPM package. S2 and S3 do not block M1.

**M1, managed star with mesh semantics (about 6 weeks, one developer, laptop and iPhone).** Coordinator with one tenant (bootstrap, tokens, one-signer genesis, IPAM, snapshot and delta over Noise/WebSocket, policy with tests, plan and apply, admin over the unix socket); Linux agent on the kernel backend with nft enforcement and `doctor`; spoke objects. Exit criteria:
1. `wgmesh-coord init`, then `wgmesh join` on the laptop; no `wg` command and no hand-edited file anywhere.
2. `wgmesh admin spoke add phone-test --gateway home --qr`; the stock iOS app on cellular scans it, pings `10.8.0.1` and opens SSH.
3. A second Linux node (the planned host, or a VM until it exists) joins by token; laptop and node talk directly over the LAN; the phone reaches the node through the gateway.
4. A policy revision denies the spoke port 22 on that node: `policy plan` prints the removal, `apply` enforces it within 2 s, the `[[test]]` passes.
5. With the coordinator stopped, tunnels keep working and a restarted agent comes up from its cache.
6. Revoking the spoke stops its traffic within 2 s.

**M2, operable (4 weeks).** Backup, restore, migrations; capability and `min_cap` enforcement; netcheck, bugreport, metrics, audit log; mesh DNS; device-authorization flow; static and port-mapped candidates with `HandshakeProbe`. Exit: restore onto another machine in under 10 minutes without re-enrolment; an agent below `min_cap` gets the upgrade notice.

**M3, iOS app as a mesh member (6 to 8 weeks).** Userspace engine on GotaTun (S4 first), in-process filter and DNS, C ABI, xtool build, QR enrolment, the phone as second signer; fallback is the gateway route. Exit: the app on cellular reaches both Linux nodes directly through forwarded or mapped ports; Wi-Fi to cellular recovers in 5 s; the extension stays under 30 MiB for 24 hours.

**M4, untrusted operator (5 weeks).** `authority = enforce`, signer add and remove, delegations, signed policy revisions and control plan; TCP relay, tickets, standalone `wgmesh-relay`. Exit: a node row injected into the database is rejected by every peer; two kernel nodes without endpoints talk through the relay.

**M5, traversal (6 weeks).** Userspace backend on Linux, STUN, disco with `CallMeMaybe` over relays, UDP relay tier, `patchbay` NAT matrix.

**M6, managed service (10+ weeks).** Directory, accounts, passkeys, OIDC, console, shards and live migration, relay fleet operations, quotas, Litestream. Exit: the personal tenant is imported into a two-shard deployment without re-enrolling a device; 1,000 simulated tenants of 20 nodes keep p99 `fanout_lag_seconds` under 0.5.

## 15. Weaknesses and what to take from other approaches

- **Weight versus need.** The user has a few devices; this builds tenancy seams, an authority chain and a policy pipeline before any hole punching. Until M5, "direct whenever possible" really means "direct whenever one side is reachable"; other pairs go through the gateway (plaintext there) or, from M4, a relay.
- **The iOS app arrives third.** M1 meets R1 only through the spoke; a data-plane-first plan would have a real iOS mesh member sooner.
- **Two backends and two filters** (kernel with nftables, userspace in-process) must agree; only differential tests keep them honest. One userspace engine everywhere (R02, R03, R05) is the cleaner end state.
- **Signed membership costs usability.** Every enrolment needs a signer; the console cannot approve alone; losing all signers and the paper key means rebuilding the tenant. Policy, DNS and routes stay coordinator-trusted, with detection only.
- **Own protocols throughout** (control, relay, later disco) on an unaudited Noise library, by one developer.
- **File-per-tenant SQLite** has no failover (a shard outage is a control outage for its tenants, though tunnels survive), needs a separate pipeline for cross-tenant queries, and is unproven with Litestream at tens of thousands of files.
- **The class-matrix engine** is more complex than recomputing everything, which would be fine for years at personal scale; only the oracle test justifies it.
- **Concentration at home.** Coordinator, gateway, relay and first signer sit on one Wi-Fi laptop behind a consumer router, and several steps (reachability, xtool, static-library linking, per-interface forwarding) are unverified.

From a data-plane-first proposal I would take the single-socket sans-IO engine and deterministic simulation. From a minimal personal-scale proposal, the discipline to skip passkeys, OIDC and sharding until a second tenant exists. From a Tailscale-compatible proposal, Headscale with the official apps as an immediate stopgap for a real iOS mesh member while M1 to M3 are built.
