# Connectivity: endpoint discovery, NAT traversal, relays

Research date: 2026-11-26. Assumed starting point: self-hosted, a handful of devices behind consumer NAT or CGNAT, one always-on Linux box at home, optionally a cheap VPS; multi-tenant later.

Tags: `[verified: URL]` = primary source fetched today; `[memory]` = training knowledge, not re-checked; `[analysis]` = my reasoning; `[unverified]` = the fact-check on 2026-11-26 could not confirm it (see the log at the end). URL prefixes used in tags:

- `TS/` = https://raw.githubusercontent.com/tailscale/tailscale/main/
- `NB/` = https://raw.githubusercontent.com/netbirdio/netbird/main/
- `FZ/` = https://raw.githubusercontent.com/firezone/firezone/main/rust/
- `IROH/` = https://raw.githubusercontent.com/n0-computer/iroh/main/
- `CR/` = https://crates.io/api/v1/crates/
- `RFC/` = https://www.rfc-editor.org/rfc/

## 1. NAT behaviour that matters

RFC 4787 separates **mapping** (which external ip:port a socket gets) from **filtering** (which inbound packets pass). It requires endpoint-independent mapping (REQ-1), a UDP mapping timer of at least 2 minutes (REQ-5), recommends endpoint-independent or address-dependent filtering (REQ-8) and requires hairpinning (REQ-9) [verified: RFC/rfc4787.txt]. Real devices break these: missing hairpin and endpoint-dependent ("hard") mapping are documented [verified: https://tailscale.com/blog/how-nat-traversal-works]; how common each violation is today is [unverified]. Tailscale's code assumes "UDP NAT mappings typically expire at 30 seconds" [verified: TS/wgengine/magicsock/magicsock.go].

| Pair (EIM = endpoint-independent mapping, EDM = endpoint-dependent, "hard"/symmetric) | STUN + simultaneous send |
|---|---|
| EIM ↔ EIM, any filtering | Direct |
| EDM ↔ EIM whose filtering is not port-dependent, or which has a port forward, port mapping or public address | Direct: the EIM side learns the real source port from the first inbound probe (peer-reflexive) |
| EDM ↔ EIM with address-and-port-dependent filtering (the usual home router) | Fails without birthday probing or port prediction |
| EDM ↔ EDM | Relay |

[analysis, consistent with verified: https://tailscale.com/blog/how-nat-traversal-works]

- **Hairpinning.** Needed when two peers sit behind the same NAT and only know reflexive addresses; decisive behind a shared CGNAT, where STUN reports the outer mapping only [verified: https://tailscale.com/blog/how-nat-traversal-works]. Ford et al. measured UDP hairpin support on 24% of NATs [verified: https://bford.info/pub/net/p2pnat/].
- **CGNAT (100.64.0.0/10, RFC 6598).** RFC 6888 requires a CGN to meet RFC 4787, to limit ports per subscriber (REQ-4) and to offer PCP (REQ-9) [verified: RFC/rfc6888.txt, RFC/rfc6598.txt]. In practice carriers show short timeouts and symmetric mapping; Tailscale expects two phones on different cellular networks to end up relayed [verified: https://tailscale.com/blog/nat-traversal-improvements-pt-1].
- **Double NAT.** Port-mapping protocols only reach the nearest NAT [verified: https://tailscale.com/blog/how-nat-traversal-works].
- **IPv6.** No mapping problem, but RFC 6092 home gateways filter statefully (REC-11, REC-14) [verified: RFC/rfc6092.txt], so simultaneous send is still required. IPv6-only mobile networks reach IPv4 peers through NAT64 [verified: https://tailscale.com/blog/how-nat-traversal-works], which behaves like a CGN [analysis].

**Published success rates**

| Source | Number | Caveat |
|---|---|---|
| Ford, Srisuresh, Kegel (c. 2005) | 82% of NATs support UDP hole punching, 64% TCP | Per NAT device, old [verified: https://bford.info/pub/net/p2pnat/] |
| Tailscale 2020 / 2025 | "over 90%" estimate; internal metrics "well north of 90%" | Vendor statements [verified: https://tailscale.com/blog/how-nat-traversal-works, https://tailscale.com/blog/nat-traversal-improvements-pt-1] |
| libp2p DCUtR, IMC 2026: 4.4M attempts, 85,000+ networks, 167 countries | 70% ± 7.1%; TCP and QUIC indistinguishable; 97.6% of successes on the first attempt; independent of relay characteristics | Conditional on relay reservation and address discovery succeeding [verified: https://arxiv.org/abs/2604.12484] |
| iroh 1.0 | "about 95% of data" flows directly | Traffic share, not connection success [verified: https://iroh.computer/blog/v1] |

Determinants: mapping type on both sides, filtering on the easy side, send synchronisation, mapping lifetime, hairpin for same-NAT peers, blocked UDP, port-mapping and IPv6 availability [analysis].

**Birthday probing.** One hard side opens 256 sockets, the easy side probes random ports: 174 probes give 50%, 1024 give 98%, 2048 give 99.9%; at 100 packets/s that is about 20 s. Hard↔hard needs about 170,000 probes per side (28 minutes) [verified: https://tailscale.com/blog/how-nat-traversal-works]. GitHub code search for "birthday" returns zero hits in tailscale, iroh, libtelio and netbird [verified: https://api.github.com/search/code?q=repo:tailscale/tailscale+birthday, re-run for all four], so none of the four appears to ship it (a word search, not proof of absence). One Rust mesh VPN does ship hard-NAT punching: EasyTier (v2.6.4, 2026-05-12, LGPL-3.0; its own overlay protocol, WireGuard being one of several tunnel transports) opens a `UdpSocketArray` of 84 sockets against a hard symmetric NAT (`UDP_ARRAY_SIZE_FOR_HARD_SYM`), 25 when both sides are "easy symmetric", and predicts ports for NATs that allocate incrementally [verified: https://raw.githubusercontent.com/EasyTier/EasyTier/main/easytier-core/src/connectivity/hole_punch/udp/client.rs, https://raw.githubusercontent.com/EasyTier/EasyTier/main/README.md]. Read it for ideas; LGPL-3.0 limits copying. Costs: 256 mappings against CGN port limits, intrusion-detection triggers, battery [analysis]. It helps only the third table row and only when no fast relay exists: not worth it in v1 with a reachable home node or VPS.

## 2. How Tailscale does it

Client v1.104.7 (2026-11-12) [verified: https://api.github.com/repos/tailscale/tailscale/releases/latest]. Clients ship a wireguard-go fork [verified: https://tailscale.com/docs/concepts/wireguard], which is why the agent owns the socket.

**One socket, several protocols.** `packetLooksLike()` classifies each datagram: STUN binding (`stun.Is`), disco (6-byte magic `54 53 f0 9f 92 ac`), Geneve-encapsulated (peer relay), otherwise WireGuard [verified: TS/wgengine/magicsock/magicsock.go]. STUN therefore maps the same port WireGuard uses.

**Disco** [verified: TS/disco/disco.go]. Envelope: magic(6) + sender disco public key(32) + nonce(24) + NaCl box. The disco key is separate from the WireGuard node key.

| Type | Content | Path |
|---|---|---|
| `Ping` 0x01 | TxID(12), sender node key, optional padding for MTU probing | UDP candidates, DERP |
| `Pong` 0x02 | TxID, `Src` = observed ip:port ("effectively a STUN response") | Same path back |
| `CallMeMaybe` 0x03 | `MyNumber`: sender's current endpoints | DERP only; the receiver pings them at once |
| 0x04–0x06 `BindUDPRelayEndpoint`, `…Challenge`, `…Answer` | Three-way bind to a peer relay | UDP to relay |
| 0x07 `CallMeMaybeVia`, 0x08/0x09 `AllocateUDPRelayEndpoint…` | Relay endpoint offer and allocation | DERP only |

**Endpoint types** [verified: TS/tailcfg/tailcfg.go]: `EndpointLocal`, `EndpointSTUN`, `EndpointPortmapped`, `EndpointSTUN4LocalPort` (hard NAT: reflexive IPv4 plus the fixed local port, betting on a manual port forward), `EndpointExplicitConf`.

**Timers and selection** [verified: TS/wgengine/magicsock/magicsock.go, TS/wgengine/magicsock/endpoint.go, TS/tsconst/ping.go]:

- `heartbeatInterval` 3 s on the best path while the session is active; after `sessionActiveTimeout` (45 s idle) heartbeats and STUN refresh stop.
- `trustUDPAddrDuration` 6.5 s: `trustBestAddrUntil` is extended by each pong on `bestAddr`. Once it lapses, packets go to DERP and UDP in parallel and all candidates are pinged again.
- `upgradeUDPDirectInterval` 60 s: full re-ping unless latency is at most `goodEnoughLatency` (5 ms). Ping timeout 5 s, minimum per-endpoint ping interval 5 s. `endpointsFreshEnoughDuration` 27 s: re-STUN before a `CallMeMaybe` if older.
- `betterAddr()`: direct beats Geneve-relayed; then latency percentage plus bonuses (loopback +50, link-local +30, private +20, IPv6 +10) with 1% hysteresis; larger path MTU wins on the same address.
- Peer path-MTU discovery exists, but `ShouldPMTUD` still returns false "until we feel confident" [verified: TS/wgengine/magicsock/peermtu.go].

**DERP** [verified: TS/derp/derp.go, TS/derp/derphttp/derphttp_client.go]. HTTPS to `/derp` with `Upgrade: DERP`, WebSocket fallback for TLS-intercepting proxies. Frames are type(1) + big-endian length(4): `FrameServerKey`, `FrameClientInfo` (NaCl-boxed JSON), `FrameSendPacket` (32-byte destination key + payload), `FrameRecvPacket`, `FrameNotePreferred` (marks the home node), `FramePeerGone`; `FrameWatchConns`, `FramePeerPresent` and `FrameForwardPacket` mesh the nodes of a region. Keep-alive 60 s. `derper` needs TCP 80/443 and UDP 3478, must not sit behind an HTTP proxy or load balancer, and `--verify-clients` restricts use to known nodes [verified: TS/cmd/derper/README.md]. Every connection starts on DERP and upgrades [verified: https://tailscale.com/blog/nat-traversal-improvements-pt-1].

**Home DERP and netcheck** [verified: TS/net/netcheck/netcheck.go]. STUN to every region with HTTPS and ICMP fallbacks, `ReportTimeout` 5 s, full report every 5 minutes. The report carries `MappingVariesByDestIP`, `UPnP`/`PMP`/`PCP`, per-region latency and `CaptivePortal`. The home region changes only if the new one is at least 10 ms faster (`preferredDERPAbsoluteDiff`) and at most two thirds of the old region's latency; either test failing keeps the old region while it is still reachable.

**Peer relays** (beta 2025-10-29, GA 2026-02-18, v1.86+) [verified: https://tailscale.com/docs/features/peer-relay.md, TS/net/udprelay/server.go]. Any non-mobile node becomes a UDP relay with `tailscale set --relay-server-port=N`; `--relay-server-static-endpoints` advertises fixed ip:port pairs for port forwards; access via grant capability `tailscale.com/cap/relay`. One UDP port; each client pair gets a Geneve VNI; bind lifetime 30 s, steady-state 5 minutes. Preference is direct, then peer relay, then DERP, which stays the signalling path.

**Recent changes.** Client-side netmap caching "improves start up speed and connectivity when the Tailscale control plane is unreachable" (v1.104.1, 2026-10-07; the changelog lists it for Linux, Windows and macOS only, not iOS or Android) [verified: https://tailscale.com/changelog]. `tailscale-rs` is an official experimental Rust implementation (BSD-3-Clause, created 2026-04-05, crates 0.7.1 on 2026-11-06) with `ts_derp`, `ts_netcheck` and `ts_disco_protocol`. Its README says NAT traversal is work in progress, supports Linux, macOS and Windows only (iOS and Android are listed as unsupported), and lists peer relays and private DERP relays as unsupported [verified: https://raw.githubusercontent.com/tailscale/tailscale-rs/main/README.md, https://api.github.com/repos/tailscale/tailscale-rs/git/trees/main?recursive=1].

## 3. The ICE alternative

ICE (RFC 8445) gathers host, server-reflexive and relay candidates, pairs them, orders pairs by `2^32*MIN(G,D) + 2*MAX(G,D) + (G>D?1:0)`, and paces STUN checks at Ta = 50 ms [verified: RFC/rfc8445.txt]. Trickle ICE is RFC 8838, STUN RFC 8489, TURN RFC 8656 [verified: RFC/rfc8838.txt, RFC/rfc8489.txt, RFC/rfc8656.txt].

**NetBird** (v0.83.2, 2026-11-20) [verified: https://api.github.com/repos/netbirdio/netbird/releases/latest]. Uses `netbirdio/ice/v4`, a pion/ice fork [verified: NB/go.mod]. Candidates travel through a Signal service, NaCl-box encrypted between peers. coturn was replaced by NetBird's own relay in v0.29.0 [verified: https://docs.netbird.io/about-netbird/how-netbird-works]; the tree has WebSocket and QUIC listeners and a racing dialer [verified: https://api.github.com/repos/netbirdio/netbird/git/trees/main?recursive=1]. The client races QUIC and WebSocket by default (`NB_RELAY_TRANSPORT=auto`; `quic`, `ws`, `prefer-quic`, `prefer-ws` pin it) and avoids QUIC for 10 to 60 minutes after a relay rejects a datagram as too large [verified: NB/shared/relay/client/transport.go, NB/shared/relay/client/dialers_generic.go]. License split: the client is BSD-3-Clause, but `management/`, `signal/`, `relay/` and `combined/` are AGPLv3 [verified: NB/LICENSE]. ICE and relay workers start in parallel; the higher priority wins [verified: NB/client/internal/peer/conn.go]. Defaults: keepalive 4 s, disconnected 6 s, failed 6 s [verified: NB/client/internal/peer/ice/agent.go].

**Firezone** (gateway 1.6.5, 2026-11-10; Apache-2.0) [verified: https://api.github.com/repos/firezone/firezone/releases]. `snownet` is "a sans-IO connectivity library for wireguard connections formed by ICE" on top of `is`, the ICE agent extracted from str0m [verified: FZ/libs/connlib/snownet/src/lib.rs, FZ/libs/connlib/snownet/Cargo.toml]. Relays are Firezone's own Rust TURN server: UDP 3478, allocations on 49152–65535, channel data only, XDP fast path [verified: FZ/relay/server/README.md, FZ/relay/ebpf-turn-router/src/main.rs].

**Firezone is leaving ICE.** "Nothing on the wire but WireGuard" (2026-08-19): ICE and WireGuard judged liveness separately; under overload STUN checks were dropped and ICE declared a tunnel dead that was still carrying traffic [verified: https://firezone.dev/blog/nothing-on-the-wire-but-wireguard]. The replacement, crate `frostlink` ("Like ICE but inside a tunnel"): fan the WireGuard handshake out over all relay pairs, then probe every local×remote pair with ICMPv6 echo inside the tunnel; probes may promote the primary path, never demote it; distress is two unanswered re-keys [verified: FZ/libs/connlib/frostlink/src/lib.rs]. It was renamed from `iceless` on 2026-11-05: weeks old [verified: https://api.github.com/repos/firezone/firezone/commits?path=rust/libs/connlib/frostlink]. The migration is not finished: on `main`, snownet still depends on `is` and picks the ICE agent or frostlink per connection through a `use_frostlink` flag [verified: FZ/libs/connlib/snownet/Cargo.toml, FZ/libs/connlib/snownet/src/node.rs]; which one released clients use by default is [unverified]. TURN relays stay either way: frostlink bootstraps over them.

| | ICE | Custom disco |
|---|---|---|
| Effort | Libraries exist (`is`, `rice-proto`, `rtc-ice`) | Small protocol, but all edge cases are yours |
| Fit with WireGuard | Second liveness authority; own credentials duplicate WireGuard's authentication | One authority; probes authenticated by keys already distributed |
| Continuous operation | Built for session setup; restarts on roaming are heavy | Built for continuous re-probing |
| Relay | TURN candidates, standard servers | Relay and signalling can be one connection |

[analysis]

## 4. Port mapping

Three protocols: UPnP IGD (SSDP to 239.255.255.250:1900, then SOAP), NAT-PMP (RFC 6886, UDP 5351) and PCP (RFC 6887). Tailscale tries all three, waits 250 ms for service discovery, requests a 7200 s NAT-PMP lifetime, and handles legacy IGD services and permanent-lease-only routers (MikroTik) [verified: TS/net/portmapper/portmapper.go, TS/net/portmapper/upnp.go].

Value at home: a mapping turns a hard or port-restricted NAT into a reachable endpoint, the only fix for a device behind a symmetric home router [analysis]. Limits: often disabled, no effect on an outer CGNAT, and the mapping accepts traffic from anyone [verified: https://tailscale.com/blog/nat-traversal-improvements-pt-1].

| Crate | Version (date) | License | Notes |
|---|---|---|---|
| `portmapper` (n0) | 0.20.2 (2026-11-18) | MIT OR Apache-2.0 | UPnP + PCP + NAT-PMP, keeps a mapping alive across network changes; tokio; uses `igd-next` and `netwatch` |
| `igd-next` | 0.18.0 (2026-10-04) | MIT | UPnP IGD only; sync or `aio_tokio`; `ipv6` feature for firewall pinholes |
| `crab_nat` | 0.8.1 (2026-07-06) | MIT | NAT-PMP + PCP, tokio |
| `natpmp` 0.5.0 (2024), `igd` 0.12.1 (2023), `pcp` 0.2.0 (2016) | | MIT | Narrow or stale; avoid |

[verified: CR/<name>; https://raw.githubusercontent.com/n0-computer/net-tools/main/portmapper/Cargo.toml; https://raw.githubusercontent.com/dariusc93/rust-igd/master/README.md; https://raw.githubusercontent.com/ryco117/crab_nat/main/README.md]

## 5. Relay options compared

| Option | Transport, addressing | Head-of-line blocking | Hostile networks | Auth, abuse | Operating cost | Signalling too? | In production |
|---|---|---|---|---|---|---|---|
| DERP-style | TLS/TCP 443, HTTP upgrade; by public key | Yes | Best: looks like HTTPS; WebSocket fallback; port 80 captive-portal probe | Client proves key; allow-list from control | One port, one certificate | Yes | Tailscale, Headscale, iroh-relay |
| TURN | UDP 3478 plus one relayed port per allocation | No | Poor unless TURN-over-TLS | STUN long-term credential mechanism [verified: RFC/rfc8656.txt]; time-limited REST-style credentials are a deployment convention [unverified] | Large port range, awkward behind a home port forward | No | Firezone; NetBird before v0.29 |
| Opaque UDP forwarder | One UDP port plus per-pair tag (Geneve VNI), or two ports per pair | No | Fails where UDP is blocked | Bind handshake with keys named at allocation | Lowest CPU; one port | No | Tailscale peer relays |
| WebSocket / QUIC | WebSocket as DERP; QUIC over UDP | WebSocket yes, QUIC datagrams no | QUIC blocked wherever UDP is | Token or signature in handshake | As DERP | Possible | NetBird relay; iroh-relay (WebSocket) |
| Through a mesh node | Hub decrypts and re-encrypts (AllowedIPs via hub) | No | As direct | Mesh ACL | None extra | No | Classic hub-and-spoke |

Sources: [verified: TS/derp/derp.go, TS/net/udprelay/server.go, FZ/relay/server/README.md, https://raw.githubusercontent.com/juanfont/headscale/main/docs/ref/derp.md]. Tailscale calls DERP "essentially a TCP-based relay" with latency from buffering and retransmission, and rate-limits its fleet [verified: https://tailscale.com/blog/nat-traversal-improvements-pt3-looking-ahead]. Only hub routing lets the relay see plaintext [analysis].

## 6. Rust building blocks

Versions, dates and licenses: [verified: CR/<name>], fetched today. Notes come from each project's README where I fetched it; for `rustun`, `turn`, `str0m`, `rtnetlink` and `netdev` they were checked only against the one-line crates.io descriptions.

| Area | Crate | Version (date) | License | API style, notes |
|---|---|---|---|---|
| STUN | `stun-types` / `stun-proto` | 2.0.5 (2026-11-09) | MIT OR Apache-2.0 | Sans-IO, RFC 8489; most active |
| | `stun_codec` (+ `bytecodec` 0.5.0) | 0.4.0 (2025-05-06) | MIT | Codec only; used by Firezone |
| | `stun-rs`; `rustun` | 0.1.11 (2025-03-31); 0.5.0 (2024-02-23) | MIT/Apache-2.0; MIT | Codec incl. RFC 5780 attributes; older bytecodec-based client/server |
| ICE | `is` (from str0m) | 0.12.1 (2026-11-22) | MIT OR Apache-2.0 | Standalone sans-IO agent; caller does gathering and I/O |
| | `str0m` | 0.26.0 (2026-11-22) | MIT OR Apache-2.0 | Full sans-IO WebRTC |
| | `rice-proto` / `librice` | 0.4.3 (2026-05-11) | MIT OR Apache-2.0 | Sans-IO, C API; README: ICE layer needs more work |
| | `webrtc-ice` / `rtc-ice` | 0.17.3 (2026-11-07) / 0.21.1 (2026-10-11) | MIT/Apache-2.0 | `webrtc-ice` is the Tokio-coupled Pion port, now on the `v0.17.x` branch with bug fixes only; `rtc-ice` is the sans-IO core under the current `webrtc` 0.21 line [verified: https://raw.githubusercontent.com/webrtc-rs/webrtc/v0.17.x/README.md, https://raw.githubusercontent.com/webrtc-rs/webrtc/master/README.md] |
| TURN | `turn-client-proto`, `turn-server-proto` | 0.8.0 (2026-11-09) | MIT OR Apache-2.0 | Sans-IO |
| | `turn` (webrtc-rs) | 0.17.3 (2026-11-07) | MIT/Apache-2.0 | Async client and server; same frozen `v0.17.x` line. Sans-IO successor: `rtc-turn` 0.21.1 (2026-10-11) |
| | `turn-server` (turn-rs) | 4.1.5 (2026-08-11) | MIT | Standalone server |
| Relay | `iroh-relay` | 1.5.0 (2026-11-19) | MIT OR Apache-2.0 | DERP descendant: server, client, ACME, access control |
| | `ts_derp` | 0.7.1 (2026-11-06) | BSD-3-Clause | DERP client only, experimental |
| Sockets | `quinn-udp` (`quinn` 0.11.12) | 0.6.3 (2026-09-30) | MIT OR Apache-2.0 | GSO/GRO, ECN, packet-info source address; usable without QUIC |
| Netcheck | `ts_netcheck`; `iroh-net-report` | 0.7.1 (2026-11-06); 0.34.1 (2025-04-07, frozen) | BSD-3-Clause; MIT OR Apache-2.0 | Experimental; iroh's report code is now a module inside `iroh` |
| Network change | `netwatch` | 0.20.2 (2026-11-18) | MIT OR Apache-2.0 | Interface and route monitor: Linux, Android, Windows, BSDs, macOS and iOS (iOS shares the BSD `AF_ROUTE` socket monitor; no `NWPathMonitor`) [verified: https://raw.githubusercontent.com/n0-computer/net-tools/main/netwatch/build.rs] |
| | `if-watch` | 3.2.2 (2026-03-03) | MIT OR Apache-2.0 | Address events only; README says macOS/iOS poll every 10 s |
| | `rtnetlink` / `netdev` | 0.24.0 (2026-11-04) / 0.48.0 (2026-11-22) | MIT | Linux netlink / interface and gateway enumeration |

**iroh** (1.5.0; 1.0.0 on 2026-06-15) [verified: IROH/CHANGELOG.md]. Since 0.96 hole punching happens inside QUIC: `noq`, n0's quinn fork, implements QUIC Multipath, QUIC Address Discovery (replacing STUN; relay QUIC port 7842) and QUIC NAT traversal; the custom disco protocol is gone [verified: https://iroh.computer/blog/iroh-0-96-0-the-quic-multipaths-to-1-0, https://raw.githubusercontent.com/n0-computer/noq/main/README.md, IROH/iroh-relay/src/defaults.rs]. Consequences for a WireGuard data plane [analysis]:

- **NAT traversal is not reusable under WireGuard.** The punched path belongs to a QUIC connection on iroh's socket; using it means WireGuard inside QUIC datagrams: double encryption, smaller MTU, no kernel WireGuard.
- **iroh-relay is reusable.** The client is a `Stream`/`Sink` of `Datagrams { dst_endpoint_id, contents }` up to 64 KiB, and I found no payload inspection in the server [verified: IROH/iroh-relay/src/client.rs, IROH/iroh-relay/src/protos/relay.rs]. Clients authenticate by signing a challenge with their endpoint key [verified: IROH/iroh-relay/src/protos/handshake.rs], which is Ed25519 [verified: IROH/iroh-base/src/key.rs], so each node needs a relay identity bound to its WireGuard key by the coordinator. Cost: `iroh-relay` 1.5.0 has non-optional dependencies on `noq` and `noq-proto` (plus `hyper`, `reqwest` and `iroh-dns`), so even a client-only build compiles a QUIC stack; MSRV is Rust 1.91 [verified: IROH/iroh-relay/Cargo.toml].
- **As signalling only:** works, with the same dependency weight.
- The frozen `iroh-net` 0.28.2 (2025-01-22) [verified: CR/iroh-net] is a Rust port of Tailscale's magicsock and disco: same `TS💬` magic and message layout, and `magicsock.rs` opens with "Based on tailscale/wgengine/magicsock" [verified at tag v0.28.1: https://raw.githubusercontent.com/n0-computer/iroh/v0.28.1/iroh-net/src/disco.rs, https://raw.githubusercontent.com/n0-computer/iroh/v0.28.1/iroh-net/src/magicsock.rs]. It is unmaintained reference code, not a dependency candidate.

**libtelio** (NordSecurity; 8.2.0 on `main`, latest tag v8.1.1) is GPL-3.0-only [verified: https://raw.githubusercontent.com/NordSecurity/libtelio/main/Cargo.toml]: read `telio-traversal` and `telio-relay` for ideas; copy nothing unless the product is GPL.

## 7. The kernel WireGuard problem

The kernel creates its sockets with `udp_sock_create()` and `setup_udp_tunnel_sock(.encap_rcv = wg_receive)`; userspace cannot read or send on them [verified: https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/wireguard/socket.c]. STUN must leave from that exact port or the mapping is for the wrong socket.

| Approach | How | Production status |
|---|---|---|
| Userspace WireGuard, agent owns the socket | Custom bind: magicsock, NetBird `ICEBind`, Firezone snownet | Proven at the largest scale (Tailscale and Firezone on every platform; NetBird where no kernel module is available); mandatory on iOS and macOS, where the official apps link `wireguard-go-bridge` into a network extension [verified: https://git.zx2c4.com/wireguard-apple/plain/README.md] |
| Raw socket + classic BPF on the WireGuard port | Filter on destination port and STUN magic cookie; the kernel delivers a copy and WireGuard drops the original; requests leave raw with the WireGuard source port | **Proven**: NetBird kernel mode, `sharedsock.Listen(wgPort, NewIncomingSTUNFilter())` [verified: NB/client/iface/device/device_kernel_unix.go, NB/sharedsock/stun_filter_linux.go]. This is NetBird's default on Linux: `NewWGIFace` picks the kernel device whenever the WireGuard module is loaded and falls back to userspace only otherwise [verified: NB/client/iface/iface_new_linux.go]. Separate IPv4 and IPv6 raw sockets [verified: NB/sharedsock/sock_linux.go]. Linux only; needs CAP_NET_RAW [verified: https://man7.org/linux/man-pages/man7/raw.7.html] |
| STUN inside the tunnel ("WG-STUN") | The STUN server is a WireGuard peer; the request goes through the tunnel and the server returns the outer source address | **Shipped** in libtelio: client side read today [verified: https://raw.githubusercontent.com/NordSecurity/libtelio/main/crates/telio-traversal/src/endpoint_providers/stun.rs]; server side and its use in NordVPN Meshnet are [unverified]. No privileges, any implementation; needs a cooperating server |
| Coordinator-observed endpoint + WireGuard handshakes as punch packets | The server reports the endpoint it sees; the client sets the next candidate endpoint every 5 s (`STEP_INTERVAL`) until a handshake appears | **Proven** for easy NATs: innernet v2.0.0 [verified: https://raw.githubusercontent.com/tonarino/innernet/main/client-core/src/nat.rs]. Slow, no relay |
| nftables / iptables port rewrite | Raw-priority `notrack` rules: non-STUN to the ICE port gets `udp dport set <wg>`, WireGuard output gets `udp sport set <ice>` | Implemented in cunicu [verified: https://codeberg.org/cunicu/cunicu/raw/branch/main/docs/dev/proxying.mdx]; small project |
| eBPF proxy | Rewrites loopback traffic between a relay proxy and WireGuard | NetBird **replaced** it on 2026-09-30 with per-peer loopback endpoints in 127.128.0.0/9 and a raw socket on `lo` [verified: NB/client/iface/wgproxy/loopback/proxy.go, https://api.github.com/repos/netbirdio/netbird/commits?path=client/iface/wgproxy/loopback]. It carried relayed traffic, not STUN |
| Per-peer userspace UDP proxy | Endpoint = 127.0.0.1:port; the agent's socket does the punching | Universal fallback in NetBird and cunicu; two extra copies per packet |
| Second socket + `wg set endpoint` | STUN and probes from another port | **Fails** on port-dependent NAT: mapping and filter state belong to the other port. Safe only with a port forward or public address [analysis] |
| `SO_REUSEPORT` | Bind a second socket to the port | Not possible: the in-kernel socket is not in a reuseport group [analysis] |

The raw-socket method descends from wireguard-tools `contrib/nat-hole-punching`, a proof of concept marked not for production [verified: https://git.zx2c4.com/wireguard-tools/plain/contrib/nat-hole-punching/README].

## 8. What a per-peer path manager must handle

[analysis, informed by sections 2 and 3]

1. **Simultaneous open.** Both sides must probe within the filter window; the trigger arrives over the relay, so relay latency bounds it.
2. **One liveness authority.** Probe loss must not tear down a tunnel WireGuard still considers alive (Firezone). WireGuard itself gives up after 90 s of retries and rejects keys at 180 s [verified: https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/wireguard/messages.h].
3. **Network change.** On interface, route or address change: rebind, re-STUN, redo port mapping, re-advertise, re-probe active peers. iroh 0.96 shipped without re-punching after a change [verified: https://iroh.computer/blog/iroh-0-96-0-the-quic-multipaths-to-1-0].
4. **Sleep/wake.** Treat a clock jump as a network change; Tailscale fixed wake bugs in v1.98.8, v1.102.1 and v1.104.6 [verified: https://tailscale.com/changelog].
5. **Asymmetric paths.** Each side selects independently; replies go back on the arrival path.
6. **MTU blackholes.** A path can pass small probes and drop full packets: probe with padding or stay at 1280.
7. **Flapping.** Hysteresis on path change, a trust window before demotion, mirroring to the relay while untrusted.
8. **Same NAT.** Local candidates first; never depend on hairpin.
9. **IPv6** as a bonus in scoring, not a rule.
10. **Keepalive budget.** Keepalives only for active sessions (45 s idle cut-off in Tailscale; 15-minute lazy teardown in NetBird [verified: https://docs.netbird.io/client/environment-variables]); idle peers stay reachable through the relay connection.
11. **Relay loss** while relayed: fail over to another relay without re-keying.

## 9. Home-lab special case

A home router with one forwarded UDP port and a dynamic address gives an endpoint with endpoint-independent filtering. Any client, including one behind symmetric CGNAT, reaches it without hole punching [analysis]; WireGuard roaming learns the client address from the first authenticated packet [verified: https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/wireguard/receive.c].

This allows coordinator (forwarded TCP 443), single-port UDP relay and STUN on one box; client-to-client traffic still upgrades to direct paths.

Risks [analysis unless tagged]:

- **Address change.** Clients find the coordinator by DNS; until dynamic DNS updates, the mesh is headless. Cached peer maps keep existing paths alive. DERP guidance asks for static addresses [verified: TS/cmd/derper/README.md].
- **CGNAT at home** removes the port forward entirely; then only IPv6 or a VPS helps.
- **Hairpin.** On many routers LAN devices cannot reach the public address; they need the LAN address as a candidate.
- **NAT classification** needs two STUN server addresses for `MappingVariesByDestIP`; one home address can only vary the port.
- **Exposure.** Open ports on a residential address invite scanning; the relay must refuse unknown keys before allocating state. Certificates need ACME and a stable DNS name.
- **Single point of failure:** a power or ISP outage at home stops new connections everywhere and relayed traffic crosses the home uplink twice.

## Recommendations for our design

1. **Own the UDP socket: userspace WireGuard behind a magicsock-style multiplexer on every platform.** Tailscale and Firezone do this everywhere, and iOS and macOS force it. NetBird is the counter-example: on Linux it defaults to kernel WireGuard with the raw-socket STUN filter and a loopback relay proxy, so the kernel path is production-proven, not exotic. Userspace-first still wins for v1 because it is one code path for all platforms and needs no CAP_NET_RAW; plan the kernel fast path as a Linux optimisation, via raw socket + BPF (NetBird's default) or in-tunnel STUN (no privileges, needs a cooperating server).
2. **Custom disco-style probing, not full ICE.** WireGuard already authenticates peers; ICE adds a second liveness authority, and Firezone's 2026 move away from ICE shows the cost (still in progress: both agents ship behind a flag). Keep ICE's ideas (typed candidates, priorities, pair matrix) and `is` as the library fallback; avoid `webrtc-ice`, which is on a bug-fix-only branch.
3. **Baseline relay: DERP-style, by public key, over TLS 443, doubling as the signalling path.** It works on every network and one connection gives presence, signalling and fallback. Two starting points, each with a verified cost: `iroh-relay` (permissive, server included) always compiles the `noq` QUIC stack and needs an Ed25519 relay identity per node; DERP compatibility gives a Rust client only (`ts_derp`, experimental, no iOS or Android support in tailscale-rs), with Go `derper` or Headscale's embedded DERP as the server. The spike must measure client binary size and memory against the 50 MiB iOS extension limit before choosing; a small own protocol over WebSocket is the third option.
4. **Second relay tier: single-port UDP forwarder** in the peer-relay style, on the home node and the VPS. One port suits a home port forward and avoids TCP head-of-line blocking. Skip TURN: its port range and credential model fit this deployment badly.
5. **Make "static endpoint behind a port forward" a first-class candidate type**, with dynamic-DNS re-resolution. It turns the hardest client NATs into direct connections.
6. **Candidate gathering from maintained, permissive crates:** local addresses (`netwatch`), STUN from the data socket to two server addresses (`stun-types`), `portmapper`, static endpoints, peer-reflexive addresses from pongs.
7. **Start from Tailscale's timers** (3 s heartbeat while active, 6.5 s trust, 45 s idle, 60 s upgrade, 1% hysteresis) and mirror to the relay while a direct path is untrusted; they encode years of field tuning.
8. **Cache the peer map on disk** so existing paths survive a coordinator outage; essential when the coordinator is at home. Tailscale shipped this for Linux, Windows and macOS only in v1.104.1, so there is no reference behaviour for phones yet.
9. **No birthday probing or port prediction in v1.** Collect NAT telemetry (mapping variance, port-mapping availability, relay share) and decide from data.
10. **Lazy peers on mobile:** no keepalives to idle peers; the relay connection is the wake-up path.

## Open questions / risks

- **Not found:** connection-success data for WireGuard meshes beyond vendor statements; current share of symmetric NAT on consumer and mobile networks; any production WireGuard mesh relaying over HTTP/3 or MASQUE. (Resolved by the fact-check: NetBird's client races QUIC and WebSocket to the relay by default, see section 3.)
- **iroh-relay as a generic relay:** I read the client API and frame types, not every server path. Confirm there are no QUIC assumptions on payloads, and measure what the mandatory `noq` dependency costs in binary size and memory.
- **Frostlink-style in-tunnel probing** is attractive but weeks old and needs a relay for bootstrap; revisit later.
- **iOS and Android:** background execution was not researched. One hard number: Tailscale's source states that the iOS Network Extension has a 50 MiB `phys_footprint` limit for the whole process, enforced by jetsam, of which about 15 MiB is non-heap in their client [verified: TS/tstest/membudget/membudget_test.go, TS/wgengine/userspace.go]. Every relay, QUIC or TLS dependency on the phone counts against it. `netwatch` compiles its BSD `AF_ROUTE` monitor for iOS; whether a route socket works inside a Network Extension sandbox is [unverified], and it does not use `NWPathMonitor`.
- **Kernel fast path:** NetBird's shared socket already handles IPv6 with a second raw socket and separate BPF offsets; coexistence with host firewall rules and running with CAP_NET_RAW only (not root) need a prototype.
- **Home coordinator bootstrap loop:** clients need the coordinator to learn the new home address, and the coordinator lives there. Needs short-TTL dynamic DNS or the VPS as rendezvous.
- **Security:** relay and STUN on a residential address can be abused for amplification or bandwidth theft; disco keys must be bound to node keys by the coordinator.
- **Licenses:** libtelio GPL-3.0-only; `wireguard-control` LGPL-2.1-or-later [verified: CR/wireguard-control]; NetBird's `relay/`, `signal/` and `management/` AGPLv3 (client BSD-3-Clause) [verified: NB/LICENSE]; EasyTier LGPL-3.0 [verified: https://raw.githubusercontent.com/EasyTier/EasyTier/main/LICENSE]. Treat all four as reading material, not as code to copy into a permissively licensed or closed product.
- **Overlay range:** 100.64.0.0/10 collides with real CGNAT addressing on some ISPs.
- **Multi-tenant later:** relay admission (HMAC tokens as in NetBird, or coordinator verification as in `--verify-clients`), per-tenant rate limits and relay placement are undecided.

## Fact-check log (2026-11-26)

An independent pass re-fetched primary sources for about 55 claims or claim groups. Every crate version, date and license in sections 4 and 6 matched crates.io. Changes made:

**Corrections**

1. **Recommendation 1 rested on a wrong generalisation.** "Every large system" does not run userspace WireGuard: NetBird picks kernel WireGuard on Linux whenever the module is loaded (`NB/client/iface/iface_new_linux.go`). Recommendation 1 and two rows of the section 7 table were rewritten; the ranking stands, the reasoning changed.
2. **`iroh-relay` is not a light dependency.** Its `Cargo.toml` has non-optional `noq` and `noq-proto` dependencies, so the QUIC stack comes with the relay client too, not only with "signalling through iroh". Section 6 and recommendation 3 were rewritten.
3. **`webrtc-ice` and `turn` (webrtc-rs) 0.17.x are a frozen line** (branch `v0.17.x`, bug fixes only); the current line is `webrtc` 0.21 on `rtc-ice` and `rtc-turn` 0.21.1. The table said only "async Pion port".
4. **Tailscale netmap caching** is listed for Linux, Windows and macOS only in v1.104.1, and the changelog does not call it a default. Section 2 and recommendation 8 were adjusted.
5. **`netwatch` does cover iOS**, through the BSD `AF_ROUTE` monitor (`build.rs` cfg alias). The table omitted iOS and the open question said there was no iOS monitor.
6. **Home DERP stickiness** needs two conditions, 10 ms absolute and two-thirds relative, not the 10 ms alone.
7. **Firezone's move off ICE is unfinished:** `main` carries both the `is` agent and frostlink behind a `use_frostlink` flag. Section 3 and recommendation 2 now say so.
8. **Citation fix:** the 5 s ping timeout and interval live in `tsconst/ping.go`, not `tsconst/tsconst.go`.
9. **Two open questions were answerable:** NetBird races QUIC and WebSocket to its relay by default (`NB_RELAY_TRANSPORT=auto`), and its raw-socket STUN path already handles IPv6.

**Omissions added**

- **EasyTier**, a Rust mesh VPN (about 15,000 GitHub stars, LGPL-3.0) that ships hard-NAT punching with socket arrays and port prediction. The report had concluded from four codebases that nobody ships it.
- **iOS Network Extension memory limit: 50 MiB**, from Tailscale's source. It bears on recommendation 3.
- **NetBird server components are AGPLv3**; only the client is BSD-3-Clause.
- **tailscale-rs limits:** Linux, macOS and Windows only; private DERP relays and peer relays are listed as unsupported.
- **`rtc-turn` 0.21.1** as the maintained sans-IO TURN from webrtc-rs.

**Tags changed from [memory] to [verified]:** the RFC numbers for Trickle ICE, STUN and TURN; Ed25519 relay keys in iroh; `iroh-net` as a magicsock and disco port; CAP_NET_RAW for raw sockets; userspace WireGuard on Apple platforms; TURN's long-term credential mechanism.

**Marked [unverified]:** how often real NATs violate RFC 4787; time-limited TURN credentials; the server side of libtelio's in-tunnel STUN and its use in NordVPN Meshnet; which agent released Firezone clients use by default; whether `AF_ROUTE` works inside an iOS Network Extension.

**Not re-checked:** the `[analysis]` tables in sections 1, 3, 5 and 8; cunicu beyond its proxying document; the one-line notes on `rustun`, `stun-rs` and `turn-server` beyond crates.io text. Absence of the word "birthday" in four repositories is evidence, not proof, that the technique is absent.
