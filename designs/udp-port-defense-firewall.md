# Hopak Adaptive Tunnel-Integrated UDP Port Defense Firewall

Date: 2026-12-05
Status: Implemented & Verified (Waves 1–3 landed on `master`; full E2E, real-kernel `netns`, Docker attack lab, and sustained load benchmark verified — see §7 and `docs/defense-report.html`)
Scope: Adaptive, tunnel-aware UDP port defense across all four Hopak tunnel ports (`51820` `hpk-gw0` WireGuard, `51821` `hpk0` WireGuard, `51822` `hpk0` PQC QUIC, `51823` `hpk-gw0` PQC QUIC), spanning Ring 0 (`hopak-proto`), Ring 1 (`hopak-core::defense`), Ring 2 (`hopak-host`, `hopak-quinn`, `hopak-engine`), and Ring 3 (`hopakd`, `hopak`).

> [!NOTE]
> All IP addresses and hostnames in this document use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), RFC 6598 (`100.80.7.0/24`), RFC 4193 (`fd5e:1c2b:3a49::/48`), and RFC 2606 (`hub.example.net`).

---

## 0. Executive Summary

Hopak already enforces cryptographic silence on its outer UDP ports (`DESIGN.md` §5.8, §10.1): unauthenticated packets receive zero reply from either kernel WireGuard (`51820`, `51821`) or `hopak-quinn` (`51822`, `51823`). Cryptographic silence stops port scanners and reflection attacks, but it does **not** stop a volumetric or packet-rate UDP flood from burning CPU (cryptographic tag checks, `recvmsg` syscalls, per-peer lookups), filling kernel `nf_conntrack` tables, or starving legitimate peers of socket buffer capacity (`sk_rmem_alloc`).

This document designs an **adaptive, tunnel-integrated UDP port defense firewall** that detects attacks against Hopak's outer UDP tunnel ports and blocks attacking sources as early in the packet path as each platform allows, while solving the four classic traps that turn naive IP-blocking firewalls into self-DoS weapons:

1. **Pre-conntrack kernel dropping (`raw` hook, priority `-300`):** On Linux, `table inet hopak` gains `raw_prerouting` (`hook prerouting priority raw`) and `raw_output` (`hook output priority raw`). Banned sources and excess flood traffic drop **before** `nf_conntrack` (`priority -200`), preventing conntrack table exhaustion without interfering with inner mesh filtering (`input`/`forward` at `filter - 10`), `@pinned`, `@relay_pairs`, or exit-spoke `masquerade`.
2. **Spoof-proof & CGNAT-safe two-tier peer exemption:** Active authenticated peer endpoints `(ip, port)` live in `@known_peer_ep_v4`/`@known_peer_ep_v6` (full bypass). Recently authenticated peer IPs live in `@known_peer_v4`/`@known_peer_v6` (never hard-banned; unrecognized source ports on the same IP are soft-capped rather than locked out, isolating carrier CGNAT neighbors and surviving NAT port rebinds).
3. **Zero-patch dual-backend detection + sub-millisecond roaming safety:**
   - **Path A (`hopak-quinn`, `51822`/`51823`):** `PeerMuxSocket` emits coalesced, bounded cryptographic rejection telemetry (`BadStealthTag`, `Replay`, `UnknownPeer`, `MalformedInitial`, `SizeViolation`) into Ring-1 `UdpDefense`, which pushes kernel bans to `@udp_ban_*` over `NETLINK_NETFILTER` (`BanHandle`) and updates an in-process pre-GMAC `FastDropCache`.
   - **Path B (Kernel WireGuard, `51820`/`51821`):** Because Linux WireGuard drops invalid packets silently with no userspace callback, `raw_prerouting` validates WireGuard packet structure (`@th,64,32` + `udp length`), meters malformed/handshake/data rates from unknown sources, auto-populates `@udp_ban_*` in kernel, and emits rate-limited `nflog` group `88` telemetry to `hopakd`. To prevent mid-stream roaming bursts from tripping the Type-4 meter, `raw_output` auto-promotes outbound WireGuard Type-2/Type-4 destinations into `@known_peer_ep_*` in sub-millisecond kernel time.
   - **Path C (Userspace / iOS, `hopak-engine`):** Runs the exact same sans-IO Ring-1 `UdpDefense` state machine with a mobile memory profile (`< 64 KiB` RAM within the 50 MiB `NEPacketTunnelProvider` budget) driving an in-process `FastDropCache` ahead of GotaTun and `PeerMuxSocket`.
4. **Table-exhaustion immunity & per-port Flood Mode:** All kernel sets and userspace tables have hard compile-time capacities (`size 4096` in kernel, fixed caps in Ring 1). IPv6 `/64` IID-rotation floods collapse into single `/64` buckets via bitwise masking (`ip6 saddr & ffff:ffff:ffff:ffff::`). Under random-source-IP DDoS churn, `UdpDefense` activates per-port **Flood Mode** by inserting the targeted port into `@flood_ports` over netlink (zero `nft` fork/exec, dead-man `120 s` auto-expiry), clamping global unknown-source pps while keeping all `@known_peer_ep_*` tunnels at full line rate.

**Zero new external crates** are required (`rtnetlink::sys::TokioSocket` already supports `NETLINK_NETFILTER` for both `NFNL_SUBSYS_NFTABLES` and `NFNL_SUBSYS_ULOG`), and **zero new systemd capabilities or address families** are needed (`bin/hopakd/systemd/hopakd.service` already grants `CAP_NET_ADMIN` and `AF_NETLINK`).

---

## 1. Threat Model & Security Traps

### 1.1 Attack Surface & Protected Outer Ports

Hopak exposes at most four outer UDP tunnel ports on a Linux hub/gateway (`DESIGN.md` §5.3, §5.8, `designs/quinn-pqc-backend.md` §2, `bin/hopakd/src/tunnel.rs`):

| Port (default) | Interface | Backend | Traffic Class | Outer Framing |
|---|---|---|---|---|
| `51820` | `hpk-gw0` | `hopak-kernel` (WireGuard) | Stock WireGuard spokes (R2) | Deterministic WG Type 1–4 header |
| `51821` | `hpk0` | `hopak-kernel` (WireGuard) | Mesh peers & nested relays | Deterministic WG Type 1–4 header |
| `51822` | `hpk0` | `hopak-quinn` (PQC QUIC) | PQC mTLS mesh peers | 24-byte random-looking AES-256-GMAC stealth header |
| `51823` | `hpk-gw0` | `hopak-quinn` (PQC QUIC) | PQC mTLS iOS/spoke gateways | 24-byte random-looking AES-256-GMAC stealth header |

Non-tunnel ports (`53` DNS responder, `8765` control, `8766` in-band, `8767` sync) are strictly inside `hpk0`/`lo` and never exposed on the underlay (`crates/hopak-host/src/filter.rs:625-658`). They are out of scope for outer UDP defense.

### 1.2 Adversary Capabilities & Attack Classes

| Attack Class | Mechanism | What Breaks Without Defense | How This Design Neutralizes It |
|---|---|---|---|
| **Single-IP / small-botnet garbage flood** | 1–500 IPs blast random UDP payloads at `51820`–`51823` | `nf_conntrack` churn, `hopak-quinn` `recvmsg` + `O(N_peers)` AES-GMAC loop CPU burn, `sk_rmem_alloc` drops hurting live peers | Dropped in `raw_prerouting` before conntrack and before socket delivery; banned in `< 1 s` (`@udp_ban_v4`/`@udp_ban_v6`) with escalating TTL (`60s -> 5m -> 30m`) |
| **Valid-structure WG flood (Type-1 / Type-4)** | Attacker sends 148-byte fake WG Initiations or >= 40-byte fake Type-4 frames | WG CPU load / cookie mode trigger, `nf_conntrack` entries | Separate strict meter for Types 1–3 (`6/s burst 12`) and roaming-safe meter for Type 4 (`20/s burst 64`); unauthenticated sources never trigger outbound WG replies so they never enter `@known_peer_ep_*` |
| **Replay / reflection flood (`hopak-quinn`)** | Attacker replays captured 1-RTT or Initial datagrams | Repeated `recvmsg` wakeups and lock acquisitions on `PeerMuxState` | `PeerMuxSocket` detects `Replay` / `BadStealthTag`, pushes source into `FastDropCache` + kernel `@udp_ban_*` |
| **Spoofed source-IP self-DoS** | Attacker spoofs a legitimate peer's IP (e.g. `203.0.113.42`) to trick firewall into banning the owner | Naive IP-blocking firewall locks out the owner's laptop/phone | Two-tier `@known_peer_ep_*` + `@known_peer_*` exemption, static/LAN/loopback/mesh allowlist, short initial TTL (`60 s`), and in-band/relay candidate unban |
| **Carrier CGNAT collateral damage** | Attacker shares public IPv4 (e.g. `198.51.100.77`) with a legitimate mobile peer | IP-only ban drops the legitimate mobile peer alongside the attacker | Exact `(ip, port)` bypass in `@known_peer_ep_v4`; unrecognized source ports on `@known_peer_v4` hit a two-level soft cap (`20/s burst 40` per `(ip, sport)` + `120/s burst 240` per IP) instead of hard-banning; `hopak-quinn` also distinguishes cryptographically |
| **Random-source-IP IPv4 DDoS** | 100k+ spoofed source IPs each send 1–2 packets/sec | Unbounded per-IP hashmaps OOM `hopakd`; `nf_conntrack` overflows; `@udp_ban_v4` thrashes | Fixed set caps (`size 4096`), pre-conntrack `raw_prerouting` per-port global unknown-source caps, and automatic per-port **Flood Mode** (`@flood_ports` armed via netlink from `NFT_MSG_GETOBJ` counter polling) clamping targeted ports to `50 pps` while `@known_peer_ep_*` runs unthrottled |
| **IPv6 `/64` IID rotation flood** | Single attacker cycles through $2^{64}$ addresses inside `2001:db8:cafe:1::/64` | `/128` ban set fills instantaneously and fails to stop the single attacker | Per-host `/128` meters run first (no innocent `/64` collateral damage from single-host floods), followed by bitmask aggregation (`ip6 saddr & ffff:ffff:ffff:ffff::`) into `@wg_v6_net_rate` / `@quic_v6_net_rate` -> `@udp_ban_v6_net`; `@known_peer_ep_v6` (`/128`) still exempts any co-resident peer |
| **Malicious mesh member candidate poisoning** | Compromised member advertises an attacker IP in `PathOffer`/`NodeRecord` (`DESIGN.md` §10.1) to whitelist it | Unchecked auto-whitelisting lets a member exempt botnet IPs | `raw_output` never promotes outbound WG Type-1 Initiations or Type-3 Cookies, uses `add` (never refreshing) with a `10 s` TTL (`< DIRECT_KEEPALIVE_S = 25s`), never writes IP-wide `@known_peer_*` (requires `hopakd` `rx_bytes` confirmation), and evicts failed `PathManager` candidates immediately |

### 1.3 Security Trap 1: Spoofed Source-IP Self-DoS

A naive firewall that bans any source IP producing bad UDP packets is trivially weaponized: an off-path attacker without BCP 38 / uRPF filtering on their ISP spoofs `src = 203.0.113.42` (the owner's home or phone IP) and sends 50 invalid packets to `hub.example.net:51821`. The hub bans `203.0.113.42` and locks the owner out of their own mesh.

Hopak eliminates this self-DoS class through **five layered invariants**:

1. **Hard non-bannable allowlist (`@defense_allow_v4`, `@defense_allow_v6`):** Loopback (`127.0.0.0/8`, `::1/128`), link-local (`169.254.0.0/16`, `fe80::/10`), mesh prefixes (`mesh4` e.g. `100.80.7.0/24`, mesh ULA `/48`), the node's own local interface addresses, and operator-configured allowlist CIDRs are **unconditionally** non-bannable. Private RFC 1918 LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are included by default via **`defense_allow_lan = true`** for home hubs and can be disabled (`defense_allow_lan = false`) in cloud VPCs or container labs (Docker bridges use `172.16.0.0/12`). Ring-1 `UdpDefense` enforces the exact same allowlist in software so neither kernel nor userspace can ban an allowlisted address (including rejecting manual `hopak defense ban`).
2. **Tier-1 exact-endpoint bypass (`@known_peer_ep_v4`, `@known_peer_ep_v6`):** Every active authenticated peer's `(src_ip, src_port)` 2-tuple bypasses all meters and ban sets completely.
3. **Tier-2 known-IP ban immunity (`@known_peer_v4`, `@known_peer_v6`):** Every IP that currently holds an authenticated peer, held one within the last `15 min` (`900 s`), or appears as a resolved static endpoint of a roster member is **immune to hard banning**. Traffic from that IP on an unrecognized source port hits a two-level soft cap (`20/s burst 40` per `(ip, sport)` + `120/s burst 240` per IP, drop excess without banning) — preventing a single-port CGNAT neighbor flood from starving an owner's NAT port rebind while capping multi-port floods.
4. **In-band / relay escape hatch for pre-emptive bans:** If an attacker somehow guesses a roaming device's *brand-new* IP (`198.51.100.99`) and gets it banned *before* the device sends a single packet:
   - First-offense bans expire automatically in **`60 s`** (short, bounded, never permanent).
   - For mesh members, the device reaches the hub/peer via a relay (different IP) or IPv6, exchanges `PathOffer`/`PathAnswer` (`DESIGN.md` §6.5), and **`hopakd` immediately unbans the peer's advertised candidate IPs and pre-registers them for the probe round** before `PathManager` sends its first attempt.
5. **Honest boundary on exact-port static-peer spoofing:** If an attacker knows a static peer's exact `(ip, port)` tuple (e.g. `192.0.2.10:51821`) and can forge packets with that exact source IP and port, no stateless L3/L4 nftables rule can separate forged packets from authentic packets without inspecting cryptographic tags. Hopak **intentionally refuses to hard-ban `@known_peer_ep_*`** so the attacker cannot cause a permanent lockout; instead, kernel WireGuard's `mac1`/cookie fast-drop and `hopak-quinn`'s hardware AES-256-GMAC fast-drop absorb the load. (eBPF/XDP cryptographic pre-filtering is noted as a future Phase 5+ option if multi-Gbps exact-tuple spoofing ever becomes a requirement.)

### 1.4 Security Trap 2: Carrier CGNAT Collateral Damage

Mobile carriers routinely multiplex thousands of handsets behind one public IPv4 address (e.g. `198.51.100.77`), assigning distinct UDP source ports per subscriber. If a compromised handset on the same CGNAT gateway scans or floods `hub.example.net:51820`:

- **Owner's handset** arrives from `(198.51.100.77, 41928)` -> matches `@known_peer_ep_v4` -> **100% full-rate bypass, zero drops**.
- **Attacker on same CGNAT** arrives from `(198.51.100.77, 55001)` -> misses `@known_peer_ep_v4`, matches `@known_peer_v4` -> enters `defense_known_v4`, where the per-`(ip, sport)` soft cap (`@known_soft_ep_v4`, `20/s burst 40`) isolates port `55001` immediately, backed by an IP-wide cap (`@known_soft_v4`, `120/s burst 240`) — **never added to `@udp_ban_v4`**.
- **Owner's handset NAT rebind** to `(198.51.100.77, 42010)` -> even while the neighbor on port `55001` is flooding, port `55001` is clamped to `20/s` (leaving `100/s` of the `120/s` IP budget free!), so `(198.51.100.77, 42010)` passes cleanly -> WireGuard/Quinn authenticates it -> `raw_output` (WG) or `PeerMuxSocket` (Quinn) immediately inserts `(198.51.100.77, 42010)` into `@known_peer_ep_v4` -> back to 100% full-rate bypass.
- **Ref-counted peer IP lifecycle:** `UdpDefense` reference-counts active endpoints per IP (`BTreeMap<IpAddr, BTreeSet<SocketAddr>>`) so revoking one peer on a shared CGNAT/LAN IP removes only its `(ip, port)` from `@known_peer_ep_*` and never strips `@known_peer_*` protection while another active peer still uses that IP.
- **Additional `hopak-quinn` safeguard:** Inside `PeerMuxSocket`, `UdpDefense` tracks per-IP `authenticated_rx` alongside rejections. Any IP with active authenticated QUIC traffic (`ip ∈ known_peers`) is clamped to **soft-throttle telemetry** rather than kernel `@udp_ban_v4`, and valid AES-256-GMAC packets always pass even if the attacker somehow hits the exact source port.

### 1.5 Security Trap 3: Conntrack & Table Exhaustion + `notrack` Audit

A random-source-IP UDP flood (`100,000` distinct source IPs/sec) defeats two subsystems if left unchecked:
- **Linux `nf_conntrack`:** Default `nf_conntrack_max` (65,536–262,144) fills in `< 3 s` because every unseen UDP 4-tuple allocates a `30 s` `UNREPLIED` conntrack entry, causing the kernel to drop **all** new connections on the host (including SSH and exit-spoke NAT).
- **Dynamic ban/tracking maps:** Unbounded `HashMap`/`BTreeMap` in `hopakd` OOMs the daemon; unbounded nftables sets exhaust kernel slab memory.

**Why `raw` hook (`priority -300`) — NOT `input` (`priority filter - 10`):**
In Linux Netfilter, IP defragmentation (`nf_defrag_ipv4`/`nf_defrag_ipv6`) runs at `NF_IP_PRI_CONNTRACK_DEFRAG = -400` (so packets reaching `raw` are already reassembled complete UDP datagrams), and `nf_conntrack` executes in **`hook prerouting` at `NF_IP_PRI_CONNTRACK = -200`**. Placing drops or `notrack` in `hook input` runs **too late** — conntrack has already allocated an entry during `prerouting`. Therefore:

1. All outer UDP defense drops run in **`chain raw_prerouting { type filter hook prerouting priority raw; policy accept; }`** (`priority -300`, strictly before `-200`). Every packet dropped by `@udp_ban_*`, `@udp_ban_v6_net`, per-source meters, or per-port Flood Mode **never touches `nf_conntrack`**.
2. **`notrack` is strictly per-port and symmetric (`@defense_notrack_ports`):** When a port is present in `@defense_notrack_ports`, **both** `raw_prerouting` (for every accepted packet: Steps 1, 2, 3, and 8 via `goto defense_accept`) **and** `raw_output` (for every outbound packet on that port) apply `notrack`, keeping conntrack completely zeroed on both directions. When a port is **not** in `@defense_notrack_ports`, `notrack` is omitted on both directions so outbound-initiated flows remain tracked for `ufw` `ESTABLISHED`, while pre-conntrack drops at `-300` still shield `nf_conntrack` from floods.

#### Mandatory Interaction Audit Against `crates/hopak-host/src/filter.rs` and `ufw`

Every existing rule in `crates/hopak-host/src/filter.rs` and `ufw` (`DESIGN.md` §8.3, §11.1) was checked for `notrack` safety:

| Existing Subsystem / Rule | File & Lines | Effect of `raw_prerouting` + `notrack` | Safety Guarantee |
|---|---|---|---|
| `inet hopak` `input` (`@pinned`, `@allowed_nested_src`, `ct state established ct direction reply`, compiled ingress) | `filter.rs:598-665` | Only processes packets with `iifname { "hpk0", "hpk-gw0" }` (returns early on uplink at line 329). | `raw_prerouting` accepts immediately on `iifname { "lo", "hpk0", "hpk-gw0" }`. Inner decrypted packets are a separate skb pass arriving on `hpk0`/`hpk-gw0` and retain full conntrack. **Zero interference.** |
| `inet hopak` `forward` (`@relay_pairs`, `exit_clamp`, `exit_forward` `ct state { invalid, untracked } drop`) | `filter.rs:790-878` | Exit spokes forwarding UDP to remote port `51820`–`51823` would fail `ct state { invalid, untracked } drop` and `masquerade` if `notrack` hit forwarded traffic! | `raw_prerouting` checks **both** `iifname != { "lo", "hpk0", "hpk-gw0" }` **and** `fib daddr type local`. Forwarded packets (exit spokes, Docker, LAN routing) never match `fib daddr type local` and are **100% untouched**. |
| `inet hopak` `postrouting` (`masquerade` on `hpk-gw0`) | `filter.rs:954-966` | Requires conntrack on forwarded exit-spoke packets. | Excluded by both `iifname` and `fib daddr type local`. **Zero interference.** |
| `inet hopak-exit` (`forward` uplink isolation) | `uplink.rs` | Operates on forwarded IPv4 packets only. | Excluded by `fib daddr type local`. **Zero interference.** |
| `ufw` on hub/gateway (`ufw allow 51821/udp`, `ufw allow 51820/udp`, etc.) | `DESIGN.md` §11.1 | `ufw` drops `ct state invalid`, accepts `established,related`, then evaluates stateless `ufw-user-input` (`-p udp --dport 51821 -j ACCEPT`). `UNTRACKED` is **not** `INVALID`. | `hopak-host` verifies unrestricted `ufw` allow (or inactive `ufw`), adds the port to `@defense_notrack_ports`, and applies symmetric `notrack` in `raw_prerouting` + `raw_output`. |
| `ufw` on NAT-ed laptop **without** `ufw allow 51821/udp` (relies on outbound-initiated `ct state established`) | `DESIGN.md` §11.1 (line 1079) | **TRAP:** If *any* inbound reply (even from a not-yet-known IP during cold boot, bootstrap join, hub IP change, or P2P hole-punch) got `notrack`, it would arrive as `UNTRACKED`, miss `ufw`'s `ESTABLISHED` rule, and be **dropped by `ufw` default-deny!** | Solved via per-port **`@defense_notrack_ports`** under **`defense_notrack = auto` (default):** if `ufw` is active and lacks an unrestricted allow rule for port `P`, `P` is **omitted** from `@defense_notrack_ports` (zero `notrack` on `P`, even for unknown sources and in `Monitor` mode). Outbound-initiated replies match `ufw` `ESTABLISHED` cleanly, while pre-conntrack drops at `-300` still protect `nf_conntrack` from floods. |

---

## 2. Dual-Backend & Mobile Detection Architecture

### 2.1 End-to-End Architecture

```mermaid
flowchart TD
    subgraph Kernel["Linux Kernel Network Stack"]
        Uplink["Uplink NIC (eth0 / wlan0)"]
        RawPre["inet hopak: raw_prerouting (priority -300, pre-conntrack)"]
        Conntrack["nf_conntrack (priority -200)"]
        FilterIn["inet hopak: input (priority filter - 10) + ufw"]
        WG["Kernel WireGuard (hpk0:51821, hpk-gw0:51820)"]
        RawOut["inet hopak: raw_output (priority -300, WG Type-2/4 auto-promote)"]
        Sets["Dynamic Sets: @known_peer_ep_*, @known_peer_*, @udp_ban_*, @udp_ban_v6_net, @flood_ports"]
    end

    subgraph Userspace["hopakd (Linux) / hopak-engine (iOS)"]
        Quinn["hopak-quinn PeerMuxSocket (51822 / 51823) + FastDropCache"]
        Nflog["hopak-host NflogReader (NETLINK_NETFILTER group 88)"]
        Core["Ring-1 hopak-core::defense::UdpDefense (sans-IO state machine)"]
        BanNetlink["hopak-host BanHandle (NETLINK_NETFILTER atomic batches)"]
        PathMgr["Ring-1 PathManager + DeviceSync (peer snapshots & probes)"]
        CLI["hopak CLI / status / metrics / dash (agent.sock)"]
    end

    Uplink --> RawPre
    RawPre -- "Ban / Meter / Flood drop" --> Drop["Early Drop (zero conntrack, zero userspace)"]
    RawPre -- "Pass (known or allowed handshake)" --> Conntrack
    Conntrack --> FilterIn
    FilterIn -- "51820 / 51821" --> WG
    FilterIn -- "51822 / 51823" --> Quinn
    WG -- "Outbound Type-2/4 reply" --> RawOut
    RawOut -- "Promote new (ip, port) 10s" --> Sets
    RawPre -. "Lookup / auto-ban / counters" .-> Sets
    RawPre -- "Rate-limited nflog group 88" --> Nflog
    Quinn -- "Bounded try_send (coalesced rejects + auth)" --> Core
    Nflog -- "Bounded try_send (kernel ban/flood hint)" --> Core
    PathMgr -- "Confirmed endpoints, probe candidates, revocations" --> Core
    Core -- "DefenseAction: Ban / Unban / KnownPeer / FloodPort" --> BanNetlink
    Core -- "DefenseAction: FastDropCache update" --> Quinn
    BanNetlink -- "NFT_MSG_DESTROYSETELEM + NEWSETELEM + GETOBJ counters" --> Sets
    CLI <--> Core
```

### 2.2 `raw_prerouting` Packet Decision Tree (Linux)

```mermaid
flowchart TD
    Pkt["Inbound Packet at prerouting (priority -300)"] --> Scope{"iifname in lo/hpk0/hpk-gw0 OR fib daddr != local?"}
    Scope -- "Yes" --> ReturnClean["accept (untouched: inner mesh, exit, forwarded)"]
    Scope -- "No" --> PortCheck{"udp dport in @defense_all_ports?"}
    PortCheck -- "No" --> ReturnClean
    PortCheck -- "Yes" --> Allow{"saddr in @defense_allow_v4 / v6?"}
    Allow -- "Yes" --> OptNoTrackAllow["goto defense_accept (notrack iff port in @defense_notrack_ports)"]
    Allow -- "No" --> KnownEp{"(saddr, sport) in @known_peer_ep_v4 / v6?"}
    KnownEp -- "Yes" --> OptNoTrackKnown["goto defense_accept (100% full line rate)"]
    KnownEp -- "No" --> KnownIp{"saddr in @known_peer_v4 / v6?"}
    KnownIp -- "Yes (CGNAT / port rebind)" --> SoftCap{"known_soft_ep (20/s) or known_soft (120/s)?"}
    SoftCap -- "Over" --> SoftDrop["counter defense_soft_drop -> drop (NEVER ban)"]
    SoftCap -- "Within" --> PassKnownIp["goto defense_accept (allow rebind handshake)"]
    KnownIp -- "No (Unknown source)" --> BanCheck{"saddr in @udp_ban_* OR /64 in @udp_ban_v6_net?"}
    BanCheck -- "Yes" --> BanDrop["counter defense_ban_drop_* -> drop (O(1) pre-conntrack)"]
    BanCheck -- "No" --> FloodCheck{"udp dport in @flood_ports AND per-port > 50/s?"}
    FloodCheck -- "Yes" --> FloodDrop["counter defense_flood_drop_P -> drop"]
    FloodCheck -- "No" --> Proto{"WG port (51820/51821) or QUIC port (51822/51823)?"}
    Proto -- "WG port" --> WgCheck["Length + @th,64,32 + /128 meters -> /64 meter"]
    Proto -- "QUIC port" --> QuicCheck["Length (33..2056) + /128 meter -> /64 meter"]
    WgCheck -- "Over limit" --> AutoBan["goto defense_autoban_* (add @udp_ban_* + nflog 88 + drop)"]
    WgCheck -- "Within limit" --> NoTrackPass["Per-port global cap (500/s) -> goto defense_accept"]
    QuicCheck -- "Over limit" --> AutoBan
    QuicCheck -- "Within limit" --> NoTrackPass
```

### 2.3 Path A — `hopak-quinn` (`51822` / `51823`) Cryptographic Telemetry

`PeerMuxSocket` (`crates/hopak-quinn/src/mux/mod.rs`) sits directly below `quinn::Endpoint` and sees every inbound outer UDP datagram before `quinn` parses it.

#### Classification (`InboundRejectReason`)
`PeerMuxState::authenticate_inbound` (`crates/hopak-quinn/src/mux/state.rs:251-280`) currently returns `Option<SocketAddr>`, discarding why a packet was dropped. We refine it to `Result<SocketAddr, InboundRejectReason>` with five zero-allocation reasons:

| Reason | Exact Detection Point | Weight (default score) | Notes |
|---|---|---|---|
| `SizeViolation` | `PeerMuxSocket::poll_recv` (`msg.bytes <= WIRE_HEADER_LEN` (24 B) or `payload_len > out_buf.len()` / `> MAX_UDP_DATAGRAM`) | `4` | Never sent by any valid Hopak peer; fast-dropped before lock acquisition. |
| `BadStealthTag` | `PeerMuxState::authenticate_inbound`: `verify_tag` fails across `fast_key` and fallback peers | `3` | Primary signal for scanners, garbage floods, spoofed tags, and replays from unknown IPs (avoids paying `O(N)` tag verifications just to separate unknown-source replays from bad tags; both are banned equally). |
| `Replay` | `fast_key` matches AND `seq` is rejected by 128-packet RFC 6479 `ReplayWindow::accepts(seq)` AND `verify_tag(seq, &got_tag, quic_payload)` succeeds | `5` | Verifying the tag only when `fast_key` matched avoids misclassifying random garbage as `Replay` and adds at most one ~100 ns AES-GMAC check on known-endpoint anomalies. |
| `MalformedInitial` | Pre-`quinn` QUIC header sanity check inside `PeerMuxSocket` (where `src_addr` is known) after outer stealth tag verification (e.g., unsupported QUIC version, truncated Initial/long-header framing, or invalid DCID length) | `6` | Distinct from `MacCidGenerator::validate(&self, cid)` (`crates/hopak-quinn/src/mux/cid.rs:78`), which has no `src_addr`, runs post-GMAC inside `quinn`, and legitimately rejects stale CIDs after a hub restart. |
| `UnknownPeer` | Post-stealth `Incoming` handler (`crates/hopak-quinn/src/backend/mod.rs` / `verify.rs`) rejects peer SAN URI, SPKI commit, or `OwnerCa` chain via `Incoming::ignore()` | `10` | Strongest signal: revoked or unauthorized peer attempting mTLS handshake. |

#### Zero-Blocking Hot-Path Design
1. **Batch coalescing inside `PeerMuxSocket::poll_recv`:** `poll_recv` already drains up to `MAX_RX_BATCH = 32` packets under one short mutex hold (`mux/mod.rs:44, 394-431`). Rejected packets within the same batch are coalesced by `(src_ip, reason)` into a stack-allocated `[CoalescedReject; 8]` scratch array (zero heap allocation!) and pushed via **`mpsc::Sender::try_send`** into a bounded channel (`capacity = 512`). If the channel is full under a massive flood, samples are dropped silently and `telemetry_dropped` is incremented — **`poll_recv` never awaits or blocks**.
2. **Immediate `PeerAuthenticated` notification on roaming & handshakes:** Whenever `PeerMuxState::confirm_authenticated_rx` (`state.rs:284`) commits a roam or `on_handshake_complete` (`state.rs:305`) completes mTLS, `PeerMuxSocket` immediately sends `DefenseEvent::PeerAuthenticated { endpoint, local_port }` over the same bounded channel (not waiting for `STATS_TICK`). This ensures a roaming QUIC stream enters `@known_peer_ep_*` within milliseconds rather than exhausting `@quic_unknown_*`'s `burst 200`.
3. **Pre-GMAC `FastDropCache` (`Arc<std::sync::RwLock<FastDropTable>>`):** Currently, an invalid packet from an unknown IP loops over **all `N` configured peers** (`state.rs:271-278`), computing `N` AES-256-GMAC operations. `PeerMuxSocket::poll_recv` acquires a single `RwLock::read()` **once per 32-packet batch** right after `recvmsg` (zero per-packet lock contention; write-locked only on ban install/remove from `hopakd`), dropping banned sources in O(1) (~30 ns) with **zero crypto operations** — bridging the sub-millisecond window before `BanHandle` installs the kernel `@udp_ban_*` element on Linux, and serving as the primary enforcer on iOS.
4. **Kernel offload on Linux:** As soon as `UdpDefense` decides to ban `src_ip`, `BanHandle` pushes `src_ip` into `@udp_ban_v4`/`@udp_ban_v6` (or `/64` into `@udp_ban_v6_net`) over `NETLINK_NETFILTER`, stopping all subsequent flood packets in `raw_prerouting` before they ever reach `recvmsg`.

### 2.4 Path B — Kernel WireGuard (`51820` / `51821`) In-Kernel Detection

Kernel WireGuard drops invalid packets silently without userspace callbacks (`DESIGN.md` §5.3: *"The agent never touches those sockets, opens no raw socket and needs no `CAP_NET_RAW`"*). Path B detects and blocks floods **entirely in `nf_tables`** without modifying the Linux kernel or opening raw sockets:

1. **Exact WireGuard structural validation (`udp length` before `@th,64,32`):**
   Every valid WireGuard packet begins with a 4-byte little-endian message type (`byte 0 ∈ {1,2,3,4}`, `bytes 1..3 == 0x00`) at bit offset 64 of the UDP transport header (`@th,64,32` in big-endian network order) and strict payload lengths (UDP header = 8 bytes). Every rule checks `udp length` **before** `@th,64,32` so short packets never evaluate payload offsets:
   - Type 1 (Handshake Initiation): `udp length == 156` (8 + 148 B) and `@th,64,32 == 0x01000000`
   - Type 2 (Handshake Response): `udp length == 100` (8 + 92 B) and `@th,64,32 == 0x02000000`
   - Type 3 (Cookie Reply): `udp length == 72` (8 + 64 B) and `@th,64,32 == 0x03000000`
   - Type 4 (Transport Data / Keepalive): `udp length >= 40` (8 + >= 32 B) and `@th,64,32 == 0x04000000`
   Any packet to `51820`/`51821` from an unknown source failing these checks is **100% guaranteed non-WireGuard** and enters the strict meter (`@udp_strict_*`, `6/s burst 12` -> instant auto-ban!).
2. **Tiered meters for valid-looking WireGuard traffic from unknown sources:**
   - **Types 1, 2, 3 (Handshake/Cookie):** Legitimate peers send at most 1 initiation every 5 s (`DESIGN.md` §5.7) or 4 probes per 1.5 s step (`DESIGN.md` §6.5). Metered in `@udp_strict_*` at **`6/s burst 12`** -> auto-ban on excess.
   - **Type 4 (Transport Data):** A roaming device (e.g., iPhone switching Wi-Fi -> 5G mid-TCP stream) can emit a short burst of valid Type-4 packets from its brand-new IP before `hopakd` polls `wg` snapshots. Metered in `@wg_data_*` at **`20/s burst 64`** — large enough to carry a full initial TCP cwnd while waiting for the sub-millisecond `raw_output` auto-promotion below!
3. **Sub-millisecond roaming auto-promotion (`raw_output`):**
   `chain raw_output` (`hook output priority raw`) first fast-accepts destinations already in `@known_peer_ep_*` (so steady-state TX is 100% read-only with zero rhashtable write contention and **never** clobbers `hopakd`'s `180 s` TTL). For any *new* outbound WireGuard destination on `@defense_wg_ports`:
   - **Type 2 (`udp length 100 @th,64,32 0x02000000`, Handshake Response):** Cryptographically proven — kernel WireGuard only emits Type 2 after verifying a valid Noise_IKpsk2 Type-1 initiation from that `(ip, port)`.
   - **Type 4 (`udp length >= 40 @th,64,32 0x04000000`, Transport Data):** Emitted both when an active peer roams to a new IP (immediate TCP ACK / reply) *and* when `hopakd` sends `PathManager` probes or persistent keepalives (`DIRECT_KEEPALIVE_S = 25 s`) to a candidate on an existing session.
   To prevent a malicious member from abusing Type-4 static keepalives (`25 s`) to pin an unauthenticated third-party IP indefinitely:
   - `raw_output` uses **`add` (not `update`) with a `10 s` grace TTL** (`< DIRECT_KEEPALIVE_S = 25 s`, yet comfortably above `STATS_TICK_IDLE = 5 s` and `STATS_TICK_BUSY = 1 s`, `crates/hopak-core/src/path.rs:79-81`).
   - `raw_output` **never** matches Type 1 (`0x01000000`, cold initiation) or Type 3 (`0x03000000`, cookie reply), and **never** writes IP-wide `@known_peer_*`.
   - `hopakd` promotes `(ip, port)` to `180 s` in `@known_peer_ep_*` and `ip` to `900 s` in `@known_peer_*` **only** after verifying rising `rx_bytes` in `snapshot()` (at `STATS_TICK_BUSY = 1 s` / `STATS_TICK_IDLE = 5 s`), and immediately evicts failed `PathManager` probe candidates on fallback (`ProbeCandidatesFailed`).
4. **Telemetry to `hopakd` (`nflog` group `88` + `NFT_MSG_GETOBJ` counter polling):**
   When an unknown source triggers an auto-ban, a dedicated helper chain (`goto defense_autoban_*`) runs:
   - `add @udp_ban_v4 { ip saddr timeout 60s }` (using configured `defense_ban_ttl_s` per-element)
   - `limit rate 20/second burst 40 packets log prefix "hpk:ban4 " group 88 snaplen 64`
   - `counter name defense_autoban_v4 drop`
   Using a dedicated chain with `goto` guarantees that exceeding the `20/s` log rate limit **never** skips the `drop` verdict (avoiding the classic nftables single-rule `limit` short-circuit bug). `hopakd`'s `NflogReader` feeds per-source ban events into Ring-1 `UdpDefense` (which tracks repeat offenders across expirations and escalates TTLs `60s -> 5m -> 30m` via `BanHandle`), while **Flood Mode arming and persistence** are driven by polling per-port kernel counters (`defense_flood_drop_<port>`) over `NETLINK_NETFILTER` (`NFT_MSG_GETOBJ`, zero fork/exec) on every `Tick` (`1 s` busy / `5 s` idle) — ensuring Flood Mode never misses a high-rate random-IP DDoS due to `nflog` rate limiting and never flaps off while drops continue!

```mermaid
sequenceDiagram
    participant Phone as Owner iPhone (Roams to 203.0.113.55:44102)
    participant RawPre as raw_prerouting (-300)
    participant WG as Kernel WireGuard (hpk-gw0:51820)
    participant RawOut as raw_output (-300)
    participant Agent as hopakd (UdpDefense + BanHandle)

    Phone->>RawPre: Valid WG Type-4 packet #1 from new 5G IP
    RawPre->>WG: Passes @wg_data_v4 burst (1/64) -> goto defense_accept
    WG->>WG: AEAD decrypts, roams peer endpoint to 203.0.113.55:44102
    WG->>RawOut: Outbound WG Type-4 TCP ACK to 203.0.113.55:44102
    RawOut->>RawPre: add @known_peer_ep_v4 { 203.0.113.55 . 44102 timeout 10s }
    RawOut->>Phone: Encrypted TCP ACK delivered (<1 ms)
    Phone->>RawPre: Burst of 500 WG Type-4 packets from 203.0.113.55:44102
    RawPre->>WG: Hits @known_peer_ep_v4 -> 100% full-rate bypass (read-only TX)
    Note over Agent: Next STATS_TICK (1s busy / 5s idle) sees rx_bytes rising on 203.0.113.55:44102
    Agent->>RawPre: BanHandle promotes @known_peer_ep_v4 (180s) + @known_peer_v4 (900s)
```

### 2.5 Path C — Userspace / iOS (`hopak-engine`)

iOS `NEPacketTunnelProvider` extensions lack `nftables` and run under a hard **50 MiB** `phys_footprint` ceiling (`DESIGN.md` §11.2; target 20 MiB steady, 8 MiB idle heap gate, Swift `shed` hook below 8 MiB headroom).

- **Shared Ring-1 brain:** `hopak-engine` instantiates the exact same `hopak_core::defense::UdpDefense` with `DefenseConfig::mobile()` (`MAX_TRACKED_SOURCES = 256`, `MAX_ACTIVE_BANS = 256`, `MAX_KNOWN_PEERS = 64`).
- **Pre-queue & pre-GMAC `FastDropCache`:**
  - **WireGuard (`gotatun` / `ios/spoke-engine`):** Positioned in Hopak's custom UDP receiver right where `DESIGN.md` §11.2 (row 126) already drops non-WireGuard packets before GotaTun's blocking 4000-buffer queues. Banned IPs drop immediately before any buffer copy or allocation; structurally invalid datagrams and excessive unknown-source bursts feed `UdpDefense`.
  - **PQC QUIC (`hopak-engine::quinn`):** Positioned at the top of `PeerMuxSocket::poll_recv` right after `recvmsg`, dropping banned IPs before acquiring `PeerMuxState` or running `N`-peer AES-256-GMAC checks.
- **Memory-pressure integration:** When the Swift shim fires the `< 8 MiB` headroom `shed` callback, `hopak-engine` calls `UdpDefense::shed_memory()`, which drops non-banned tracked-source entries down to 64 slots (`< 8 KiB`) while keeping active bans intact.

---

## 3. Four-Ring Crate Design & Exact Interfaces

The design adheres strictly to Hopak's four-ring boundary (`AGENTS.md`, `CLAUDE.md`, `.claude/skills/rust-dev/scripts/check-layers.py`):

| Ring | Crate | New / Updated Modules | Dependencies Added |
|---|---|---|---|
| **0 (Pure Kernel)** | `hopak-proto` | `proto/hopak/v1/local.proto` (`DefenseStatus`, `DefenseBans`, `DefenseBan`, `DefenseUnban`) | None |
| **1 (Sans-IO Core)** | `hopak-core` | `src/defense/{mod.rs,config.rs,state.rs,score.rs}` | None (`#![forbid(unsafe_code)]`, sans-IO `clippy.toml`) |
| **2 (Adapters)** | `hopak-host` | `src/filter.rs` (extend), `src/nft_batch.rs` (generalize `pin.rs` wire codec), `src/ban.rs` (`BanHandle`), `src/nflog.rs` (`NflogReader`), `src/doctor.rs` | None (`rtnetlink` / `rustix` already linked) |
| **2 (Adapters)** | `hopak-quinn` | `src/mux/{mod.rs,state.rs,fast_drop.rs}` (`InboundRejectReason`, coalesced bounded channel, `FastDropCache`) | None |
| **2 (Adapters)** | `hopak-engine` | `src/defense.rs` (`FastDropCache` + `UdpDefense` wiring + `shed_memory` hook) | None |
| **3 (Composition)** | `hopakd`, `hopak` | `hopakd/src/defense.rs` (`DefenseDriver`, settings, `agent.sock` handlers, `metrics.rs` closed counts); `hopak/src/{defense.rs,bugreport.rs,status.rs,metrics.rs,dash/}` | None |

---

### 3.1 Ring 1: `hopak-core::defense` (Sans-IO State Machine)

`hopak-core::defense` never reads a clock, opens a socket, allocates unbounded memory, or uses randomized `HashMap` seeds (`BTreeMap`/`BTreeSet` only, matching `hopak-core::path`).

#### State Machine & Flood Hysteresis

```mermaid
stateDiagram-v2
    [*] --> Normal: UdpDefense::new(cfg, now)
    Normal --> Normal: Per-source score >= ban_threshold => BanSource (60s, 5m, 30m)
    Normal --> FloodMode: unique_unknown_sources >= flood_enter_sources OR port_flood_drops >= flood_enter_drops for 3s
    FloodMode --> FloodMode: Refresh @flood_ports dead-man TTL (120s) every 45s while port_flood_drops > flood_exit_drops
    FloodMode --> Cooldown: min_hold (60s) elapsed AND port_flood_drops <= flood_exit_drops AND churn < flood_exit_sources
    Cooldown --> FloodMode: port_flood_drops > flood_exit_drops OR churn >= flood_enter_sources
    Cooldown --> Normal: quiet for 30s => clear @flood_ports
```

#### Core Types & Trait-Free Pure Interface (`crates/hopak-core/src/defense/`)

```rust
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::{IpNet, Mono};

/// Hard compile-time memory bounds (Linux server profile; mobile profile uses smaller runtime limits
/// clamped to <= these constants).
pub const MAX_TRACKED_SOURCES: usize = 4096;
pub const MAX_ACTIVE_BANS: usize = 4096;
pub const MAX_ACTIVE_V6_NET_BANS: usize = 4096;
pub const MAX_KNOWN_PEERS: usize = 1024;
pub const MAX_ALLOWLIST_ENTRIES: usize = 128;

/// Enforcement posture selectable in `<state_dir>/settings` and `hopakd` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefenseMode {
    /// Enforce bans, per-source meters, and Flood Mode (drops packets).
    Enforce,
    /// Dry-run: compute scores, log telemetry, increment `would_drop` counters, never drop packets.
    Monitor,
    /// Completely disabled: `inet hopak` omits `raw_prerouting`, `raw_output`, and defense sets.
    Off,
}

/// Controls which active tunnel ports enter `@defense_notrack_ports` (applied symmetrically in
/// `raw_prerouting` via `defense_accept` and in `raw_output`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotrackPolicy {
    /// Default: populate `@defense_notrack_ports` only for ports where `ufw` is inactive or has a
    /// stateless unrestricted allow rule. Ports without unrestricted `ufw` allow omit `notrack`
    /// completely so outbound-initiated replies match `ufw` `ESTABLISHED`.
    Auto,
    /// Populate `@defense_notrack_ports` with all active tunnel ports (recommended for dedicated hubs).
    Always,
    /// Leave `@defense_notrack_ports` empty (pre-conntrack drops at `-300` still protect conntrack).
    Never,
}

/// Cryptographic or structural rejection class reported by `PeerMuxSocket`, `hopak-engine`, or `nflog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RejectReason {
    /// Datagram length violated outer framing bounds (`<= 24 B` or `> 2048 B` on QUIC; bad WG length/type).
    SizeViolation,
    /// `hopak-quinn` static-DH AES-256-GMAC verification failed (including unknown-source replays).
    BadStealthTag,
    /// `hopak-quinn` valid tag with duplicate or stale sequence number outside 128-packet window (`fast_key` match).
    Replay,
    /// Pre-`quinn` malformed QUIC header/Initial framing detected inside `PeerMuxSocket` after outer stealth check.
    MalformedInitial,
    /// Unconfigured or revoked peer identity rejected at mTLS (`Incoming::ignore()`).
    UnknownPeer,
    /// Kernel `nftables` auto-banned source on WireGuard/QUIC port (`nflog` group 88).
    KernelAutoBan,
    /// Kernel `nftables` per-port global unknown-source safety cap tripped (`nflog` group 88 hint).
    KernelGlobalCap,
}

/// Scope of a ban entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BanKey {
    /// Single IPv4 address (`/32`).
    V4(Ipv4Addr),
    /// Single IPv6 address (`/128`).
    V6(Ipv6Addr),
    /// IPv6 `/64` network prefix (bottom 64 bits always zeroed).
    V6Net(Ipv6Addr),
}

/// Provenance of an active ban (shown in `hopak defense bans`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BanOrigin {
    /// Triggered by `hopak-quinn` cryptographic telemetry.
    QuinnCrypto,
    /// Triggered by Linux kernel `nftables` meter (`nflog` group 88) and escalated by `UdpDefense`.
    KernelMeter,
    /// Triggered by `hopak-engine` userspace receiver (iOS / embedded).
    EngineUserspace,
    /// Explicitly added by operator via `hopak defense ban`.
    Manual,
}

/// Tunable thresholds with safe defaults; validated at load time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenseConfig {
    pub mode: DefenseMode,
    pub notrack: NotrackPolicy,
    /// Runtime cap <= `MAX_TRACKED_SOURCES` (4096 Linux, 256 iOS).
    pub max_tracked_sources: usize,
    /// Runtime cap <= `MAX_ACTIVE_BANS` (4096 Linux, 256 iOS).
    pub max_active_bans: usize,
    /// Score threshold triggering a ban within the decay window (default: `30`).
    pub ban_score_threshold: u32,
    /// Score half-life in seconds (integer right-shift decay every `score_halflife_s`, default: `10s`).
    pub score_halflife: Duration,
    /// Exponential ban TTL ladder: `[60s, 300s, 1800s]` (capped at `30 min`).
    pub ban_ttls: [Duration; 3],
    /// Offender strike memory window before resetting escalation level (default: `3600s`).
    pub strike_memory: Duration,
    /// Distinct offending `/128` sources inside one `/64` within 30s that trigger a `/64` ban (default: `4`).
    pub v6_net_escalation_count: u8,
    /// Unique unknown offending sources in a 5s window to enter Flood Mode (default: `128`).
    pub flood_enter_sources: u32,
    /// Per-port kernel `defense_flood_drop_<port>` packet delta over 3s to enter Flood Mode (default: `500`).
    pub flood_enter_drops: u64,
    /// Per-port kernel `defense_flood_drop_<port>` packets/sec threshold below which Flood Mode enters Cooldown (default: `25`).
    pub flood_exit_drops: u64,
    /// Minimum time Flood Mode stays armed before cooldown (default: `60s`).
    pub flood_min_hold: Duration,
    /// Quiet period required after `flood_min_hold` before leaving Flood Mode (default: `30s`).
    pub flood_exit_quiet: Duration,
    /// Kernel dead-man timeout written to `@flood_ports` (default: `120s`, refreshed every `45s`).
    pub flood_kernel_ttl: Duration,
    /// Include RFC 1918 private LAN ranges in the non-bannable allowlist (default: `true`; set `false` in VPCs/labs).
    pub allow_lan: bool,
    /// Static + mesh + optional LAN + operator allowlist prefixes (never bannable).
    pub allowlist: Vec<IpNet>,
}

/// Input events fed into `UdpDefense::step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenseEvent {
    /// Periodic driver tick (`STATS_TICK_BUSY = 1s` under attack / `STATS_TICK_IDLE = 5s` idle, or `next_deadline()`).
    Tick,
    /// Kernel named-counter deltas polled via `NETLINK_NETFILTER` (`NFT_MSG_GETOBJ`) on each tick.
    KernelCounters {
        /// `(local_port, delta_packets)` from `defense_flood_drop_<port>` (drives Flood Mode arm/hold/exit).
        port_flood_drops: Vec<(u16, u64)>,
    },
    /// Coalesced invalid-packet batch from `PeerMuxSocket`, `hopak-engine`, or `NflogReader`.
    Reject {
        src_ip: IpAddr,
        src_port: u16,
        local_port: u16,
        reason: RejectReason,
        count: u32,
    },
    /// Confirmed authenticated peer endpoint observed via `snapshot()` (`rx_bytes` rising) or `PeerMuxSocket`.
    PeerAuthenticated {
        endpoint: SocketAddr,
        local_port: u16,
    },
    /// `PathManager` is about to probe `candidates` for a legitimate peer (unbans & temporarily exempts).
    ProbeCandidates {
        endpoints: Vec<SocketAddr>,
    },
    /// `PathManager` probe step failed without commit; evict unconfirmed candidate endpoints immediately.
    ProbeCandidatesFailed {
        endpoints: Vec<SocketAddr>,
    },
    /// Peer removed or revoked by a new `Netmap`; immediately evict its endpoints from `@known_peer_*`.
    PeerRevoked {
        endpoints: Vec<SocketAddr>,
    },
    /// Updated static/mesh/LAN/operator allowlist (e.g. on netmap rebuild or `LinkMonitor` change).
    UpdateAllowlist(Vec<IpNet>),
    /// Operator manual ban (`hopak defense ban`).
    ManualBan {
        key: BanKey,
        ttl: Duration,
    },
    /// Operator manual unban (`hopak defense unban`).
    ManualUnban {
        key: BanKey,
    },
    /// iOS low-memory callback (`< 8 MiB` headroom): shrink tracked-source table to emergency cap.
    ShedMemory,
}

/// Deterministic side-effect commands returned by `UdpDefense::step` for the Ring-2/3 driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenseAction {
    /// Insert or refresh a ban in kernel `@udp_ban_*` / `@udp_ban_v6_net` and `FastDropCache`.
    InstallBan {
        key: BanKey,
        ttl: Duration,
        origin: BanOrigin,
    },
    /// Explicitly remove a ban from kernel sets and `FastDropCache`.
    RemoveBan {
        key: BanKey,
    },
    /// Install/refresh exact `(ip, port)` in `@known_peer_ep_*` and IP in `@known_peer_*`.
    UpsertKnownPeer {
        endpoint: SocketAddr,
        ep_ttl: Duration,
        ip_ttl: Option<Duration>,
    },
    /// Immediately evict an endpoint (and optionally IP) from `@known_peer_ep_*` / `@known_peer_*`.
    RemoveKnownPeer {
        endpoint: SocketAddr,
        remove_ip: bool,
    },
    /// Arm or refresh Flood Mode on `local_port` (`@flood_ports` with dead-man `ttl`).
    SetFloodPort {
        local_port: u16,
        ttl: Duration,
    },
    /// Disarm Flood Mode on `local_port` (delete from `@flood_ports`).
    ClearFloodPort {
        local_port: u16,
    },
}

impl UdpDefense {
    pub fn new(config: DefenseConfig, now: Mono) -> Self { /* ... */ }
    pub fn step(&mut self, now: Mono, event: DefenseEvent) -> Vec<DefenseAction> { /* ... */ }
    pub fn next_deadline(&self) -> Option<Mono> { /* ... */ }
    pub fn snapshot(&self, now: Mono) -> DefenseSnapshot { /* ... */ }
    /// Fast pure check used by `FastDropCache` tests and userspace engine.
    pub fn is_banned(&self, ip: IpAddr, now: Mono) -> bool { /* ... */ }
}
```

#### Scoring, Decay & Eviction Rules (Deterministic & Integer-Only)
- **Zero floating point:** All score decay uses exact integer half-life right-shifts: if `elapsed >= score_halflife`, `shifts = (elapsed / score_halflife).min(31); score >>= shifts;`.
- **Ban TTL escalation:** Strike `0 -> 60 s`, strike `1 -> 300 s (5 m)`, strike `>= 2 -> 1800 s (30 m, hard cap)`. Re-offending within `strike_memory` (`3600 s`) increments the strike count; silence for `> 3600 s` resets strikes to `0`.
- **IPv6 `/64` escalation:** Each tracked IPv6 source records its `/64` prefix in a bounded `BTreeMap<Ipv6Addr, PrefixTracker>` (capped at `max_tracked_sources`). When `v6_net_escalation_count` (`4`) distinct `/128`s in the same `/64` reach ban threshold within `30 s`, `UdpDefense` emits `InstallBan { key: BanKey::V6Net(prefix), .. }` and folds those individual `/128` entries to free slots.
- **Deterministic bounded eviction:** When `tracked.len() == max_tracked_sources`, `UdpDefense` first sweeps expired entries (`score == 0`); if still full, it deterministically evicts the entry with the lowest `(score, last_seen, ip)` (never evicting an active high-score attacker in favor of a 1-packet random IP!). When `bans.len() == max_active_bans`, it evicts expired bans first, then the earliest-expiring non-manual ban (and under Flood Mode, stops inserting new per-IP bans completely so `@udp_ban_*` never thrashes!).
- **Known-peer & allowlist supremacy + IP ref-counting:** `Reject` events for any IP matching `allowlist` or an active `known_peers` entry **never** emit `InstallBan` (they only increment `known_peer_reject_ignored` metrics and emit rate-limited `tracing::warn!` for operator visibility). `PeerAuthenticated` or `ProbeCandidates` for a currently banned IP immediately emits `RemoveBan` followed by `UpsertKnownPeer`. `UdpDefense` reference-counts active peer endpoints per IP (`known_ip_refs: BTreeMap<IpAddr, BTreeSet<SocketAddr>>`) so `PeerRevoked` only sets `remove_ip: true` in `RemoveKnownPeer` when no other active peer still uses that shared CGNAT/LAN IP.

---

### 3.2 Ring 2: `hopak-host` Concrete `nftables` Ruleset & Netlink Codec

#### Extending `FilterParams` (`crates/hopak-host/src/state.rs:37-42`)

Today `FilterParams` carries `{ control: u16, sync: u16, wg: u16, quic: Option<u16> }`. We extend it cleanly without breaking existing constructors:

```rust
pub struct FilterParams {
    control: u16,
    sync: u16,
    wg: u16,
    quic: Option<u16>,
    /// Gateway spoke WireGuard port (`51820` default), set ONLY when `netmap.gateway().is_some()`
    /// and `gw_backend == BackendKind::Kernel`. Non-gateways keep `None` and never match `51820`.
    gw_wg: Option<u16>,
    /// Gateway spoke PQC QUIC port (`51823` default), set ONLY when `netmap.gateway().is_some()`
    /// and `gw_backend == BackendKind::Quinn`. Non-gateways keep `None` and never match `51823`.
    gw_quic: Option<u16>,
    /// `None` when `DefenseMode::Off` -> `filter::render` emits today's byte-for-byte golden table.
    defense: Option<DefenseFilterConfig>,
}

pub struct DefenseFilterConfig {
    pub mode: DefenseMode,             // `Enforce` or `Monitor` (`Off` maps to `None`)
    pub notrack_ports: Vec<u16>,       // Resolved per-port set from `NotrackPolicy` + `ufw` probe
    pub allow_v4: Vec<IpNet>,          // Coalesced loopback/link-local/mesh4/optional RFC1918/operator CIDRs
    pub allow_v6: Vec<IpNet>,          // Coalesced ::1/fe80::/10/ULA/operator CIDRs
    pub initial_ban_ttl_s: u32,        // Applied PER-ELEMENT on `add @udp_ban_*` (never on `add set`!)
    pub nflog_available: bool,         // False if `nft -c` detected missing `nfnetlink_log`
}
```

#### Exact `table inet hopak` Ruleset Extension

The generated ruleset extends `crates/hopak-host/src/filter.rs` non-destructively (preserving `#32` guarantees). Existing chains (`input`, `forward`, `output`, `postrouting`) and sets (`@pinned`, `@allowed_nested_src`, `@relay_pairs`, `@exit_blocked_v4`) remain **unchanged**.

Below is the exact generated `nft -f -` transaction for a hub/gateway with both WireGuard (`51820`, `51821`) and PQC QUIC (`51822`, `51823`), `defense = enforce`, `notrack = auto` (with unrestricted `ufw allow` verified on all four ports -> `@defense_notrack_ports = { 51820, 51821, 51822, 51823 }`; on a NAT-ed laptop without `ufw allow`, `@defense_notrack_ports` is empty), `defense_allow_lan = true`, `initial_ban_ttl_s = 60`, and `mesh4 = 100.80.7.0/24`, `ula = fd5e:1c2b:3a49::/48`:

```nft
# Table inet hopak of node 1, generated by hopak (DESIGN.md section 8.3 + UDP defense).
add table inet hopak

# --- Existing sets (pinned is dynamic & preserved across reloads, ISSUES #32) ---
add set inet hopak pinned { type ipv6_addr; flags timeout; }
add set inet hopak allowed_nested_src { type ipv6_addr; flags interval; }
add set inet hopak relay_pairs { type ipv6_addr . ipv6_addr; }

# --- Defense dynamic sets (NEVER flushed on reload; set-level timeouts are compile-time constants
#     so changing `defense_ban_ttl_s` never triggers kernel EEXIST parameter mismatch on reload) ---
add set inet hopak udp_ban_v4 { type ipv4_addr; size 4096; flags dynamic, timeout; timeout 60s; }
add set inet hopak udp_ban_v6 { type ipv6_addr; size 4096; flags dynamic, timeout; timeout 60s; }
add set inet hopak udp_ban_v6_net { type ipv6_addr; size 4096; flags dynamic, timeout; timeout 60s; }
add set inet hopak known_peer_ep_v4 { type ipv4_addr . inet_service; size 1024; flags dynamic, timeout; timeout 180s; }
add set inet hopak known_peer_ep_v6 { type ipv6_addr . inet_service; size 1024; flags dynamic, timeout; timeout 180s; }
add set inet hopak known_peer_v4 { type ipv4_addr; size 1024; flags dynamic, timeout; timeout 900s; }
add set inet hopak known_peer_v6 { type ipv6_addr; size 1024; flags dynamic, timeout; timeout 900s; }
add set inet hopak flood_ports { type inet_service; size 8; flags timeout; timeout 120s; }
add set inet hopak udp_strict_v4 { type ipv4_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak udp_strict_v6 { type ipv6_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak wg_data_v4 { type ipv4_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak wg_data_v6 { type ipv6_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak wg_v6_net_rate { type ipv6_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak quic_unknown_v4 { type ipv4_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak quic_unknown_v6 { type ipv6_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak quic_v6_net_rate { type ipv6_addr; size 4096; flags dynamic, timeout; timeout 30s; }
add set inet hopak known_soft_ep_v4 { type ipv4_addr . inet_service; size 2048; flags dynamic, timeout; timeout 15s; }
add set inet hopak known_soft_ep_v6 { type ipv6_addr . inet_service; size 2048; flags dynamic, timeout; timeout 15s; }
add set inet hopak known_soft_v4 { type ipv4_addr; size 1024; flags dynamic, timeout; timeout 15s; }
add set inet hopak known_soft_v6 { type ipv6_addr; size 1024; flags dynamic, timeout; timeout 15s; }

# --- Defense static sets (flushed & repopulated atomically on reload) ---
add set inet hopak defense_allow_v4 { type ipv4_addr; flags interval; }
add set inet hopak defense_allow_v6 { type ipv6_addr; flags interval; }
add set inet hopak defense_all_ports { type inet_service; }
add set inet hopak defense_notrack_ports { type inet_service; }
add set inet hopak defense_wg_ports { type inet_service; }
add set inet hopak defense_quic_ports { type inet_service; }

# --- Defense named counters (idempotent; polled over NETLINK_NETFILTER `NFT_MSG_GETOBJ`) ---
add counter inet hopak defense_ban_drop_v4
add counter inet hopak defense_ban_drop_v6
add counter inet hopak defense_ban_drop_v6_net
add counter inet hopak defense_autoban_v4
add counter inet hopak defense_autoban_v6
add counter inet hopak defense_autoban_v6_net
add counter inet hopak defense_soft_drop
add counter inet hopak defense_flood_drop_51820
add counter inet hopak defense_flood_drop_51821
add counter inet hopak defense_flood_drop_51822
add counter inet hopak defense_flood_drop_51823

# --- Base & helper chains ---
add chain inet hopak raw_prerouting { type filter hook prerouting priority raw; policy accept; }
add chain inet hopak raw_output { type filter hook output priority raw; policy accept; }
add chain inet hopak defense_accept
add chain inet hopak defense_known_v4
add chain inet hopak defense_known_v6
add chain inet hopak defense_wg_v4
add chain inet hopak defense_wg_v6
add chain inet hopak defense_wg_v6_net_pass
add chain inet hopak defense_quic_v4
add chain inet hopak defense_quic_v6
add chain inet hopak defense_autoban_v4
add chain inet hopak defense_autoban_v6
add chain inet hopak defense_autoban_v6_net
add chain inet hopak defense_flood_signal
add chain inet hopak input { type filter hook input priority filter - 10; policy accept; }
add chain inet hopak forward { type filter hook forward priority filter - 10; policy accept; }
add chain inet hopak output { type filter hook output priority filter - 10; policy accept; }

# --- Atomic flush of chains and STATIC sets ONLY (dynamic sets & counters untouched!) ---
flush chain inet hopak raw_prerouting
flush chain inet hopak raw_output
flush chain inet hopak defense_accept
flush chain inet hopak defense_known_v4
flush chain inet hopak defense_known_v6
flush chain inet hopak defense_wg_v4
flush chain inet hopak defense_wg_v6
flush chain inet hopak defense_wg_v6_net_pass
flush chain inet hopak defense_quic_v4
flush chain inet hopak defense_quic_v6
flush chain inet hopak defense_autoban_v4
flush chain inet hopak defense_autoban_v6
flush chain inet hopak defense_autoban_v6_net
flush chain inet hopak defense_flood_signal
flush chain inet hopak input
flush chain inet hopak forward
flush chain inet hopak output
flush set inet hopak allowed_nested_src
flush set inet hopak relay_pairs
flush set inet hopak defense_allow_v4
flush set inet hopak defense_allow_v6
flush set inet hopak defense_all_ports
flush set inet hopak defense_notrack_ports
flush set inet hopak defense_wg_ports
flush set inet hopak defense_quic_ports

table inet hopak {
	# (Dynamic set declarations repeated without `elements = ...` so live entries survive)
	set pinned {
		type ipv6_addr
		flags timeout
	}
	set udp_ban_v4 {
		type ipv4_addr
		size 4096
		flags dynamic, timeout
		timeout 60s
	}
	set udp_ban_v6 {
		type ipv6_addr
		size 4096
		flags dynamic, timeout
		timeout 60s
	}
	set udp_ban_v6_net {
		type ipv6_addr
		size 4096
		flags dynamic, timeout
		timeout 60s
	}
	set known_peer_ep_v4 {
		type ipv4_addr . inet_service
		size 1024
		flags dynamic, timeout
		timeout 180s
	}
	set known_peer_ep_v6 {
		type ipv6_addr . inet_service
		size 1024
		flags dynamic, timeout
		timeout 180s
	}
	set known_peer_v4 {
		type ipv4_addr
		size 1024
		flags dynamic, timeout
		timeout 900s
	}
	set known_peer_v6 {
		type ipv6_addr
		size 1024
		flags dynamic, timeout
		timeout 900s
	}
	set flood_ports {
		type inet_service
		size 8
		flags timeout
		timeout 120s
	}
	set udp_strict_v4 {
		type ipv4_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set udp_strict_v6 {
		type ipv6_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set wg_data_v4 {
		type ipv4_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set wg_data_v6 {
		type ipv6_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set wg_v6_net_rate {
		type ipv6_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set quic_unknown_v4 {
		type ipv4_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set quic_unknown_v6 {
		type ipv6_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set quic_v6_net_rate {
		type ipv6_addr
		size 4096
		flags dynamic, timeout
		timeout 30s
	}
	set known_soft_ep_v4 {
		type ipv4_addr . inet_service
		size 2048
		flags dynamic, timeout
		timeout 15s
	}
	set known_soft_ep_v6 {
		type ipv6_addr . inet_service
		size 2048
		flags dynamic, timeout
		timeout 15s
	}
	set known_soft_v4 {
		type ipv4_addr
		size 1024
		flags dynamic, timeout
		timeout 15s
	}
	set known_soft_v6 {
		type ipv6_addr
		size 1024
		flags dynamic, timeout
		timeout 15s
	}

	counter defense_ban_drop_v4 {}
	counter defense_ban_drop_v6 {}
	counter defense_ban_drop_v6_net {}
	counter defense_autoban_v4 {}
	counter defense_autoban_v6 {}
	counter defense_autoban_v6_net {}
	counter defense_soft_drop {}
	counter defense_flood_drop_51820 {}
	counter defense_flood_drop_51821 {}
	counter defense_flood_drop_51822 {}
	counter defense_flood_drop_51823 {}

	set defense_allow_v4 {
		type ipv4_addr
		flags interval
		elements = { 10.0.0.0/8, 100.80.7.0/24, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }
	}
	set defense_allow_v6 {
		type ipv6_addr
		flags interval
		elements = { ::1, fd5e:1c2b:3a49::/48, fe80::/10 }
	}
	set defense_all_ports {
		type inet_service
		elements = { 51820, 51821, 51822, 51823 }
	}
	set defense_notrack_ports {
		type inet_service
		elements = { 51820, 51821, 51822, 51823 }
	}
	set defense_wg_ports {
		type inet_service
		elements = { 51820, 51821 }
	}
	set defense_quic_ports {
		type inet_service
		elements = { 51822, 51823 }
	}

	chain raw_prerouting {
		type filter hook prerouting priority raw; policy accept;
		# 0. Scope strictly to locally-destined outer UDP on non-tunnel, non-loopback interfaces.
		iifname { "lo", "hpk0", "hpk-gw0" } accept
		meta l4proto != udp accept
		fib daddr type != local accept
		udp dport != @defense_all_ports accept

		# 1. Hard allowlist: never metered, never banned; symmetric notrack iff port in @defense_notrack_ports.
		ip saddr @defense_allow_v4 goto defense_accept
		ip6 saddr @defense_allow_v6 goto defense_accept

		# 2. Tier-1 exact authenticated peer (ip, sport) bypass: full line rate.
		ip saddr . udp sport @known_peer_ep_v4 goto defense_accept
		ip6 saddr . udp sport @known_peer_ep_v6 goto defense_accept

		# 3. Tier-2 known peer IP (CGNAT / port rebind): two-level soft-cap, NEVER hard-ban.
		ip saddr @known_peer_v4 goto defense_known_v4
		ip6 saddr @known_peer_v6 goto defense_known_v6

		# 4. O(1) hard-ban drops (pre-conntrack: zero nf_conntrack allocation).
		ip saddr @udp_ban_v4 counter name defense_ban_drop_v4 drop
		ip6 saddr @udp_ban_v6 counter name defense_ban_drop_v6 drop
		ip6 saddr & ffff:ffff:ffff:ffff:: @udp_ban_v6_net counter name defense_ban_drop_v6_net drop

		# 5. Per-port Flood Mode clamp (independent bucket & counter per active port; armed via @flood_ports).
		udp dport 51820 udp dport @flood_ports limit rate over 50/second burst 100 packets counter name defense_flood_drop_51820 drop
		udp dport 51821 udp dport @flood_ports limit rate over 50/second burst 100 packets counter name defense_flood_drop_51821 drop
		udp dport 51822 udp dport @flood_ports limit rate over 50/second burst 100 packets counter name defense_flood_drop_51822 drop
		udp dport 51823 udp dport @flood_ports limit rate over 50/second burst 100 packets counter name defense_flood_drop_51823 drop

		# 6. Protocol-specific unknown-source detection & metering.
		meta nfproto ipv4 udp dport @defense_wg_ports jump defense_wg_v4
		meta nfproto ipv6 udp dport @defense_wg_ports jump defense_wg_v6
		meta nfproto ipv4 udp dport @defense_quic_ports jump defense_quic_v4
		meta nfproto ipv6 udp dport @defense_quic_ports jump defense_quic_v6

		# 7. Per-port normal-mode global unknown-source safety ceiling (polled by hopakd via NFT_MSG_GETOBJ
		#    to arm Flood Mode reliably even when nflog is rate-limited).
		udp dport 51820 limit rate over 500/second burst 1000 packets counter name defense_flood_drop_51820 goto defense_flood_signal
		udp dport 51821 limit rate over 500/second burst 1000 packets counter name defense_flood_drop_51821 goto defense_flood_signal
		udp dport 51822 limit rate over 500/second burst 1000 packets counter name defense_flood_drop_51822 goto defense_flood_signal
		udp dport 51823 limit rate over 500/second burst 1000 packets counter name defense_flood_drop_51823 goto defense_flood_signal

		# 8. Surviving unknown-source handshake packets accept (with notrack iff port in @defense_notrack_ports).
		goto defense_accept
	}

	chain defense_accept {
		udp dport @defense_notrack_ports notrack
		accept
	}

	chain defense_known_v4 {
		# Per-(ip, sport) cap isolates a single-port CGNAT neighbor flood while preserving IP headroom for owner rebind.
		update @known_soft_ep_v4 { ip saddr . udp sport limit rate over 20/second burst 40 packets } counter name defense_soft_drop drop
		update @known_soft_v4 { ip saddr limit rate over 120/second burst 240 packets } counter name defense_soft_drop drop
		goto defense_accept
	}

	chain defense_known_v6 {
		update @known_soft_ep_v6 { ip6 saddr . udp sport limit rate over 20/second burst 40 packets } counter name defense_soft_drop drop
		update @known_soft_v6 { ip6 saddr limit rate over 120/second burst 240 packets } counter name defense_soft_drop drop
		goto defense_accept
	}

	chain raw_output {
		type filter hook output priority raw; policy accept;
		oifname { "lo", "hpk0", "hpk-gw0" } accept
		meta l4proto != udp accept
		udp sport != @defense_all_ports accept
		# Symmetric notrack for every outbound packet on @defense_notrack_ports (allowlist, known, and roaming alike).
		udp sport @defense_notrack_ports notrack
		ip daddr @defense_allow_v4 accept
		ip6 daddr @defense_allow_v6 accept
		# Fast read-only bypass for already-known peer endpoints (zero write contention, preserves hopakd's 180s TTL).
		ip daddr . udp dport @known_peer_ep_v4 accept
		ip6 daddr . udp dport @known_peer_ep_v6 accept
		# Sub-ms roaming auto-promotion for kernel WireGuard: ONLY Type 2 (Response) and Type 4 (Data),
		# `udp length` checked BEFORE `@th,64,32`, using `add` (never refreshes) with a 10s grace TTL
		# (< DIRECT_KEEPALIVE_S = 25s, > STATS_TICK_IDLE = 5s). NEVER Type 1 or Type 3; NEVER `@known_peer_*`.
		udp sport @defense_wg_ports meta nfproto ipv4 udp length 100 @th,64,32 0x02000000 add @known_peer_ep_v4 { ip daddr . udp dport timeout 10s }
		udp sport @defense_wg_ports meta nfproto ipv4 udp length >= 40 @th,64,32 0x04000000 add @known_peer_ep_v4 { ip daddr . udp dport timeout 10s }
		udp sport @defense_wg_ports meta nfproto ipv6 udp length 100 @th,64,32 0x02000000 add @known_peer_ep_v6 { ip6 daddr . udp dport timeout 10s }
		udp sport @defense_wg_ports meta nfproto ipv6 udp length >= 40 @th,64,32 0x04000000 add @known_peer_ep_v6 { ip6 daddr . udp dport timeout 10s }
	}

	chain defense_wg_v4 {
		# Structurally valid WG Handshake Initiation (148B), Response (92B), Cookie (64B) -> strict meter.
		# Every rule checks `udp length` BEFORE `@th,64,32` so short packets never read past payload.
		udp length 156 @th,64,32 0x01000000 update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v4
		udp length 156 @th,64,32 0x01000000 return
		udp length 100 @th,64,32 0x02000000 update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v4
		udp length 100 @th,64,32 0x02000000 return
		udp length 72 @th,64,32 0x03000000 update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v4
		udp length 72 @th,64,32 0x03000000 return
		# Structurally valid WG Transport Data (>=32B payload) -> roaming-safe burst meter.
		udp length >= 40 @th,64,32 0x04000000 update @wg_data_v4 { ip saddr limit rate over 20/second burst 64 packets } goto defense_autoban_v4
		udp length >= 40 @th,64,32 0x04000000 return
		# Anything else on 51820/51821 is guaranteed non-WireGuard garbage -> strict meter -> ban.
		update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v4
		drop
	}

	chain defense_wg_v6 {
		# Per-host /128 meters run FIRST so single-host floods get /128-banned without harming /64 neighbors;
		# multi-IID /64 rotation falls through to @wg_v6_net_rate (30/s burst 96) -> @udp_ban_v6_net.
		udp length 156 @th,64,32 0x01000000 update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v6
		udp length 156 @th,64,32 0x01000000 goto defense_wg_v6_net_pass
		udp length 100 @th,64,32 0x02000000 update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v6
		udp length 100 @th,64,32 0x02000000 goto defense_wg_v6_net_pass
		udp length 72 @th,64,32 0x03000000 update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v6
		udp length 72 @th,64,32 0x03000000 goto defense_wg_v6_net_pass
		udp length >= 40 @th,64,32 0x04000000 update @wg_data_v6 { ip6 saddr limit rate over 20/second burst 64 packets } goto defense_autoban_v6
		udp length >= 40 @th,64,32 0x04000000 goto defense_wg_v6_net_pass
		update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v6
		update @wg_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 30/second burst 96 packets } goto defense_autoban_v6_net
		drop
	}

	chain defense_wg_v6_net_pass {
		update @wg_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 30/second burst 96 packets } goto defense_autoban_v6_net
	}

	chain defense_quic_v4 {
		# hopak-quinn stealth header is 24B random-looking (no magic); only enforce wire size bounds (33..2056 B)
		# plus a dedicated high-rate kernel safety meter; primary crypto detection runs in PeerMuxSocket -> BanHandle.
		udp length <= 32 update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v4
		udp length <= 32 drop
		udp length > 2056 update @udp_strict_v4 { ip saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v4
		udp length > 2056 drop
		update @quic_unknown_v4 { ip saddr limit rate over 100/second burst 200 packets } goto defense_autoban_v4
	}

	chain defense_quic_v6 {
		# Per-host /128 checks run BEFORE /64 @quic_v6_net_rate (250/s burst 500) so single-host floods get /128-banned first.
		udp length <= 32 update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v6
		udp length <= 32 update @quic_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 250/second burst 500 packets } goto defense_autoban_v6_net
		udp length <= 32 drop
		udp length > 2056 update @udp_strict_v6 { ip6 saddr limit rate over 6/second burst 12 packets } goto defense_autoban_v6
		udp length > 2056 update @quic_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 250/second burst 500 packets } goto defense_autoban_v6_net
		udp length > 2056 drop
		update @quic_unknown_v6 { ip6 saddr limit rate over 100/second burst 200 packets } goto defense_autoban_v6
		update @quic_v6_net_rate { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 250/second burst 500 packets } goto defense_autoban_v6_net
	}

	# Helper chains: `limit` sits on its own rule so exceeding nflog rate NEVER skips `drop`.
	# Element timeout uses configured `initial_ban_ttl_s` (default 60s), keeping set-level timeout fixed.
	chain defense_autoban_v4 {
		add @udp_ban_v4 { ip saddr timeout 60s }
		limit rate 20/second burst 40 packets log prefix "hpk:ban4 " group 88 snaplen 64
		counter name defense_autoban_v4 drop
	}

	chain defense_autoban_v6 {
		add @udp_ban_v6 { ip6 saddr timeout 60s }
		limit rate 20/second burst 40 packets log prefix "hpk:ban6 " group 88 snaplen 64
		counter name defense_autoban_v6 drop
	}

	chain defense_autoban_v6_net {
		add @udp_ban_v6_net { ip6 saddr & ffff:ffff:ffff:ffff:: timeout 60s }
		limit rate 20/second burst 40 packets log prefix "hpk:ban6n " group 88 snaplen 64
		counter name defense_autoban_v6_net drop
	}

	chain defense_flood_signal {
		limit rate 10/second burst 20 packets log prefix "hpk:flood " group 88 snaplen 64
		drop
	}

	# ... existing `allowed_nested_src`, `relay_pairs`, `exit_blocked_v4`, `input`, `forward`, `output`, `postrouting` unchanged ...
}
```

#### Important `nftables` Notes
1. **`defense_wg_*` non-WG garbage drop:** Notice that in `defense_wg_v4`/`defense_wg_v6`, structurally invalid non-WireGuard packets are **always dropped** (even packets 1–12 before the auto-ban triggers) — zero invalid garbage ever reaches kernel WireGuard, and after 12 packets the source is auto-banned in `@udp_ban_*` for O(1) early drop!
2. **`monitor` mode rendering:** When `DefenseMode::Monitor` is active, `filter.rs` replaces every terminal `drop` inside `raw_prerouting` (Step 4 ban check, Step 5 flood check) and `defense_known_*` with `goto defense_accept`, and replaces every terminal `drop` inside helper chains (`defense_wg_*`, `defense_quic_*`, `defense_autoban_*`, `defense_flood_signal`) with `return` (flowing into Step 8 `goto defense_accept`, which honors `@defense_notrack_ports` cleanly so `Monitor` mode never breaks `ufw` `ESTABLISHED` on NAT-ed laptops!). Logs are prefixed `"hpk:mon-*"` and counters remain active for false-positive auditing.
3. **Pure `filter::render()` + stateless `#32` teardown & `bootstrap_preamble`:**
   - `filter::render()` remains a 100% pure deterministic function of `(Netmap, FilterParams, extra_exit_blocked)` (`filter.rs:4-6`). When `FilterParams::defense` is `None` (`DefenseMode::Off`), `render()` emits today's exact `inet hopak` ruleset (preserving every existing `crates/hopak-host/tests/filter.rs` golden snapshot byte-for-byte).
   - Because `LinuxHost::apply` already inspects table presence via `nft.list_table()` (`crates/hopak-host/src/nft.rs:95`), whenever `FilterParams::defense` is `None` (or during `render_bootstrap`, `filter.rs:266-283`) and the live kernel table contains `chain raw_prerouting` (e.g., after editing `<state_dir>/settings` from `enforce` -> `off` and restarting `hopakd`), `LinuxHost::apply` executes a single atomic one-shot teardown script (flushing all defense chains first so no set/counter is referenced, then deleting defense chains, counters, and sets) before applying the clean table!
   - When `defense != Off` and the operator switches active backends (`both -> wireguard` or `both -> quinn`), `netmap_preamble` idempotently flushes and deletes the unused backend's helper chains/sets (`defense_quic_*`, `quic_unknown_*`, `quic_v6_net_rate`, or `defense_wg_*`, `wg_data_*`, `wg_v6_net_rate`), mirroring the exact `postrouting`/`exit_blocked_v4` pattern (`filter.rs:250-261`).
   - All `add set` declarations use fixed compile-time default `timeout` values (`60s` for bans, `180s` for `known_peer_ep_*`, `900s` for `known_peer_*`, `120s` for `flood_ports`, `30s` for meters); configured `defense_ban_ttl_s` is written **per-element** (`add @udp_ban_v4 { ip saddr timeout <N>s }` and `NFTA_SET_ELEM_TIMEOUT`), preventing `EEXIST` set-parameter mismatches across reloads.
4. **Interval coalescing & CGNAT exclusion on `@defense_allow_*`:** `@defense_allow_v4` reuses `coalesce_v4_intervals` (`crates/hopak-host/src/filter.rs:1099-1136`) and `@defense_allow_v6` adds its `u128` twin so operator CIDRs never produce overlapping intervals that `nft` rejects. Notably, `@defense_allow_v4` includes the mesh's own `mesh4` prefix (`100.80.7.0/24`), **not** all of `100.64.0.0/10` (RFC 6598 CGNAT), so attacks arriving from a carrier CGNAT outside the mesh are still filtered. RFC 1918 LAN prefixes are included only when `defense_allow_lan = true`.
5. **Graceful `nfnetlink_log` absence & kernel module checks:** On startup, `LinuxHost` runs `nft -c -f -` (`crates/hopak-host/src/nft.rs:66`). If `log ... group 88` fails with `ENOENT` (minimal kernel/container without `nfnetlink_log`), `LinuxHost` sets `nflog_available = false`, omits the `log group 88` lines while keeping 100% of kernel enforcement and `NFT_MSG_GETOBJ` counter-based Flood Mode intact, and surfaces a warning in `hopak doctor`.

#### Generalizing `crates/hopak-host/src/pin.rs` into `nft_batch.rs` + `BanHandle`

`crates/hopak-host/src/pin.rs` already implements a pure, Miri-tested `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES = 10`) atomic batch encoder (`NFNL_MSG_BATCH_BEGIN`, `NFT_MSG_DESTROYSETELEM`, `NFT_MSG_NEWSETELEM`, `NFNL_MSG_BATCH_END`, `NFTA_SET_ELEM_TIMEOUT` big-endian milliseconds, `parse_netlink_acks`).

We extract the wire codec into `crates/hopak-host/src/nft_batch.rs` parameterized by a compact `NfSetKey`:

```rust
/// Fixed-width netfilter set element key encoded inside `NFTA_SET_ELEM_KEY -> NFTA_DATA_VALUE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NfSetKey {
    /// 4-byte IPv4 address (`udp_ban_v4`, `known_peer_v4`).
    Ipv4(Ipv4Addr),
    /// 16-byte IPv6 address (`pinned`, `udp_ban_v6`, `udp_ban_v6_net`, `known_peer_v6`).
    Ipv6(Ipv6Addr),
    /// 8-byte concat key: `ipv4_addr (4B) || be16 port (2B) || zero pad (2B)` (`known_peer_ep_v4`).
    Ipv4Port(Ipv4Addr, u16),
    /// 20-byte concat key: `ipv6_addr (16B) || be16 port (2B) || zero pad (2B)` (`known_peer_ep_v6`).
    Ipv6Port(Ipv6Addr, u16),
    /// 2-byte big-endian `inet_service` (`flood_ports`).
    Port(u16),
}
```

> [!IMPORTANT]
> In Linux `nf_tables`, concatenated set keys (`type ipv4_addr . inet_service` and `type ipv6_addr . inet_service`) pad **each** component up to a 4-byte (`NFT_REG32_SIZE = 4`) register boundary: `ipv4_addr` (4 B) + `inet_service` (2 B big-endian + 2 B zero padding) = **8 bytes**; `ipv6_addr` (16 B) + `inet_service` (2 B big-endian + 2 B zero padding) = **20 bytes**. Pure unit tests + real-kernel `netns-test.sh` tests MUST verify round-trip insertion and lookup against `nft list set`!

`PinHandle` remains source-compatible (a thin wrapper over `NftSetSocket` targeting `@pinned`), and **`BanHandle`** shares the exact same `NftSetSocket` (`MAX_BAN_BATCH = 64`, `2 s` ACK timeout, connected to kernel `pid = 0` to reject spoofed netlink ACKs):

```rust
pub struct BanHandle {
    sock: NftSetSocket, // reuses `pin.rs` TokioSocket(NETLINK_NETFILTER) + batch framing
}

impl BanHandle {
    pub fn open() -> Result<Self, BanError>;
    pub async fn upsert_elements(&mut self, set: &str, keys: &[NfSetKey], ttl: Duration) -> Result<(), BanError>;
    pub async fn delete_elements(&mut self, set: &str, keys: &[NfSetKey]) -> Result<(), BanError>;
    /// Reads named kernel counters (`defense_flood_drop_<port>`, `defense_ban_drop_*`, etc.) over
    /// `NETLINK_NETFILTER` (`NFT_MSG_GETOBJ`, `NFT_OBJECT_COUNTER = 1`) with zero `nft` subprocess spawns.
    pub async fn read_counters(&mut self) -> Result<Vec<(String, u64, u64)>, BanError>;
    pub async fn list_bans(&self, nft: &Nft) -> Result<Vec<KernelBanEntry>, BanError>; // diagnostic/reconcile
}
```

#### Rate-Limited `NflogReader` (`crates/hopak-host/src/nflog.rs`)

- Opens a `rtnetlink::sys::TokioSocket::new(NETLINK_NETFILTER)` socket (zero new crates!).
- Sends `NFULNL_MSG_CONFIG` (`NFNL_SUBSYS_ULOG = 4`) to bind group `88` with `NFULNL_COPY_PACKET` (`copy_range = 64` bytes), `qthreshold = 16`, `flushtimeout = 10` (100 ms), and sets `SO_RCVBUF = 256 KiB` + `NETLINK_NO_ENOBUFS = 1` so overflows drop silently in kernel without tearing down the socket.
- Pure wire decoder `parse_nflog_packet(buf: &[u8]) -> Result<NflogEvent, NflogError>` extracts:
  - `NFULA_PREFIX` (`"hpk:ban4 "`, `"hpk:ban6 "`, `"hpk:ban6n "`, `"hpk:flood "`)
  - `NFULA_PAYLOAD` (first 64 bytes of IP+UDP header -> `src_ip`, `src_port`, `dst_port`)
- Fuzz-safe & proptest-verified (zero panics, zero unchecked slices, returns typed error on truncated/malformed netlink messages).
- Background task forwards parsed events via `mpsc::Sender::try_send` (bounded `capacity = 256`) into `hopakd`'s driver loop.

---

### 3.3 Ring 3: `hopakd` & `hopak` Operator Surface

#### Settings (`<state_dir>/settings` and `hopakd` CLI Flags)

Extending `bin/hopakd/src/tunnel.rs` (same flat `key = value` parser, bounded to `16 KiB`):

| Key (`settings`) | `hopakd` CLI Flag | Values | Safe Default |
|---|---|---|---|
| `defense` | `--defense` | `enforce` \| `monitor` \| `off` | `enforce` (Phase 1 rollout may start `monitor`; see §5) |
| `defense_notrack` | `--defense-notrack` | `auto` \| `always` \| `never` | `auto` |
| `defense_allow_lan` | `--defense-allow-lan` | `true` \| `false` | `true` (set `false` in cloud VPCs / Docker labs) |
| `defense_allow` | `--defense-allow` (repeatable) | Comma-separated IPv4/IPv6 CIDRs | *(empty — loopback, link-local, mesh prefixes, and own interface IPs are unconditionally built-in)* |
| `defense_ban_threshold` | `--defense-ban-threshold` | `10..=1000` | `30` |
| `defense_ban_ttl_s` | `--defense-ban-ttl-s` | `15..=3600` (initial strike TTL, applied per-element) | `60` |
| `defense_flood_sources` | `--defense-flood-sources` | `16..=4096` | `128` |

#### `local.proto` Extensions (`crates/hopak-proto/proto/hopak/v1/local.proto`)

Add four requests to `LocalRequest` (tags `9..12`) and corresponding replies to `LocalReply` (root-only `/run/hopak/agent.sock`, `0600`, `SO_PEERCRED` uid 0):
- `DefenseStatus {}` -> JSON summary (also embedded under `"defense"` in `LocalStatusReply` for `hopak status --json` and `hopak dash`).
- `DefenseBans { uint32 limit = 1; }` -> bounded list (max 256 per page) of active bans (`key`, `origin`, `remaining_s`, `strikes`, `hits`).
- `DefenseBan { string target = 1; uint64 ttl_s = 2; }` -> operator manual ban (rejects allowlisted or active known-peer IPs with `Notice` explaining why).
- `DefenseUnban { string target = 1; }` -> immediately clears ban from `UdpDefense`, `FastDropCache`, and kernel `@udp_ban_*` / `@udp_ban_v6_net`.

#### Operator CLI (`bin/hopak`)

```text
hopak defense status                      # Mode, active ports, Flood Mode state, active ban count, drop rates
hopak defense bans [--json] [--limit N]   # Table: TARGET | SCOPE | ORIGIN | STRIKES | REMAINING | DROPPED
hopak defense ban <IP|IPV6/64> [--ttl 10m]# Manual ban (capped at 24h; refuses allowlisted/active peer IPs)
hopak defense unban <IP|IPV6/64>          # Immediate unban across userspace + kernel sets
```

#### Observability (`hopak status`, `hopak metrics`, `hopak dash`)

- **`hopak status` & `hopak status --json`:** Adds `"defense": { "mode", "notrack_effective", "nflog_active", "flood_ports": [...], "active_bans_v4", "active_bans_v6", "active_bans_v6_net", "known_peer_endpoints", "dropped_total" }`.
- **`hopak metrics` (Prometheus text format, `bin/hopakd/src/metrics.rs`):** Strictly preserves Hopak's **closed-label invariant** (NEVER puts source IPs or peer names in Prometheus labels!):
  - `hopak_defense_drops_total{stage="ban_v4|ban_v6|ban_v6_net|autoban_v4|autoban_v6|autoban_v6_net|soft_cap|flood_cap|fast_drop"}`
  - `hopak_defense_rejects_total{reason="size|bad_tag|replay|malformed_initial|unknown_peer|kernel_autoban|kernel_global_cap"}`
  - `hopak_defense_active_bans{scope="v4|v6|v6_net"}`
  - `hopak_defense_flood_mode{port_role="mesh_wg|gw_wg|mesh_quic|gw_quic"}` (`0` or `1`)
  - `hopak_defense_telemetry_dropped_total`
  - Adds `Step::DefenseApply` to `metrics::Step` to track `BanHandle` netlink latency histograms.
- **`hopak dash` (`bin/hopak/src/dash/`):** Adds a compact Defense status indicator in the header/Security section (green `ARMED`, amber `MONITOR`, red `FLOOD MODE: 51821`) and a read-only active-bans subpanel with quick unban action.
- **`hopak doctor` (`crates/hopak-host/src/doctor.rs`):** Checks: (1) `inet hopak` `raw_prerouting` / `raw_output` present when `defense != off`, (2) `nft_fib_inet` (`fib daddr type local`) kernel support, (3) `nfnetlink_log` group 88 active vs degraded, (4) `notrack` vs `ufw` compatibility (warns if `defense_notrack = always` while `ufw` is active without matching unrestricted port allow rules!).

#### Fail-Open Crash Safety
Every dynamic kernel element carries an explicit kernel timeout:
- `@udp_ban_v4` / `@udp_ban_v6` / `@udp_ban_v6_net`: `60 s` to `30 m` max.
- `@flood_ports`: `120 s` dead-man timeout (refreshed every `45 s` while `hopakd` observes `defense_flood_drop_<port>` above exit threshold).
- `@known_peer_ep_*`: `180 s` (`10 s` grace from `raw_output` `add` auto-promotion until `hopakd` confirms rising `rx_bytes` on the next `STATS_TICK`).

If `hopakd` crashes, hangs, or is stopped for an upgrade (`DESIGN.md` §11.1), **no IP or port can ever stay permanently blocked**: kernel `raw_output` keeps promoting live WireGuard peers, all bans auto-expire, and Flood Mode disarms automatically within `120 s`. On restart, `hopakd` reconciles active peers from `snapshot()` immediately on first tick and reads existing bans from kernel sets (`BanHandle::list_bans`) if desired.

#### Privacy & Redaction in `hopak bugreport` (`bin/hopak/src/bugreport.rs`)
Public attacker and peer IPs are personal/operational metadata (`CLAUDE.md` rule). Therefore:
- `hopak status --json` includes only aggregate defense counts and `flood_ports` — **never** raw ban IP lists.
- `hopak bugreport` adds a `"defense"` summary section containing mode, counters, flood state, and top-5 ban counts with IPs **truncated to `/24` (IPv4) or `/48` (IPv6) and paired with a per-bundle ephemeral salted SHA-256 8-hex-char tag** (so support can correlate repeat offenders without exposing raw public IPs). Raw IPs are never exported unless the operator explicitly runs `hopak defense bans`.

---

## 4. Memory, CPU & Kernel Resource Budgets

Every data structure across Linux and iOS has an explicit compile-time or bounded-config ceiling:

| Component | Profile / Platform | Structure | Max Entries | Est. Memory Ceiling | Idle Memory |
|---|---|---|---|---|---|
| Kernel `nf_tables` ban sets (`udp_ban_v4`, `v6`, `v6_net`) | Linux (`hopak-host`) | Kernel `rhashtable` sets | `3 × 4096` | `~2.3 MiB` | `< 12 KiB` |
| Kernel `nf_tables` meter sets (`udp_strict_*`, `wg_data_*`, `wg_v6_net_rate`, `quic_unknown_*`, `quic_v6_net_rate`, `known_soft_ep_*`, `known_soft_*`) | Linux (`hopak-host`) | Kernel dynamic meter sets | `8 × 4096 + 2 × 2048 + 2 × 1024` (dual-backend max) | `~7.4 MiB` | `< 28 KiB` |
| Kernel `nf_tables` known-peer + flood sets (`known_peer_ep_*`, `known_peer_*`, `flood_ports`) | Linux (`hopak-host`) | Kernel `rhashtable` sets | `4 × 1024 + 8` | `~0.8 MiB` | `< 8 KiB` |
| Ring-1 `UdpDefense` (`tracked`, `bans`, `v6_nets`, `strikes`, `known`) | Linux (`hopakd`) | Deterministic `BTreeMap`s | `4096` tracked / `4096` bans | `~1.4 MiB` | `< 16 KiB` |
| `PeerMuxSocket` `FastDropCache` + telemetry channel | Linux (`hopak-quinn`) | Bounded cache (`1024`) + `mpsc(512)` | `1024 + 512` | `~96 KiB` | `< 8 KiB` |
| `NflogReader` socket + channel | Linux (`hopak-host`) | `SO_RCVBUF` (`256 KiB`) + `mpsc(256)` | `256` events | `~288 KiB` | `< 16 KiB` |
| **Linux Total Worst-Case Overhead** | **Linux Hub** | **Kernel + Userspace combined** | **Hard-capped** | **`~12.3 MiB`** | **`< 88 KiB`** |
| Ring-1 `UdpDefense` (`DefenseConfig::mobile()`) | iOS (`hopak-engine`) | Deterministic `BTreeMap`s | `256` tracked / `256` bans / `64` known | **`~44 KiB`** | `< 4 KiB` |
| `FastDropCache` (`256` entries) | iOS (`hopak-engine`) | Flat sorted/ring array or `BTreeMap` | `256` | **`~16 KiB`** | `< 2 KiB` |
| **iOS Total Worst-Case Overhead** | **iOS Extension (50 MiB cap)** | **In-process only** | **Hard-capped (`< 8 KiB` after `ShedMemory`)** | **`~60 KiB` (`0.12%` of budget)** | **`< 6 KiB`** |

**CPU hot-path impact:**
- **Authenticated peer steady state (`raw_prerouting`):** 1 interface check + 1 port check + 1 O(1) `@known_peer_ep_*` hash lookup (`~40–60 ns` per packet in kernel; zero userspace cost).
- **Banned attacker (`raw_prerouting`):** Dropped in O(1) hash lookup before `nf_conntrack` (`~50 ns` per packet; multi-Mpps per core on commodity x86_64/ARM64).
- **Pre-kernel / iOS `FastDropCache`:** Drops banned source in `~30 ns` before `N × 100 ns` AES-256-GMAC loop (`> 200×` CPU reduction at 64 peers).

---

## 5. Verification, Chaos/Lab Testing & Phased Rollout Plan

### 5.1 Test Matrix Across Rings

#### Layer 1 — Ring-1 Sans-IO Unit & Property Tests (`crates/hopak-core`)
- **Deterministic state-machine unit tests:**
  - Single-IP threshold -> `60s -> 5m -> 30m` escalation -> `3600s` strike reset.
  - Integer half-life score decay (no overflow under `u32::MAX` bursts or `Mono` wrap/jump).
  - Allowlist and known-peer immunity (10,000 spoofed rejects from an active peer IP never produce `InstallBan`), plus ref-counted shared-IP revocation (`PeerRevoked` keeps `@known_peer_*` until the last peer on that IP is removed).
  - `PeerAuthenticated` and `ProbeCandidates` immediately unban a pre-emptively banned IP; `ProbeCandidatesFailed` and `PeerRevoked` immediately emit `RemoveKnownPeer`.
  - IPv6 `/64` escalation after 4 distinct `/128`s in `2001:db8:cafe:1::/64`, while preserving an exempted peer at `2001:db8:cafe:1::99`.
  - Flood Mode hysteresis driven by `KernelCounters`: arms reliably on `defense_flood_drop_<port>` deltas, stays armed without flapping while drops continue (refreshing `120s` TTL at `45s`), and disarms cleanly only after `60s` min-hold + `30s` quiet.
  - `ShedMemory` shrinks tracked table cleanly while keeping active bans.
- **Property tests (`proptest`):**
  - Arbitrary event sequences of length `0..500` with random IPv4/IPv6 addresses never panic, never exceed `max_tracked_sources` / `max_active_bans`, never emit `InstallBan` for any allowlisted or currently known-peer IP, and produce byte-identical outputs across repeated runs (strict determinism).
- **Simulator scenarios (`hopak-sim`):** Add `defense-spoof`, `defense-cgnat`, and `defense-ddos` scenarios verifying `PathManager` upgrades still converge while an adversary injects spoofed traffic.

#### Layer 2 — Ring-2 Pure Wire, Golden & Miri Tests (`hopak-host`, `hopak-quinn`, `hopak-engine`)
- `hopak-host`:
  - Pure wire tests + `proptest` on `nft_batch.rs` (`Ipv4`, `Ipv6`, `Ipv4Port` 8-byte padded concat, `Ipv6Port` 20-byte padded concat, `Port` 2-byte `inet_service`) and `nflog.rs` (`parse_nflog_packet` on arbitrary fuzz bytes, zero panics).
  - Golden snapshot tests in `crates/hopak-host/tests/filter.rs`: `DefenseMode::Off` unchanged byte-for-byte; `Enforce`, `Monitor`, `NotrackPolicy::{Auto, Always, Never}`, and `nflog_available = false` all deterministic.
  - Run `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p hopak-host` and `hopak-ffi`.
- `hopak-quinn`:
  - Unit tests verifying all 5 `InboundRejectReason` classifications (especially distinguishing `Replay` from `BadStealthTag`), 32-packet batch coalescing, non-blocking `try_send` drop under full channel, and `FastDropCache` bypassing the `N`-peer AES-GMAC loop.
- `hopak-engine`:
  - Counting-allocator memory gate test confirming `UdpDefense` + `FastDropCache` under a 10,000-IP simulated flood stays `< 128 KiB` live heap (well within the 8 MiB idle / 30 MiB loaded iOS gates).

#### Layer 3 — Real-Kernel Namespace Tests (`crates/hopak-host/netns-test.sh`)
Added as `#[ignore]` tests in `crates/hopak-host/tests/netns.rs` (running inside `unshare -Urnmpf --mount-proc`, zero root/sudo):
1. **`defense_ruleset_loads_and_reads_back`:** `nft -c -f -` and `LinuxHost::apply` load the full `raw_prerouting` + `raw_output` + defense sets cleanly; `BanHandle` round-trips all 5 `NfSetKey` variants (`Ipv4`, `Ipv6`, `Ipv4Port`, `Ipv6Port`, `Port`) and `NFT_MSG_GETOBJ` counter reads, verified via `nft list set`.
2. **`defense_spoofed_known_peer_cannot_self_dos`:** Active peer `(198.51.100.10, 41928)` in `@known_peer_ep_v4` + `198.51.100.10` in `@known_peer_v4`. Spoofed flood from `(198.51.100.10, 55001)` hits `@known_soft_ep_v4` (`20/s`), never enters `@udp_ban_v4`, while `(198.51.100.10, 41928)` passes 100% AND a simulated NAT rebind `(198.51.100.10, 42010)` still passes within the `120/s` IP cap!
3. **`defense_wg_midstream_roaming_auto_promotes_and_preserves_180s_ttl`:** Real kernel WireGuard pair across veth namespaces; peer roams to new IP and sends immediate 200-packet Type-4 burst; `raw_output` auto-promotes `(new_ip, new_port)` into `@known_peer_ep_v4` (`10 s` TTL) on the first reply packet with zero false ban, and once `BanHandle` refreshes TTL to `180 s`, further TX packets do NOT clobber the `180 s` TTL back down to `10 s`.
4. **`defense_wg_garbage_and_handshake_flood_auto_bans_with_nflog`:** Unknown source sends 20 garbage UDP packets to `51821` -> auto-banned in `@udp_ban_v4`, `NflogReader` receives `"hpk:ban4 "` event on group `88`, `nf_conntrack` count stays `0`.
5. **`defense_ipv6_single_host_vs_slash64_rotation`:** Single `/128` attacker gets `/128`-banned in `@udp_ban_v6` without banning innocent `/64` neighbor; 200-IID rotation inside `2001:db8:cafe:1::/64` triggers `@wg_v6_net_rate` -> `@udp_ban_v6_net` entry `2001:db8:cafe:1::` while a known peer at `2001:db8:cafe:1::99` in `@known_peer_ep_v6` stays 100% reachable.
6. **`defense_random_ip_flood_mode_arms_sustains_and_isolates_ports`:** 5,000 random spoofed IPv4s flood `51821` -> `defense_flood_drop_51821` polled via `NFT_MSG_GETOBJ` arms `@flood_ports = { 51821 }`, drops >99% pre-conntrack, stays armed without flapping while flood persists, does NOT starve `51822`, and keeps `@known_peer_ep_v4` at full throughput.
7. **`defense_nft_reload_preserves_bans_known_peers_and_pinned_and_tears_down_on_off`:** Populate `@pinned`, `@udp_ban_v4`, `@udp_ban_v6_net`, `@known_peer_ep_v4`, `@flood_ports`; trigger netmap policy change and `defense_ban_ttl_s` change (`60 -> 120`) without `EEXIST` -> assert every live element survives; then apply `DefenseMode::Off` after simulated restart and verify `LinuxHost::apply` cleanly removes `raw_prerouting`/`raw_output` and all defense sets.
8. **`defense_notrack_auto_preserves_ufw_established_and_exit_masquerade`:** (a) Simulated default-deny `ufw` (`INPUT` accepts `ct state established` only, no port allow) -> `@defense_notrack_ports` omits `51821`, outbound-initiated reply from unknown IP passes cleanly; (b) Exit spoke sends UDP through `hpk-gw0` to remote `203.0.113.50:51820` -> masquerades and receives replies cleanly (not `untracked`!); (c) Nested relay pair on `hpk0` forwards UDP `51821` cleanly with `@pinned` still dropping pinned relays.
9. **`defense_monitor_mode_counts_without_dropping`:** `DefenseMode::Monitor` logs `nflog` and increments counters while passing 100% of packets (respecting `@defense_notrack_ports`).
10. **`defense_fail_open_timeout_expiry`:** Insert ban with `2 s` TTL and `@flood_ports` with `2 s` TTL, drop `BanHandle`, wait `2.5 s` -> both auto-expire cleanly in kernel.

#### Layer 4 — Docker Lab End-to-End Attack Simulation (`tests/docker/defense.sh`)
Mirrors `tests/docker/quic.sh` and `tests/docker/exit.sh` in rootless Docker Compose (`hub`, `peer-wg`, `peer-quinn`, `attacker`), configured with **`defense_allow_lan = false`** and **RFC 5737 test subnets** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8:dead::/64`) so Docker bridge addresses never bypass defense rules:
- **Scenario 1 (QUIC `51822` single-IP & replay flood):** `attacker` blasts 50k pps invalid UDP + replayed packets at `hub:51822` while `peer-quinn` runs `iperf3`; verify `attacker` appears in `hopak defense bans` within `2 s`, kernel `defense_ban_drop_v4` counter climbs, and `peer-quinn` TCP goodput stays >90% of baseline.
- **Scenario 2 (WG `51821` / `51820` flood + roaming):** `attacker` floods `hub:51821` with both garbage UDP and fake 148-byte WG Initiations; verify kernel auto-ban + `nflog` escalation (`60s -> 5m` on repeat) while `peer-wg` roams to a fresh container IP mid-ping with zero packet loss beyond 1 RTT.
- **Scenario 3 (CGNAT shared-IP attack):** `peer-wg` and `attacker` SNAT behind the same container router IP; verify `attacker`'s flood is soft-capped while `peer-wg` stays connected and never banned.
- **Scenario 4 (Random-source-IP flood mode):** `attacker` sprays random source IPs across `198.51.100.0/24` and `2001:db8:dead::/64`; verify `hopak defense status` reports `FLOOD MODE`, `conntrack -C` stays bounded, and `peer-wg` + `peer-quinn` stay healthy.
- **Scenario 5 (CLI & bugreport hygiene):** Verify `hopak defense ban`, `hopak defense unban`, `hopak metrics` (zero IP labels), and `hopak bugreport` (zero raw attacker IPs leaked).

### 5.2 Phased Implementation Roadmap

| Phase | Deliverables | Exit Gate |
|---|---|---|
| **Phase 1: Ring-1 Core & Netlink Foundation** | `hopak-core::defense` state machine + proptests; refactor `hopak-host/src/pin.rs` into `nft_batch.rs` + `BanHandle` (`NfSetKey` all 5 variants); `hopak-host/src/nflog.rs` pure decoder + proptests. | `gate.sh --workspace --msrv` + Miri clean on `hopak-host`. |
| **Phase 2: Linux `inet hopak` Raw Hook & Kernel WG Defense** | Extend `hopak-host/src/filter.rs` (`raw_prerouting`, `raw_output`, helper chains, dynamic sets preserved across `#32` reloads, `notrack` policy, `Monitor`/`Enforce`/`Off`); `hopak-host/src/doctor.rs` checks; all 10 real-kernel `netns-test.sh` tests. | `crates/hopak-host/netns-test.sh` 100% pass + `gate.sh --workspace --msrv`. |
| **Phase 3: `hopak-quinn` Cryptographic Telemetry & `FastDropCache`** | `InboundRejectReason` + 32-packet batch coalescing + bounded lossy channel + pre-GMAC `FastDropCache` in `crates/hopak-quinn/src/mux/`; wire `DefenseDriver` into `hopakd` (connecting `PeerMuxSocket`, `NflogReader`, `PathManager`, `DeviceSync`, and `BanHandle`). | `hopak-quinn` tests + `hopakd` integration tests + `gate.sh --workspace --msrv`. |
| **Phase 4: Operator CLI, Observability & Docker Chaos Lab** | `local.proto` additions; `hopak defense {status,bans,ban,unban}`; `hopak status`/`metrics`/`dash`/`bugreport` integration; `tests/docker/defense.sh` 5-scenario attack lab. | `tests/docker/defense.sh` 5/5 pass + `gate.sh --workspace --msrv`. |
| **Phase 5: Mobile / iOS Engine (`hopak-engine`)** | Wire `UdpDefense` (`DefenseConfig::mobile()`) + `FastDropCache` into `hopak-engine` GotaTun & Quinn UDP receivers + `< 8 MiB` `ShedMemory` hook; counting-allocator memory gate test. | `hopak-engine` + `hopak-ffi` Miri clean + memory gate `< 128 KiB` overhead. |

---

## 6. Open Decisions for Owner Review

Before any implementation begins (and before recording rows in `DESIGN.md` §18), please confirm the following design choices:

1. **Default initial posture (`defense` setting):**
   - **Recommended:** Ship Phase 2–4 with default `defense = monitor` for one soak period on the home hub, then flip default to `defense = enforce` once `tests/docker/defense.sh` and real roaming soak confirm zero false positives.
   - *Alternative:* Default directly to `defense = enforce` from Phase 4 onward.
2. **Default `notrack` scope (`defense_notrack`):**
   - **Recommended:** `auto` (per-port `@defense_notrack_ports` populated only for ports where `ufw` is inactive or has unrestricted port allows, applied symmetrically in `raw_prerouting` + `raw_output`, preventing self-lockout on NAT-ed laptops running default-deny `ufw`).
   - *Alternative:* `always` on nodes with `RELAY` or `GATEWAY` roles, `auto` on ordinary nodes.
3. **CGNAT soft-cap vs hard-ban on `@known_peer_*`:**
   - **Recommended:** Keep `@known_peer_*` strictly ban-immune with a two-level soft cap (`20/s burst 40` per `(ip, sport)` + `120/s burst 240` per IP) on unrecognized source ports (guaranteeing zero carrier CGNAT lockout and preserving owner NAT rebind headroom).
   - *Alternative:* Allow operator opt-in strict mode (`--defense-strict-cgnat`) that bans individual `(ip, port)` tuples on CGNAT IPs.
4. **Tier-1 WireGuard auto-ban vs soft-throttle on first offense:**
   - **Recommended:** Direct `60 s` hard drop in `@udp_ban_*` once the per-source meter (`6/s burst 12` strict, `20/s burst 64` WG Type-4) trips — fast, clean, minimal kernel sets, and protected by `raw_output` sub-ms roaming promotion and short `60 s` first-strike TTL.
   - *Alternative:* Add an intermediate `1 pkt / 2 s` throttle set before hard-banning.
5. **Bugreport IP redaction default:**
   - **Recommended:** Truncate public IPs to `/24` (IPv4) / `/48` (IPv6) + ephemeral salted hash tag in `hopak bugreport` (raw IPs visible only via local root-only `hopak defense bans`).

---

## 7. Measured E2E & Sustained Load Verification Results (2026-12-05)

All four verification layers specified in §5.1 have been implemented and executed on Linux `x86_64` (kernel 7.2, `nftables`, Rust 1.95 MSRV + nightly Miri). The interactive visual dashboard generated from the raw JSON artifacts lives at [`docs/defense-report.html`](../docs/defense-report.html) (`python3 tools/defense_report.py`).

### 7.1 Workspace Gates, Feature Matrices & Safety

| Verification Step | Result | Details |
|---|---|---|
| `check-targets.py` & `check-layers.py` | **PASS** | All declared Cargo targets exist; 4-ring sans-IO boundaries (Rings 0–3) clean |
| `rustfmt`, `clippy --all-targets -D warnings`, `rustdoc -D warnings` | **PASS** | Full workspace + standalone `ios/spoke-engine` clean |
| Workspace unit/integration tests + doctests | **PASS** | All workspace tests + `hopak-host` lib (68/68) passed |
| `cargo deny check` | **PASS** | `advisories ok, bans ok, licenses ok, sources ok` (zero new external crates) |
| `cargo +1.95 check --workspace --all-targets` | **PASS** | MSRV 1.95 verified across all workspace crates and targets |
| `hopakd` single-backend feature matrices | **PASS** | `backend-kernel` and `backend-quinn` both pass `clippy -D warnings` + MSRV 1.95 `check` |
| `ios/spoke-engine` feature matrices | **PASS** | `default` (56), `backend-gotatun` (51), `backend-quinn` (48) — 155/155 tests passed |
| Miri (`-Zmiri-tree-borrows -Zmiri-strict-provenance`) | **PASS** | `hopak-ffi`: 6/6 tests passed (118 s) |

### 7.2 Real-Kernel Namespace Suites (`unshare -Urn`)

| Suite | Result | Timing | Notes |
|---|---:|---:|---|
| `crates/hopak-host/netns-test.sh` | **41 / 41 PASS** | 77 s | Includes all 5 real-kernel `defense_*` nftables/netlink/NFLOG tests |
| `crates/hopak-kernel/tests/run-netns.sh` | **13 / 13 PASS** | 23.0 s | Kernel WireGuard C1–C5 contract |
| `tests/m1-netns.sh` | **9 / 9 PASS** | 92 s | Milestone 1 criteria 1–4 end-to-end |

### 7.3 Rootless Docker E2E Attack Simulation Lab (`tests/docker/defense.sh`)

All **19 / 19** checks passed (`0` failures, `129 s` total duration, `defense = enforce`, `defense_allow_lan = false`, RFC 5737 subnets `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`):

| Scenario | Baseline | Under Live Attack | Kernel Defense Counters | Result |
|---|---:|---:|---:|---|
| **S1a: Kernel WireGuard (`51821`) single-IP flood** | 2,645.3 Mbps · 0.693 ms RTT | 2,484.7 Mbps (93.9%) · 0.611 ms RTT | `defense_ban_drop_v4` +23,987 pkts | **PASS** (auto-banned in `@udp_ban_v4`) |
| **S1b: PQC QUIC CNSA 2.0 (`51822`) single-IP flood** | 2,188.0 Mbps · 0.455 ms RTT | 2,175.1 Mbps (99.4%) · 0.301 ms RTT | `defense_ban_drop_v4` +12,266 pkts | **PASS** (auto-banned in `@udp_ban_v4`) |
| **S2: Spoofed active-peer IP / shared CGNAT** | — | 0% ping loss, peer never banned | `defense_soft_drop` +509 pkts | **PASS** (zero self-DoS) |
| **S3: 240-source RFC 5737 random-IP spray** | — | Peer 0 drops while Flood Mode armed | `defense_flood_drop_51822` +109,740 pkts | **PASS** (armed & disarmed cleanly) |
| **S4: CLI, Status, Metrics & Bugreport Hygiene** | — | 7/7 checks | Zero raw IP labels in metrics/status/bugreport | **PASS** (`status`/`bans`/`ban`/`unban`) |
| **S5: Non-destructive `nft` reload + panic audit** | — | `@udp_ban_v4` preserved across `device add/rm` | Zero daemon panics across `hub` & `box2` | **PASS** |

### 7.4 Sustained High-PPS Load Benchmark (`spikes/s8-defense-load`, `--release` full mode)

| Benchmark | Measured Result | Gate / Budget | Status |
|---|---|---|---:|
| **Ring-1 100,000-source random-IP spray** | **14,852 ops/s** · p50 `69.6 µs` / p95 `73.8 µs` / p99 `86.3 µs` · Flood Mode armed at source **#128 (`87 µs`)** · peak tracked `4,096 / 4,096` · heap delta `348.41 KiB` (peak `404.84 KiB`) · IPv6 `/64` escalation + clean disarm | Bounded O(1) cap `4,096` | **PASS** |
| **`FastDropCache` banned IPv4 `/32` drop (1,024 entries)** | **58.05 Mpps** (`17.23 ns/pkt`, 2,000,000 / 2,000,000 drops) | Pre-GMAC drop path | **PASS** |
| **`FastDropCache` banned IPv6 `/128` drop (1,024 entries)** | **43.30 Mpps** (`23.10 ns/pkt`, 2,000,000 / 2,000,000 drops) | Pre-GMAC drop path | **PASS** |
| **`FastDropCache` banned IPv6 `/64` IID-rotation drop** | **24.59 Mpps** (`40.67 ns/pkt`, 2,000,000 / 2,000,000 drops) | Pre-GMAC drop path | **PASS** |
| **`FastDropCache` clean IPv4 / IPv6 pass-through** | **36.21 Mpps** (`27.62 ns/pkt`) IPv4 · **22.69 Mpps** (`44.07 ns/pkt`) IPv6 | Zero false drops | **PASS** |
| **Live CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87`) tunnel under 4-socket flood** | Baseline **1,934.7 Mbps** (`188.9 kpps`, RTT p50 `35 µs` / p99 `317 µs`) -> Under **2,215,264-pkt** flood: **969.2 Mbps** (`94.6 kpps`, **6,000 / 6,000** delivered, RTT p50 `1,553 µs` / p99 `1,671 µs`); **4/4** attackers auto-banned in **1 ms**; **2,211,161** pre-GMAC drops (`99.81%`); peer never banned | 100% peer delivery, zero self-DoS | **PASS** |
| **Spoofed active-peer IP resilience** | **84,192** spoofed packets -> **25,665** known-peer reject batches ignored, **0** bans installed, **200 / 200** peer probes delivered (RTT p50 `29 µs` / p99 `43 µs`) | 0 bans, 100% probes | **PASS** |
| **Mobile `DefenseConfig::mobile()` + `ShedMemory` (10,000-IP flood)** | Idle `0.13 KiB` -> Under flood **`36.14 KiB`** (peak **`39.02 KiB`**) -> Post-shed **`23.34 KiB`**; tracked `256 -> 64`, active bans preserved `32 -> 32` | `< 128 KiB` gate (`0.25%` of 50 MiB iOS limit) | **PASS** |
