# Hopak Edge Shield: Home Perimeter Router Security, Remote Exit Routing, Ad-Blocking & Threat Monitoring

Date: 2026-12-05
Status: Approved Architecture Specification (Waves 1–3 planned; see §10)
Scope: Running a Linux Hopak node as the **first-hop perimeter router** between an **Xfinity** WAN connection and an **Eero** Wi-Fi mesh, spanning Ring 0 (`hopak-proto`, `hopak-policy`), Ring 1 (`hopak-core::edge`, `hopak-core::edge_dns`, `hopak-core::threat`), Ring 2 (`hopak-host`, `hopak-kernel`, `hopak-quinn`), and Ring 3 (`hopakd`, `hopak`).

> [!NOTE]
> All IP addresses and hostnames in this document use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), RFC 6598 (`100.80.7.0/24`), RFC 4193 (`fd5e:1c2b:3a49::/48`), RFC 1918 private LAN examples (`192.168.50.0/24`, `172.16.87.0/30`), and RFC 2606 (`exit-west.example.net`, `vpn.provider.example`).

---

## 0. Executive Summary

Hopak already enforces cryptographic silence and pre-conntrack adaptive UDP port defense on its outer tunnel ports (`DESIGN.md` §5.9, `designs/udp-port-defense-firewall.md`), plus internet exit for stock WireGuard spokes (`DESIGN.md` §8.3, §9.1, row 138). **Hopak Edge Shield** extends Hopak to act as a hardened **first-hop home router** sitting physically between an ISP modem (**Xfinity**) and a consumer Wi-Fi mesh (**Eero**), delivering four integrated capabilities with **zero new external crates** and **zero new systemd capabilities**:

1. **First-Hop WAN & LAN Perimeter Security (`table inet hopak-edge`):**
   - Default-deny stateful WAN perimeter with pre-conntrack martian/bogon and invalid-TCP-flag drops (`raw` hook, priority `-300`), strict LAN ingress anti-spoofing, zero UPnP/NAT-PMP exposure, and zero-trust LAN-to-mesh isolation (home Wi-Fi/IoT devices cannot reach Hopak mesh nodes or control ports unless explicitly authorized in the owner-signed policy).
   - Kernel-enforced outbound Threat IP blocklists (`@edge_threat_v4`/`@edge_threat_v6`, updated atomically over `NETLINK_NETFILTER`), egress hygiene (`TCP/25`, `TCP/UDP 135-139, 445` dropped), and reply-direction stateful enforcement so newly blocked threats or quarantined devices are cut on their very next outbound packet.
2. **Dual-Upstream Remote Exit Routing (Hopak Exit Nodes + Third-Party WireGuard Providers) & Configurable Fail Mode:**
   - **Hopak Exit Node (`hpk0`):** Owner-signed `Roles::EXIT` (`1 << 4`) and `Member.allowed_exits` (`cap = 4`) in the `Roster`, carrying home traffic over kernel WireGuard or CNSA 2.0 PQC QUIC (`hopak-quinn` with `IFF_VNET_HDR` offload). Compromised coordinator or ISP cannot hijack the exit endpoint.
   - **Third-Party WireGuard Upstream Seam (`hpk-ext0`):** Dedicated isolated kernel WireGuard interface for commercial WireGuard providers (e.g., Mullvad, Proton, IVPN), reusing `hopak-kernel`'s `WgBackend` with `ZeroizeOnDrop` key storage in `/var/lib/hopak/ext-exits/<name>.key` (0600 root). Completely isolated from `hpk0` mesh keys and mesh routing.
   - **Fail-Open Default + Configurable Fail-Closed Kill Switch:** Defaults to `fail_mode = "open"` so household internet keeps flowing cleanly over Xfinity if all remote exits go down — **while retaining 100% of WAN firewalling, Threat IP blocking, LAN-to-mesh isolation, DNS ad-blocking & malware sinkholing, DoT encrypted DNS over WAN, and threat monitoring**, with automatic return to the exit tunnel on recovery. Operators who want zero cleartext leakage select `fail_mode = "closed"` (hard kernel kill switch with optional timed `hopak edge fail-open --ttl`).
3. **Network-Wide DNS Ad-Blocking, Tracker Blocking & Malware Sinkholing (`hopak-core::edge_dns`):**
   - Packed reverse-label suffix-trie `DomainFilter` in Ring 1 (`~8 MiB` RAM for 300k domains, `~250 ns` zero-alloc lookup, hard cap `500_000` domains).
   - Blocks ads, trackers, IoT telemetry, malware, phishing, C2, cryptominers, **CNAME-cloaked trackers**, and **DNS rebinding attempts**; transparently intercepts hardcoded LAN plaintext port-53 queries (`DNAT -> lan_if:53`), optionally blocks DoT (`853`) and known DoH endpoints, and forwards upstream queries over encrypted DoT (`rustls`, already in workspace) or in-mesh DNS via the active exit tunnel.
   - Instant household ergonomics: `hopak edge dns pause 10m` pauses ads/trackers temporarily while keeping malware/phishing/C2 and rebinding protection 100% enforced.
4. **Real-Time Behavioral Threat Monitoring & Eero-Aware Containment (`hopak-core::threat`):**
   - Ring-1 sans-IO correlation engine combining `nflog` group `89` (`hopak-host::EdgeNflogReader`), `NFT_MSG_GETOBJ` counter polling, Edge DNS threat/anomaly events, and §5.9 `UdpDefense` alerts.
   - Separates ad-block telemetry from real security threats; detects **DGA / high-entropy NXDOMAIN bursts**, **DNS tunneling**, **outbound port scans**, and **periodic C2 beaconing** inside bounded memory (`BTreeMap` + fixed ring buffers).
   - Supports **both Eero Bridge Mode** (`lan_topology = bridge`: full per-device visibility, per-device bypass, and per-client `@edge_quarantine_v4` containment) **and Eero Automatic/Router Mode** (`lan_topology = nat_downstream`: zero-touch drop-in transit subnet with hard guard disabling IP quarantine against Eero's NAT IP so one bad IoT device can never blackhole the house).

---

## 1. Physical Topology & Xfinity / Eero Integration

### 1.1 Deployment Topology

```mermaid
flowchart LR
    Internet(["Internet"])
    subgraph RemoteHopak["Remote Hopak Exit (Roles::EXIT)"]
        Exit["VPS / Remote Linux<br/>hpk0 (WG 51821 / PQC QUIC 51822)<br/>@exit_blocked_v4/v6 + SNAT"]
    end
    subgraph ThirdParty["Optional Third-Party WG VPN"]
        ExtVPN["Mullvad / Proton / IVPN<br/>Dedicated hpk-ext0 (isolated)"]
    end
    subgraph ISP["Xfinity"]
        Modem["Xfinity DOCSIS Modem<br/>(Bridge Mode recommended)"]
    end
    subgraph EdgeBox["Linux Box: Hopak Edge Shield (Roles::EDGE)"]
        WAN["wan_if (eth0)<br/>DHCPv4 / DHCPv6-PD"]
        Raw["raw_prerouting (-300)<br/>WAN bogons + §5.9 UDP Defense"]
        Hpk0["hpk0 (Mesh + Hopak Exit)"]
        Ext0["hpk-ext0 (3rd-Party WG Exit)"]
        EdgeFW["inet hopak-edge<br/>Firewall, Threat IPs, MSS clamp,<br/>Fail-Open/Closed Switch, DNS DNAT"]
        EdgeDNS["hopakd Edge DNS (lan_if:53)<br/>Ad-block + Malware + CNAME + Rebind"]
        ThreatMon["Ring-1 ThreatMonitor<br/>nflog 89 + counters + DGA/Tunnel/Beacon"]
        LAN["lan_if (eth1)<br/>192.168.50.1/24 (Bridge)<br/>or 172.16.87.1/30 (Drop-in)"]
    end
    subgraph Home["Home Network"]
        Eero["Eero Wi-Fi Mesh<br/>(Bridge Mode OR Router Mode)"]
        Devices["Laptops, Phones, Smart TVs, IoT"]
    end

    Internet <--> Exit
    Internet <--> ExtVPN
    Internet <--> Modem
    Modem <-->|"Xfinity WAN"| WAN
    WAN <-->|"Outer UDP (main table)"| Hpk0
    WAN <-->|"Outer WG UDP (main table)"| Ext0
    Hpk0 <-->|"Encrypted Tunnel"| Exit
    Ext0 <-->|"Encrypted WG Tunnel"| ExtVPN
    WAN --> Raw --> EdgeFW
    LAN <--> EdgeFW
    EdgeFW <-->|"Active Exit (table 87)"| Hpk0
    EdgeFW <-->|"Active Exit (table 87)"| Ext0
    EdgeFW -.->|"Fail-Open fallback (protected!)"| WAN
    LAN <-->|"Port 53 / DNAT"| EdgeDNS
    EdgeDNS -->|"SO_MARK -> table 87 (or DoT via WAN in fail-open)"| EdgeFW
    EdgeFW -.->|"nflog 89 + counters"| ThreatMon
    EdgeDNS -.->|"Threat/DGA/Ad events"| ThreatMon
    LAN <--> Eero <--> Devices
```

### 1.2 Eero Wi-Fi Modes (`LanTopology`)

Both Eero modes are first-class citizens via `lan_topology` in `/var/lib/hopak/edge.toml`:

| Aspect | `lan_topology = "bridge"` (Eero Bridge Mode — **Recommended**) | `lan_topology = "nat_downstream"` (Eero Router Mode — **Drop-In**) |
|---|---|---|
| **Eero setup** | Eero App -> Settings -> Network Settings -> DHCP & NAT -> **Bridge** | Zero Eero changes (stock Eero DHCP/NAT) |
| **`lan_if` subnet** | Home LAN CIDR (e.g., `192.168.50.1/24`) | Transit `/30` or `/29` (e.g., `172.16.87.1/30`, Eero WAN `.2`) |
| **DHCPv4** | Host `systemd-networkd` DHCPServer or `dnsmasq --port=0` assigns Hopak's `lan_if` IP as gateway + DNS (`hopakd` keeps port 53) | Same lightweight DHCP issuing one lease to Eero WAN |
| **Per-device attribution** | Full per-client IP & MAC attribution (via netlink neighbor watch) | All Wi-Fi traffic originates from Eero's WAN IP (`172.16.87.2`) |
| **Per-device DNS/Bypass** | Per-IP/CIDR ad-block profiles & WAN bypass exceptions | Home-wide profile only |
| **Auto-quarantine** | Quarantines offending client IP in `@edge_quarantine_v4` (`1 h` default) | **Hard-disabled against LAN source IP** (prevents blackholing whole house); blocks offending **destination** IP in `@edge_threat_v4` (bounded TTL) + raises `Critical` alert |
| **Eero Cloud Control** | Eero APs reach Eero cloud over HTTPS 443 cleanly through exit or fail-open | Same |

### 1.3 Xfinity-Specific Traps & Mitigations

1. **Native Dual-Stack IPv6 (DHCPv6-PD) Leak Trap:**
   - Xfinity delegates native global IPv6 prefixes. If Hopak tunnels IPv4 while advertising Xfinity IPv6 to LAN, Happy Eyeballs routes ~70% of modern traffic straight out Xfinity in cleartext.
   - **Solution (`ipv6_mode`):**
     - `block_lan_leak` (default when active exit is IPv4-only): Hopak does not delegate global IPv6 onto `lan_if`, blocks LAN->WAN IPv6 in `inet hopak-edge` while an exit is active, and replies with `icmpv6 admin-prohibited` so Happy Eyeballs falls back to the IPv4 exit tunnel in `< 50 ms`. (In `fail_mode = "open"` degraded mode, IPv4 flows via Xfinity cleanly and IPv6 stays consistently blocked or optionally opened if `fail_open_ipv6 = true`.)
     - `tunnel`: Routes IPv6 through a dual-stack Hopak Exit Node or dual-stack `hpk-ext0` provider with `::/0` in table `87` and NAT66/masquerade on egress.
2. **Xfinity Modem UI (`192.168.100.1`):**
   - Optional narrow opt-in (`allow_modem_ui = true`, `modem_ip = 192.168.100.1`) restricted strictly to `@edge_admin_v4` + TCP `{ 80, 443 }`, bypassing table `87` via a `/32` host route in `main`.
3. **Xfinity WAN DHCP Churn / Modem Reboot:**
   - `hopak-host::LinkMonitor` detects WAN changes; `PathManager` re-probes static Hopak exit endpoints within `1.5 s` and refreshes `hpk-ext0` endpoints. `inet hopak-edge` stays loaded atomically throughout.
4. **Boot-Time Leak Window (in `fail_mode = "closed"`):**
   - `hopakd` keeps `lan_if` forwarding `0` until `inet hopak-edge` and table `87` are loaded ("under the table" invariant, matching `crates/hopak-host/src/forwarding.rs`). For strict `fail_mode = "closed"` boxes with static `ip_forward = 1`, `hopak edge setup` installs a lightweight `hopak-edge-boot.service` (`Before=network-pre.target`) loading a pre-start drop stub replaced atomically when `hopakd` starts.
5. **Gigabit Throughput & PMTUD Blackholes:**
   - Bidirectional TCP MSS clamping in `edge_forward` (`tcp flags syn tcp option maxseg size set rt mtu`, capping to `1240` v4 / `1220` v6 over `1280` MTU tunnels) + explicit ICMP `fragmentation-needed` / `packet-too-big` pass. Kernel WireGuard (`hpk0`/`hpk-ext0`) runs at multi-Gbps line rate; `hopak-quinn` leverages `IFF_VNET_HDR` GSO/GRO offload for CNSA 2.0 PQC tunneling.

---

## 2. Threat Model & Trust Boundaries

| Adversary | Capability | Edge Shield Protection | Honest Boundary |
|---|---|---|---|
| **Xfinity / On-Path ISP** | Sees outer WAN packets, can hijack plaintext DNS, log metadata, inject RSTs | **Zero visibility** into DNS queries, SNI, or destinations while an exit is active. Even during `fail_mode = "open"` fallback, Edge DNS resolves over **DoT (TLS 1.3)** so Xfinity still cannot read or spoof DNS. | In `fail_mode = "open"` fallback (or for explicit `@edge_bypass_*` devices), Xfinity sees destination IPs/SNI until an exit recovers. |
| **Internet Scanner / WAN Attacker** | Port scans, SYN floods, spoofed bogons, UDP floods on `51820`–`51823` | Pre-conntrack `edge_raw_pre` drops bogons/invalid TCP flags; §5.9 `raw_prerouting` drops outer UDP floods; stateful WAN `edge_input`/`edge_forward` drops all unsolicited inbound connections. | Line-rate volumetric floods exceeding Xfinity link capacity saturate the cable link upstream. |
| **Ad / Tracker / Malicious Web** | Ad networks, telemetry beacons, CNAME-cloaked trackers, phishing, DNS rebinding against Eero/NAS | Edge DNS sinkholes ad/tracker/malware domains (and CNAME targets) with `0.0.0.0`/`::` and rejects private-IP rebinding answers. | First-party in-stream ads served from the exact same hostname as content cannot be separated by DNS alone. |
| **Compromised Home IoT / Laptop** | C2 callbacks, DGA, DNS tunneling, port scanning, spam (`25`), SMB (`445`), probing Hopak mesh, hardcoded `8.8.8.8:53` / DoH | Hardcoded DNS transparently DNAT'd; DoT/DoH blocked; Threat IPs & C2 domains blocked; LAN->Mesh & LAN->Router blocked; behavioral detectors score & alert; auto-quarantined in Bridge Mode. | L2 east-west traffic between two Wi-Fi devices on one flat Eero SSID stays inside Eero's L2 switch (use Eero Guest Wi-Fi for untrusted IoT isolation). |
| **Compromised Coordinator** | Attempts to inject a rogue exit or alter policy | **Impossible for Hopak Exits:** `Roles::EXIT`, exit keys, and `allowed_exits` are owner-signed in the `Roster`. Third-party `hpk-ext0` profiles are local root-only config never controlled by the coordinator. | Can delay mesh roster sync (bounded by gossip + witnesses, `DESIGN.md` §10.3). |
| **Remote Exit / 3rd-Party VPN Provider** | Sees decrypted home internet egress | Cannot initiate inbound connections to LAN (stateful reply-only), cannot reach Hopak mesh (`hpk-ext0` is completely isolated from `hpk0`), and never learns internal LAN IPs (`192.168.50.x` is SNAT'd to mesh/tunnel IP). | Sees decrypted internet egress metadata (HTTPS/TLS still protects end-to-end payload). |

---

## 3. Dual-Upstream Exit Routing & Configurable Fail-Open / Fail-Closed

### 3.1 Upstream Type A: Owner-Signed Hopak Exit Node (`hpk0`)

1. **Ring-0 Schema Extensions (`crates/hopak-proto/proto/hopak/v1/objects.proto`):**
   - `Roles::EXIT = 1 << 4` (`16`): Member may forward internet exit traffic for authorized mesh members.
   - `Roles::EDGE = 1 << 5` (`32`): Member operates as a site/home edge router.
   - `Member.allowed_exits` (`repeated uint32 allowed_exits = 9;`): Ordered priority list of `Roles::EXIT` `node_id`s that this member may route through (empty = no member exit grant; zero wire overhead for existing rosters).
   - **Capability `cap = 4`** (`DESIGN.md` §13.2; increments from row 162's `cap = 3`). `hopak admin` refuses to assign `Roles::EXIT` or `allowed_exits` referencing a node with live `NodeRecord.cap < 4`.
2. **SNAT-on-`hpk0` Elegance:**
   - Edge masquerades LAN packets leaving `hpk0` to Edge's own mesh IP (`100.80.7.N` / `fd5e:...::N`).
   - Exit Node `E` already has `100.80.7.N/32` in `AllowedIPs`! `E` checks `netmap.member_exits()` (members whose `allowed_exits` includes `E`), enforces `E`'s hardened `@exit_blocked_v4`/`@exit_blocked_v6` (blocking `169.254.169.254` cloud metadata, RFC 1918, loopback, `mesh4`, and `E`'s connected prefixes), and masquerades out `E`'s WAN.
   - Zero home LAN subnets ever enter `Roster` or `AllowedIPs`; zero prefix collisions across multiple sites.
3. **Disjoint `AllowedIPs` Swap:**
   - Only the single active Hopak Exit Peer holds `0.0.0.0/0` (and optional `::/0`) in `hpk0`'s `AllowedIPs`. Specific mesh `/32`, `/128`, and relay `/64` prefixes win via longest-prefix match. Switching from Exit A to Exit B uses `hopak-core::diff`'s existing shrink-before-grow order (`DESIGN.md` §12.2).

### 3.2 Upstream Type B: Third-Party WireGuard Provider Seam (`hpk-ext0`)

Commercial WireGuard providers (Mullvad, Proton, IVPN, WireGuard VPS without `hopakd`) issue a provider-assigned private key, tunnel IP (e.g., `10.64.12.34/32`), peer public key, optional PSK, and `endpoint:port`.

- **Dedicated Kernel Interface `hpk-ext0`:**
  - Managed via `hopak-kernel` (`WgBackend` trait) completely separate from `hpk0` and `hpk-gw0`.
  - **Key safety:** Private key and optional PSK stored in `/var/lib/hopak/ext-exits/<name>.key` (mode `0600` root, `ZeroizeOnDrop` in memory, redacted `Debug`, never enters `Roster`, `coord`, or `bugreport`).
  - **Strict isolation in `inet hopak-edge`:** `hpk-ext0` is permitted to exchange traffic **only** with `lan_if` (stateful reply-only from `hpk-ext0 -> lan_if`) and router-originated marked Edge DNS sockets. `hpk-ext0 <-> hpk0` and `hpk-ext0 <-> hpk-gw0` are **unconditionally dropped**.
  - **Health probing:** Because third-party WireGuard endpoints do not run Hopak's UDP `8766` in-band protocol, `hopakd` monitors `hpk-ext0` liveness using a combination of WireGuard `snapshot()` handshake freshness (`< 180 s`), `rx_bytes` delta, and a lightweight periodic encrypted DNS/TCP health probe bound to `hpk-ext0` (`SO_BINDTODEVICE`, every `10 s` idle / `3 s` suspect).
- **Unified Priority List:** An operator can mix Hopak Exit Nodes and third-party WireGuard profiles in one priority list (e.g., `exits = ["hopak:vps-west", "ext:mullvad-us-sea", "hopak:vps-east"]`) and switch live with `hopak edge exit select <id>`.

### 3.3 Zero-Loop Policy Routing (`hopak-host::policy_route`)

All policy routes use protocol `87`, routing table `87`, and firewall mark mask `0x00ff_0000`:

```text
# Policy rules (rtnetlink, removed cleanly on withdraw):
1000: from all lookup main suppress_prefixlength 0                      # Specific routes: LAN, mesh4, ula, relay /64, optional modem /32
1050: from all iif <lan_if> fwmark 0x00870000/0x00ff0000 lookup main    # Explicit per-device WAN bypass -> Xfinity (main)
1100: from all iif <lan_if> lookup 87                                   # Home LAN -> Exit table 87 (or main when table 87 has no default)
1110: from all fwmark 0x00870001/0x00ff0000 lookup 87                   # hopakd Edge DNS upstream -> Exit table 87

# Routing table 87 (proto 87, dynamically updated by EdgeRouter):
# - Active Hopak Exit:        default dev hpk0 mtu 1280 advmss 1160
# - Active 3rd-Party WG Exit: default dev hpk-ext0 mtu 1280 advmss 1160
# - Fail-Open Degraded:       table 87 emptied -> falls through rule 1100 to main (Xfinity WAN)
# - Fail-Closed Kill Switch:  unreachable default (proto 87) + nft hard reject
```

Outer WireGuard/QUIC sockets on the router (`51820`–`51823` and `hpk-ext0`'s UDP port), Xfinity DHCP/DHCPv6, and NTP are host-originated and unmarked -> they never match rules `1050`/`1100`/`1110` -> they always route cleanly through `main` -> `wan_if` with **zero routing loops**.

### 3.4 Fail-Open Default & Fail-Closed State Machine (Ring 1: `hopak-core::edge`)

```mermaid
stateDiagram-v2
    [*] --> Init: EdgeRouter::new(cfg)
    Init --> ActiveExit: First healthy exit selected (Hopak or ext)
    Init --> FailOpenDegraded: No exit ready AND fail_mode == Open
    Init --> FailClosed: No exit ready AND fail_mode == Closed

    ActiveExit --> Suspect: Active exit probe missed (2 consecutive / 6s)
    Suspect --> ActiveExit: Probe recovered
    Suspect --> FailingOver: Unhealthy > failover_grace (15s) AND standby exit healthy
    FailingOver --> ActiveExit: Switch table 87 + AllowedIPs to standby exit

    Suspect --> FailOpenDegraded: Unhealthy > failover_grace (15s) AND no standby AND fail_mode == Open
    Suspect --> FailClosed: Unhealthy > failover_grace (15s) AND no standby AND fail_mode == Closed

    FailOpenDegraded --> ActiveExit: Any configured exit healthy for recovery_hold (15s)
    FailClosed --> ActiveExit: Any configured exit healthy for recovery_hold (15s)

    FailClosed --> EmergencyFailOpen: Operator `hopak edge fail-open --ttl`
    EmergencyFailOpen --> ActiveExit: Any configured exit healthy
    EmergencyFailOpen --> FailClosed: TTL expired AND still no exit
```

**What stays 100% ACTIVE during `FailOpenDegraded` (Default Fail-Open):**
- Full WAN inbound default-deny firewall + pre-conntrack bogons + §5.9 UDP defense.
- Full LAN-to-Mesh zero-trust isolation (mesh nodes & control ports remain sealed).
- Full `@edge_quarantine_v4` & `@edge_threat_v4`/`v6` blocking, egress hygiene (`25`, `135-139`, `445`), and port-scan monitoring.
- Full DNS ad-blocking, tracker/CNAME blocking, malware sinkholing, DNS rebinding protection, and transparent port-53 interception — with Edge DNS seamlessly using **encrypted DoT (`rustls` TLS 1.3)** over `wan_if` so Xfinity still cannot inspect or hijack DNS!
- Prominent `DEGRADED (FAIL-OPEN: XFINITY DIRECT)` indicator in `hopak edge status`, `hopak dash`, and `hopak metrics`, plus automatic zero-touch restoration into the exit tunnel as soon as any exit recovers for `15 s`!

---

## 4. Perimeter Firewall Architecture (`table inet hopak-edge`)

Dedicated table `inet hopak-edge` (non-destructive atomic reloads via `nft -f -`, live dynamic sets mutated over `NETLINK_NETFILTER` via `hopak-host::nft_batch`, leaving `inet hopak` and `@pinned`/`@udp_ban_*` completely untouched):

### 4.1 Dynamic & Static Sets

| Set | Type & Flags | Capacity | Purpose |
|---|---|---|---|
| `@wan_bogon_v4` / `@wan_bogon_v6` | `ipv4_addr`/`ipv6_addr`, `interval` | Fixed | RFC 1918, loopback, CGNAT, link-local, multicast dropped on `wan_if` in `raw` |
| `@edge_threat_v4` / `@edge_threat_v6` | `ipv4_addr`/`ipv6_addr`, `interval`, `timeout` | `65_536` | Feed-sourced C2/botnet/ransomware IPs + temporary dynamic destination blocks |
| `@edge_quarantine_v4` | `ipv4_addr`, `timeout` | `1_024` | Quarantined LAN client IPs (Bridge Mode only) |
| `@edge_bypass_v4` | `ipv4_addr`, `interval` | `256` | Explicit per-device split-tunnel WAN bypass list |
| `@edge_admin_v4` | `ipv4_addr`, `interval` | `64` | LAN admin IPs allowed SSH / optional modem UI access |
| `@edge_dns_bypass_v4` | `ipv4_addr`, `interval` | `64` | Explicit LAN IPs exempt from port-53 DNAT / DoT / DoH enforcement |
| `@edge_doh_v4` / `@edge_doh_v6` | `ipv4_addr`/`ipv6_addr`, `interval` | `2_048` | Known public DoH server IPs (optional block to stop DNS filter bypass) |
| `@edge_fail_open_active` | `inet_service` (sentinel element `1`) | `1` | Netlink-toggled fail-open gate (zero `nft` fork on exit outage/recovery!) |

### 4.2 Chain & Rule Outline

```text
table inet hopak-edge {
    chain edge_raw_pre {
        type filter hook prerouting priority raw; policy accept;
        # Drop invalid TCP flag combos (Null, Xmas, SYN+FIN, SYN+RST) pre-conntrack
        tcp flags & (fin|syn|rst|psh|ack|urg) == 0 drop
        tcp flags & (fin|syn) == (fin|syn) drop
        tcp flags & (syn|rst) == (syn|rst) drop
        # WAN anti-spoof / bogons (skipped if wan_if itself sits behind an RFC1918 ISP gateway!)
        iifname $WAN_IF ip saddr @wan_bogon_v4 counter name edge_wan_bogon_drop drop
        iifname $WAN_IF ip6 saddr @wan_bogon_v6 counter name edge_wan_bogon_drop drop
        # LAN ingress anti-spoofing (only allow LAN CIDR or DHCP 0.0.0.0)
        iifname $LAN_IF ip saddr != { $LAN_CIDR, 0.0.0.0 } counter name edge_lan_spoof_drop drop
    }

    chain edge_prerouting_nat {
        type nat hook prerouting priority dstnat; policy accept;
        # Transparently intercept hardcoded LAN plaintext DNS (UDP/TCP 53) -> Hopak Edge DNS
        iifname $LAN_IF ip daddr != $LAN_GW_IP ip saddr != @edge_dns_bypass_v4 meta l4proto { udp, tcp } th dport 53 counter name edge_rogue_dns_dnat redirect to :53
    }

    chain edge_mangle_pre {
        type filter hook prerouting priority mangle; policy accept;
        # Mark explicit bypass LAN clients so policy rule 1050 routes them to main (Xfinity WAN)
        iifname $LAN_IF ip saddr @edge_bypass_v4 meta mark set (meta mark & 0xff00ffff) | 0x00870000
    }

    chain edge_input {
        type filter hook input priority filter - 10; policy accept;
        iifname != { $WAN_IF, $LAN_IF, "hpk-ext0" } return
        ct state invalid drop
        ct state { established, related } accept
        # hpk-ext0: NEVER accept unsolicited connections to the router itself
        iifname "hpk-ext0" drop
        # WAN: DHCP client, scoped PMTUD/NDP, and Hopak outer UDP tunnel ports (protected by §5.9 raw_prerouting)
        iifname $WAN_IF udp sport 67 udp dport 68 accept
        iifname $WAN_IF ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
        iifname $WAN_IF icmp type { destination-unreachable, time-exceeded } accept
        iifname $WAN_IF icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        iifname $WAN_IF udp dport @edge_outer_tunnel_ports accept
        iifname $WAN_IF counter name edge_wan_in_drop goto edge_log_wan_drop
        # LAN: DHCP server, Edge DNS, ICMP echo, optional admin SSH
        iifname $LAN_IF udp dport 67 accept
        iifname $LAN_IF meta l4proto { udp, tcp } th dport 53 accept
        iifname $LAN_IF icmp type echo-request limit rate 20/second accept
        iifname $LAN_IF ip saddr @edge_admin_v4 tcp dport 22 accept
        iifname $LAN_IF counter name edge_lan_in_drop drop
    }

    chain edge_forward {
        type filter hook forward priority filter - 10; policy accept;
        iifname != { $LAN_IF, $WAN_IF, "hpk-ext0" } oifname != { $LAN_IF, $WAN_IF, "hpk-ext0" } return
        ct state invalid counter name edge_invalid_drop drop

        # Strictly isolate hpk-ext0 from Hopak mesh interfaces
        iifname "hpk-ext0" oifname { "hpk0", "hpk-gw0" } drop
        iifname { "hpk0", "hpk-gw0" } oifname "hpk-ext0" drop

        # Bidirectional TCP MSS clamping across tunnel interfaces
        iifname $LAN_IF oifname { "hpk0", "hpk-ext0" } tcp flags syn tcp option maxseg size set rt mtu
        iifname { "hpk0", "hpk-ext0" } oifname $LAN_IF tcp flags syn tcp option maxseg size set rt mtu

        # Quarantine BEFORE stateful shortcut (cuts live compromised sessions on next packet!)
        iifname $LAN_IF ip saddr @edge_quarantine_v4 counter name edge_quarantine_drop goto edge_log_quarantine_drop
        oifname $LAN_IF ip daddr @edge_quarantine_v4 drop

        # Reply-direction stateful shortcut (Hopak invariant: narrowing rules cuts open flows!)
        ct state related accept
        ct state established ct direction reply accept

        # Default-deny unsolicited inbound from WAN, hpk0, or hpk-ext0 into LAN
        iifname $WAN_IF oifname $LAN_IF counter name edge_wan_fwd_drop goto edge_log_wan_drop
        iifname { "hpk0", "hpk-ext0" } oifname $LAN_IF counter name edge_tunnel_in_drop drop

        # LAN -> Mesh zero-trust isolation
        iifname $LAN_IF ip daddr $MESH4_CIDR goto edge_lan_to_mesh
        iifname $LAN_IF ip6 daddr $MESH6_ULA goto edge_lan_to_mesh

        # Outbound Threat IP blocklist (runs BEFORE exit tunnel AND BEFORE fail-open/bypass!)
        iifname $LAN_IF ip daddr @edge_threat_v4 counter name edge_threat_ip_drop goto edge_log_threat_ip
        iifname $LAN_IF ip6 daddr @edge_threat_v6 counter name edge_threat_ip_drop goto edge_log_threat_ip

        # Egress hygiene & DoT/DoH leak prevention
        iifname $LAN_IF tcp dport { 25, 135-139, 445 } counter name edge_egress_drop goto edge_log_egress_drop
        iifname $LAN_IF udp dport { 135-139, 445 } counter name edge_egress_drop goto edge_log_egress_drop
        iifname $LAN_IF tcp dport 853 ip saddr != @edge_dns_bypass_v4 counter name edge_dot_block goto edge_log_dot_block
        iifname $LAN_IF meta l4proto { tcp, udp } th dport 443 ip daddr @edge_doh_v4 ip saddr != @edge_dns_bypass_v4 counter name edge_doh_block reject with icmpx admin-prohibited

        # Per-client outbound port-scan / SYN-burst telemetry meter (feeds Ring-1 ThreatMonitor via nflog 89)
        iifname $LAN_IF ct state new meter edge_lan_new_rate size 2048 { ip saddr limit rate over 60/second burst 120 packets } goto edge_log_scan_trip

        # Explicit per-device WAN bypass (protected by all security rules above!)
        iifname $LAN_IF oifname $WAN_IF ip saddr @edge_bypass_v4 counter name edge_bypass_pass accept

        # Fail-Open Degraded Gate (populated via NETLINK_NETFILTER ONLY when fail_mode == open & no exit up,
        # or during timed operator emergency fail-open; empty in ActiveExit and FailClosed!)
        iifname $LAN_IF oifname $WAN_IF 1 @edge_fail_open_active counter name edge_failopen_pass accept

        # Hard Kill Switch (reached whenever @edge_fail_open_active is empty!)
        iifname $LAN_IF oifname $WAN_IF counter name edge_killswitch_drop goto edge_log_killswitch_reject

        # Normal encrypted exit egress (Hopak hpk0 OR 3rd-party hpk-ext0)
        iifname $LAN_IF oifname { "hpk0", "hpk-ext0" } meta nfproto ipv4 counter name edge_exit_pass accept
        iifname $LAN_IF oifname { "hpk0", "hpk-ext0" } meta nfproto ipv6 reject with icmpv6 admin-prohibited
        drop
    }

    chain edge_postrouting_nat {
        type nat hook postrouting priority srcnat; policy accept;
        iifname $LAN_IF oifname { "hpk0", "hpk-ext0", $WAN_IF } masquerade
    }
}
```

> [!NOTE]
> **Xfinity Gateway-Mode Safety:** If the user's Xfinity modem is *not* in Bridge Mode and hands Hopak an RFC 1918 WAN address (e.g., `10.0.0.2/24` from an XB7/XB8), `hopak-host` automatically excludes `wan_if`'s connected subnet from `@wan_bogon_v4` so WAN DHCP and the upstream gateway remain reachable!

---

## 5. Network-Wide DNS Ad-Blocking, Tracker Blocking & Malware Sinkholing

### 5.1 Resolution Pipeline

1. **Listener (`hopakd`):** Binds UDP + TCP port `53` strictly on `lan_if`'s gateway IP (never `wan_if`, never overlapping `hpk0:53` mesh DNS). Uses existing `CAP_NET_BIND_SERVICE`.
2. **Parser (`hopak-core::dns` extended):** Pure, zero-panic wire parser supporting queries and responses up to EDNS0 `4096 B` (with dedicated fuzz target).
3. **Ring-1 `DomainFilter` (`hopak-core::edge_dns`):**
   - **Data structure:** Contiguous reverse-label byte arena (`example\0tracker\0ads`) + sorted `u32` offset table + `u16` `CategoryBits` (`ALLOWLIST`, `MALWARE`, `PHISHING`, `C2`, `CRYPTOMINER`, `ADS`, `TRACKERS`, `TELEMETRY`, `SOCIAL`, `ADULT`).
   - **Budget:** `~8 MiB` RAM for `300_000` domains, hard compile-time cap `MAX_BLOCKLIST_DOMAINS = 500_000`, zero heap allocations on lookup (`~250 ns`), atomic immutable swap on reload.
   - **Precedence:** `Operator Allowlist` > `Security (Malware/Phishing/C2/Miner)` > `Client Profile` > `Ad/Tracker/Telemetry`.
   - **Responses:** `0.0.0.0` (`A`), `::` (`AAAA`), `NOERROR` empty (`HTTPS`/`SVCB` — prevents Safari/Chrome retry storms), and `NXDOMAIN` for `use-application-dns.net` (Firefox DoH canary when `enforce_dns = true`).
   - **Pause control:** `hopak edge dns pause <duration>` pauses only privacy/ad categories (`ADS | TRACKERS | TELEMETRY | SOCIAL`), keeping security categories (`MALWARE | PHISHING | C2 | CRYPTOMINER`) and rebinding protection 100% active.
4. **Encrypted Upstream & Cache:**
   - Bounded LRU cache (`MAX_DNS_CACHE = 8192` entries, TTL clamped `30 s..3600 s`, stale-while-revalidate).
   - Cache misses resolve over **DNS-over-TLS (DoT, TCP 853 via existing `rustls` — zero new crates!)** with `SO_MARK = 0x00870001` (routes through table `87` into the active exit tunnel; in `FailOpenDegraded`, routes DoT directly via `wan_if` so Xfinity still cannot inspect or hijack DNS!). Optionally points to the Hopak Exit Node's in-mesh resolver.
5. **Response Inspection (`hopak-core::edge_dns::inspect`):**
   - **CNAME Cloaking Defense:** Every `CNAME` target in the upstream answer chain is checked against `DomainFilter`; if any hop is blocked, the response is replaced with `0.0.0.0`/`::` and recorded as `CnameCloakBlocked`.
   - **DNS Rebinding Protection:** If a public domain resolves to RFC 1918, `127/8`, `100.64/10`, `169.254/16`, `::1`, `fc00::/7`, `fe80::/10`, or Hopak's `mesh4`/`ula` (and is not in `rebind_allow_domains`, e.g., `plex.direct`), the response is refused (`REFUSED`) and emits a `High` `DnsRebindingAttempt` alert.
6. **Feed Supply-Chain Safety:**
   - Feeds (e.g., Hagezi Multi/TIF, OISD, StevenBlack, URLHaus, Spamhaus DROP/EDROP, Feodo C2) are fetched via `hopak edge feeds update` / systemd timer through the active tunnel, validated against `MAX_FEED_BYTES = 32 MiB`, checked against optional Ed25519 signature + critical-domain sanity check (never allowing a bad feed to block Hopak's own static endpoints or exit hostnames!), and atomically written to `/var/lib/hopak/edge-lists.bin` (`.tmp` -> `fsync` -> `rename`, retaining `.prev` last-known-good).

---

## 6. Real-Time Behavioral Threat Monitoring & Containment

### 6.1 Clean Separation: Security Threats vs. Ad-Block Telemetry

- **Ad/Tracker hits:** Aggregate counters + bounded heavy-hitter top-256 table (`hopak edge dns stats`, `hopak dash`). **Never** raise security threat alerts.
- **Security Threat Engine (`hopak-core::threat::ThreatMonitor`):** Deterministic sans-IO Ring-1 engine (`BTreeMap`/`BTreeSet`, fixed caps: `MAX_CLIENT_PROFILES = 512`, `MAX_THREAT_EVENTS = 2048`, `MAX_BEACON_TRACKERS = 1024`):

| Detector | Input Signal | Trigger Condition | Severity & Score |
|---|---|---|---|
| **C2 / Malware / Phishing DNS** | Edge DNS `DomainFilter` + CNAME check | Match on `C2`, `MALWARE`, `PHISHING`, `CRYPTOMINER` | `High`/`Critical` (`+30..+40`) |
| **Threat IP Contact** | `nflog` group `89` (`hpk:edge-threat`) | LAN packet to `@edge_threat_v4`/`v6` | `High` (`+40`) |
| **DNS Rebinding** | Edge DNS response inspector | Public domain returning private/loopback/mesh IP | `High` (`+30`) |
| **DGA Burst Detector** | Edge DNS `NXDOMAIN` telemetry | `>= 25` distinct high-entropy (fixed-point Shannon) `NXDOMAIN` SLDs in `60 s` per client | `High` (`+25`) |
| **DNS Tunneling Detector** | Edge DNS query telemetry | `> 50` unique subdomains of one base domain in `60 s` with mean QNAME `> 70 B` or high `TXT`/`NULL` rate | `High` (`+25`) |
| **Outbound Port Scan** | `nflog` group `89` (`hpk:edge-scan`) | Per-client `ct state new` rate `> 60/s burst 120` | `High` (`+20`) |
| **C2 Beaconing** | Fixed 8-sample interval ring per `(client, rare_dst)` | Periodic low-jitter intervals (CV `< 10%` across `>= 8` samples) | `Medium`/`High` (`+20`) |
| **Egress Hygiene / LAN->Mesh** | `nflog` group `89` | Outbound `TCP/25`, `SMB/445`, or LAN probing `mesh4`/`ula` | `Medium` (`+10`) |
| **New LAN Device (Bridge)** | Netlink neighbor monitor | First-seen MAC/IP on `lan_if` | `Low` (`+0`, informational) |
| **Outer UDP Defense (§5.9)** | Existing `UdpDefense` alerts | Bans / Flood Mode on WAN `51820`–`51823` | `Medium`/`High` (unified view) |

### 6.2 Decaying Score & Eero-Safe Containment

- Per-client score decays via integer right-shift half-life (`300 s`).
- When `score >= quarantine_threshold` (default `80`) and `mode == Enforce`:
  - **`LanTopology::Bridge`:** Emits `ThreatAction::QuarantineClient { ip, ttl: 1h }` -> installed atomically into `@edge_quarantine_v4` over `NETLINK_NETFILTER`, cutting active compromised flows on the very next packet. Operator can release anytime via `hopak edge unquarantine <ip>`.
  - **`LanTopology::NatDownstream` (Eero Router Mode):** **Never quarantines Eero's NAT IP.** Instead emits `ThreatAction::TempBlockDestination` (if a target IP is known) + `Critical` alert.
- **Privacy-respecting persistence:** Allowed DNS queries are **never** logged to disk. Threat events write to `/var/lib/hopak/edge-events.jsonl` (mode `0600`, rotating `16 MiB` x 2, `7 d` retention). `hopak metrics` exports closed-cardinality `hopak_edge_*` Prometheus counters (zero IP or domain labels).

---

## 7. Four-Ring Crate Design

| Ring | Crate | New / Updated Modules | New Crates |
|---|---|---|---|
| **0 (Pure Kernel)** | `hopak-proto` | `objects.proto` (`Roles::EXIT`, `Roles::EDGE`, `Member.allowed_exits`, `cap = 4`); `local.proto` (`EdgeStatus`, `EdgeThreats`, `EdgeClients`, `EdgeExitSelect`, `EdgeFailMode`, `EdgeDnsCmd`, `EdgeQuarantine`, `EdgeBypass`, `EdgeFeedsStatus`) | None |
| **0 (Pure Kernel)** | `hopak-policy` | Optional `lan:<group>` selector for explicit LAN->Mesh rules | None |
| **1 (Sans-IO Core)** | `hopak-core` | `src/edge/{mod.rs,config.rs,router.rs}`, `src/edge_dns/{mod.rs,trie.rs,rebind.rs,inspect.rs}`, `src/threat/{mod.rs,monitor.rs,dga.rs,beacon.rs}` | None (`#![forbid(unsafe_code)]`, sans-IO `clippy.toml`) |
| **2 (Adapters)** | `hopak-host` | `src/filter_edge.rs`, `src/policy_route.rs`, `src/edge_nflog.rs` (group `89`), `src/nft_batch.rs` (edge set & counter extensions), `src/doctor.rs` | None (`rtnetlink`/`rustix` already linked) |
| **2 (Adapters)** | `hopak-quinn` | Support `0.0.0.0/0` & `::/0` default-route peer matching in `PeerMuxState` | None |
| **3 (Composition)** | `hopakd`, `hopak` | `hopakd/src/edge/{mod.rs,ext_wg.rs,dns_server.rs,dot_upstream.rs,feeds.rs,audit.rs}`, `metrics.rs`; `hopak/src/{edge.rs,admin.rs,dash/}` | None (`rustls` already linked) |

---

## 8. CLI & `hopak dash` Surface

```bash
# Owner-signed Hopak Exit authorization (authority machine):
sudo hopak admin node set vps-west --role +exit
sudo hopak admin node set home-router --role +edge --allow-exit vps-west,vps-east

# Optional third-party WireGuard exit registration (local to home-router, root only):
sudo hopak edge ext add mullvad-sea --conf /path/to/mullvad.conf   # imports key to 0600, validates, never leaves host

# Edge router setup (default fail_mode = open, supports bridge or nat_downstream):
sudo hopak edge setup --wan eth0 --lan eth1 --eero-mode bridge --lan-cidr 192.168.50.1/24 [--fail-mode open|closed]

# Runtime controls & visibility:
hopak edge status                                 # WAN, Eero mode, active exit & RTT, fail-mode state, ad-block %, threats
hopak edge exit ls | select <id>                  # Switch live between Hopak exits and 3rd-party WG exits
hopak edge fail-mode open | closed                # Switch failover posture live
hopak edge threats [--severity high] [--follow]   # Live security threat stream (ad noise separated)
hopak edge clients                                # Per-device status (Bridge Mode): exit/bypass, threat score, ad %
hopak edge dns stats | pause 10m | allow <dom> | block <dom>
hopak edge feeds status | update
hopak edge quarantine <ip> [--ttl 1h] | unquarantine <ip>
hopak edge bypass add <ip> [--reason "..."] | rm <ip>
```

`hopak dash` adds a **Home Shield** tab displaying live WAN/Exit/Fail-Mode banner, packet/ad-block/cache gauges, per-device table, and live scrolling threat feed with one-key actions (`[e]` switch exit, `[p]` pause ad-block 5m, `[a]` allow domain, `[q]` quarantine/unquarantine, `[f]` toggle fail-mode).

---

## 9. Verification Strategy

1. **Sans-IO Ring 0–1 Unit & Property Tests:** Deterministic state-machine tests for `EdgeRouter` failover (`open` vs `closed`, Hopak + `hpk-ext0` priority), `DomainFilter` suffix trie + CNAME + rebinding, `ThreatMonitor` DGA/tunnel/beacon/quarantine + `NatDownstream` anti-self-DoS invariant, and bounded memory under 100k synthetic sources.
2. **Real-Kernel 4-Namespace E2E Rig (`tests/edge-netns.sh` in `unshare -Urn`, zero sudo):**
   - `client_ns` (behind virtual Eero) <-> `edge_ns` (Hopak Edge Shield) <-> `isp_ns` (simulated Xfinity) <-> `exit_ns` (Hopak Exit & mock 3rd-party WG exit) <-> `internet_ns`.
   - Verifies: encrypted exit routing (both `hpk0` and `hpk-ext0`), fail-open fallback with security rules & DoT intact, fail-closed zero-leak kill switch (IPv4 + IPv6), transparent port-53 DNAT ad/malware sinkholing, CNAME cloaking & DNS rebinding rejection, LAN-to-mesh isolation, Bridge Mode quarantine cutting live TCP flows, `NatDownstream` never quarantining Eero's IP, and `kill -9 hopakd` tunnel survival.
3. **Full Workspace Gate:** `.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv` + `cargo deny check` + `check-layers.py`.

---

## 10. Phased Implementation Roadmap

- **Wave 1 (Signed Exit, 3rd-Party WG Seam & Perimeter Firewall):** Ring 0 (`Roles::EXIT`/`EDGE`, `allowed_exits`, `cap = 4`), Ring 1 (`hopak-core::edge::EdgeRouter`), Ring 2 (`filter_edge.rs`, `policy_route.rs`, `hopak-quinn` `0.0.0.0/0`), Ring 3 (`hopakd` edge + `hpk-ext0` driver, `hopak edge setup/status/exit/fail-mode/bypass`), plus Wave 1 `tests/edge-netns.sh`.
- **Wave 2 (Edge DNS Ad-Blocking, Malware Sinkhole & Encrypted Upstream):** Ring 1 (`hopak-core::edge_dns`), Ring 3 (`hopakd` LAN DNS server, `rustls` DoT/in-mesh upstream, LRU cache, verified feed loader, `hopak edge dns/feeds`), plus Wave 2 `tests/edge-netns.sh` assertions.
- **Wave 3 (Threat Monitoring, Behavioral Detectors, Quarantine & Dashboard):** Ring 1 (`hopak-core::threat`), Ring 2 (`edge_nflog.rs` group `89`, `@edge_threat_*`/`@edge_quarantine_*` netlink batches), Ring 3 (bounded JSONL audit, `hopak edge threats/clients/quarantine`, `hopak dash` Home Shield tab, closed-cardinality `hopak_edge_*` metrics), plus complete E2E suite & full `--workspace --msrv` gate.
