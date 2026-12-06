# Hopak Product Audit, Capability Inventory & Positioning

**Author:** `pm-researcher`  
**Date:** 2026-12-05  
**Scope:** Primary-source product audit of the Hopak repository (`digitwolf/hopak`), honest capability vs. commercial-gap inventory, technical moat assessment, Ideal Customer Profiles (ICPs), and verifiable positioning/messaging.  
**Related Docs:** [Market & Competitive Analysis](./02-market-and-competitive-analysis.md) · [Monetization & Unit Economics](./03-monetization-and-unit-economics.md) · [Open-Source & GTM Launch Plan](./04-open-source-and-gtm-launch-plan.md) · [Roadmap, Risks & Execution Plan](./05-roadmap-risks-and-execution-plan.md)

---

## 1. Executive Summary (Unvarnished Reality)

Hopak is a **13-crate, four-ring sans-IO Rust mesh VPN** (`MIT OR Apache-2.0`, Rust Edition 2024, MSRV `1.95`, `panic = "abort"` in release) engineered around a genuinely differentiated security architecture: **an untrusted, keyless `AF_UNIX`-only coordinator, an owner-signed Roster as the sole root of trust (covering membership, roles, and policy), blind nested kernel relaying, a dual WireGuard + CNSA 2.0 post-quantum QUIC (`ML-KEM-1024` + `ML-DSA-87`) stealth data plane, and a pre-conntrack adaptive UDP port defense firewall.**

However, **Hopak is NOT commercially ready today.** It is an ambitious, unusually rigorous **Linux + iOS (spoke-mode) developer alpha** built for one owner (`DESIGN.md` §1.1 R1/R4). Its engineering depth on cryptography, sans-IO determinism, and Linux packet defense rivals or surpasses commercial incumbents, while its **platform coverage, onboarding ergonomics, audit status, and multi-user SaaS plane trail Tailscale and NetBird by 12–24 months**.

| Dimension | Current State (Verified 2026-12-05) | Commercial Launch Readiness |
|---|---|---|
| **Core Cryptography & Trust Model** | Owner-signed `Roster`, keyless `AF_UNIX` coordinator, peer gossip/sync revocation bypass, CNSA 2.0 PQC QUIC (`ML-KEM-1024` + `ML-DSA-87`), zero-fingerprint 24-byte stealth mux (`0 B` reply to scanners) | **High architectural moat**, **blocked by zero external security audit & zero fuzzing hours** (`ISSUES.md` #4) |
| **Linux Data Plane & Defense** | Kernel WG (`hopak-kernel`) + PQC QUIC (`hopak-quinn`, **2.82–2.90 Gbps** S7 loopback / **2.55–2.58 Gbps** Docker TUN TCP), adaptive pre-conntrack UDP defense (**58.05 Mpps** `FastDropCache`, **93.9%–99.4%** goodput under live flood) | **Strong alpha**, needs real-hardware soak, `.deb`/AUR/Docker packaging, and `#101`/`#102` fixes |
| **Mobile & Desktop Platforms** | Linux (`x86_64` verified) + iOS **spoke mode only** via locally patched `xtool` 1.24 on Linux. **NO Windows, NO macOS, NO Android, NO App Store/TestFlight** | **Critical blocker** for mainstream personal & B2B adoption |
| **Multi-User / Team / SaaS Plane** | Single-owner CLI (`hopak admin`) + TUI (`hopak dash`), local passphrase-sealed authority key. **NO Shape-3 public control transport, NO OIDC/SSO, NO Web UI, NO per-node roster views, NO subnet routers, NO TCP/443 fallback** | **Missing** (seams exist in `DESIGN.md` §15.6; design proposal in `designs/product-identity-and-access-control.md`) |

---

## 2. Honest Product Capability Inventory

Every item below is audited directly against [Cargo.toml](../Cargo.toml), [README.md](../README.md), [DESIGN.md](../DESIGN.md), [tools/status.toml](../tools/status.toml), [ISSUES.md](../ISSUES.md), [designs/quinn-pqc-backend.md](../designs/quinn-pqc-backend.md), [designs/udp-port-defense-firewall.md](../designs/udp-port-defense-firewall.md), [designs/product-identity-and-access-control.md](../designs/product-identity-and-access-control.md), and [spikes/s7-quinn-vs-wg/RESULTS.md](../spikes/s7-quinn-vs-wg/RESULTS.md).

### 2.1 Built & Verified (With Primary Evidence)

| Capability | Primary Source & Verification Evidence | Exact Verified Numbers / Scope |
|---|---|---|
| **4-Ring Sans-IO Rust Workspace** | [Cargo.toml](../Cargo.toml), [CLAUDE.md](../CLAUDE.md), `check-layers.py` | **13 workspace crates** (Ring 0: `hopak-proto`, `hopak-trust`, `hopak-policy`; Ring 1: `hopak-core`; Ring 2: `hopak-kernel`, `hopak-quinn`, `hopak-host`, `hopak-engine`; Ring 3: `hopak-coord`, `hopak-ffi`, `hopak-sim`, `hopakd`, `hopak`) + standalone `ios/spoke-engine`. `MIT OR Apache-2.0`, MSRV `1.95`, `panic = "abort"`, `cargo deny check` clean (zero GPL/AGPL; `MPL-2.0` restricted to `gotatun`/`cbindgen`). |
| **Zero-Trust Control Plane & Signed Roster** | [DESIGN.md](../DESIGN.md) §3–§4, [README.md](../README.md), `tests/m1-netns.sh` (9/9), `tests/m2-netns.sh` | Owner-signed `Roster` (Ed25519 strict canonical verification before protobuf decoding; `TrustState` clock-free acceptance; rollback + equivocation intersection). `hopak-coord` runs unprivileged (`AF_UNIX`-only, zero private keys, SQLite WAL rebuild-by-verify). Forged DB rows rejected (`m1-netns.sh` case 4). Coordinator revocation-withholding bypassed via in-band gossip (`UDP 8766`) + peer sync (`TCP 8767`) in **0.4–0.8 s** (`m2-netns.sh` / `tests/docker/m2.sh` case 5). |
| **Kernel WireGuard Backend & Blind Nested Relay** | [DESIGN.md](../DESIGN.md) §5–§6, [tools/status.toml](../tools/status.toml) (S2), `hopak-kernel/tests/run-netns.sh` (13/13), `hopak-sim` | Linux in-kernel WireGuard via raw generic netlink (zero-secret dump parser, `#39`); blind nested WireGuard-in-WireGuard relaying verified in S2 (**20/20** pinned direct upgrades & fallbacks; netlink pin apply **0.19–0.51 ms**); `hopak-sim` passes **10,000 deterministic seeds** (`HOPAK_SIM_SEEDS=10000`). Tunnels survive `kill -9` of `hopakd` and `hopak-coord`. |
| **CNSA 2.0 Post-Quantum QUIC + Stealth Data Plane (`hopak-quinn`)** | [designs/quinn-pqc-backend.md](../designs/quinn-pqc-backend.md), [spikes/s7-quinn-vs-wg/RESULTS.md](../spikes/s7-quinn-vs-wg/RESULTS.md), [tools/status.toml](../tools/status.toml) (S7–S9) | Side-by-side sibling `WgBackend` (`quinn` + `rustls` + `aws-lc-rs`) supporting **ML-KEM-1024 + ML-DSA-87 + AES-256-GCM-SHA384** (plus hybrid `X25519MLKEM768` + `ML-DSA-65`) in both **`SelfIssued`** (roster-anchored SPKI) and **`OwnerCa`** (offline ML-DSA-87 Root CA + live roster revocation) modes. Optimized S7 loopback: **2.84 Gbps** (`SelfIssued`) / **2.82 Gbps** (`OwnerCa`) / **2.90 Gbps** (`X25519MLKEM768+ML-DSA-65`) = **95.4%–98.4%** of GotaTun WireGuard (**2.95 Gbps**); cold handshake **0.94 ms p50** (`SelfIssued`) / **1.13 ms p50** (`OwnerCa`) [pre-opt `status.toml`: **1.04 ms / 1.42 ms**]; **8–9 µs** loopback RTT; **53 B** wire overhead; **~193–240 KiB/node** pair heap. Real Docker TUN TCP: **2.55–2.58 Gbps** (`tests/docker/quic.sh`), **2.19 Gbps** baseline in `defense.sh`. S8 stealth mux: 24-byte zero-fingerprint static-DH AES-256-GMAC outer envelope + 128-pkt anti-replay + `MacCidGenerator` + `Incoming::ignore()` -> **0 bytes replied** across all probe vectors. S9 hitless dual-end roaming + C6/C7 nested relay verified (**<= 1,478 B** IPv6 relayed outer UDP). |
| **Adaptive Pre-Conntrack UDP Port Defense Firewall** | [designs/udp-port-defense-firewall.md](../designs/udp-port-defense-firewall.md) §7, [docs/defense-report.html](../docs/defense-report.html), `tests/docker/defense.sh` (19/19), `hopak-host/netns-test.sh` (41/41) | Protects all 4 outer tunnel ports (`51820`–`51823`) at `raw_prerouting` (`priority -300`, ahead of `nf_conntrack`) + `raw_output` sub-ms WG roaming auto-promotion + CGNAT-safe two-tier peer immunity + IPv6 `/64` IID-rotation collapse + per-port Flood Mode (`120 s` fail-open dead-man TTL). Measured: **`FastDropCache` 58.05 Mpps** IPv4 `/32` (`17.23 ns/pkt`), **43.30 Mpps** IPv6 `/128`, **24.59 Mpps** IPv6 `/64`; Docker E2E under live flood retains **93.9%** WG goodput (2,645 -> 2,485 Mbps) and **99.4%** PQC QUIC goodput (2,188 -> 2,175 Mbps), **0% CGNAT spoof loss**, **+109,740** Flood Mode drops; `s8-defense-load` live 2.21M-pkt CNSA 2.0 flood auto-bans 4/4 attackers in **1 ms** with **99.81%** pre-GMAC drops & **100%** peer packet delivery (6,000/6,000); mobile `DefenseConfig::mobile()` + `ShedMemory` peaks at **39.02 KiB** under 10,000-IP flood (**23.34 KiB** post-shed, `< 0.1%` of 50 MiB iOS limit). |
| **Policy Compiler, Mesh DNS, Spoke Exit & Ops Tooling** | [README.md](../README.md), [tools/status.toml](../tools/status.toml) (M1, M2, M5) | Default-deny allow-only TOML policy compiled locally on every node with reply-direction stateful `nftables` (narrowing cuts open flows in **<= 2 s**), pre-sign policy safety (`#11` closed), non-destructive `nft` reloads (`#32` closed), mesh DNS (`*.mesh.internal`), stock WireGuard spoke QR onboarding (180-day expiry, PSK never leaves gateway, Shape-2 `device prepare` split flow), spoke IPv4 internet exit with LAN isolation (`#82`/`#83` closed), sealed `backup`/`restore`, offline rank-1 authority keys, witness `FreshnessStmt`, Prometheus metrics (`hopak metrics` with closed labels), redacted `bugreport`, and interactive `hopak dash` TUI. |
| **Userspace Engine & C ABI (`hopak-engine`, `hopak-ffi`)** | [tools/status.toml](../tools/status.toml) (M4), [designs/udp-port-defense-firewall.md](../designs/udp-port-defense-firewall.md) §7.1 | `hopak-engine` (zero-clone `PacketFilter`, in-engine DNS, enrolment driver, optional `hopak-quinn`, mobile `ShedMemory`) and hand-written C ABI `hopak-ffi` (**6/6 Miri tests PASS** under `-Zmiri-tree-borrows -Zmiri-strict-provenance`). `ios/spoke-engine` passes **155/155** feature-matrix tests (`default`, `gotatun`, `quinn`); spoke mode works on a real iPhone over cellular/SSH (S3/S4 passed; idle Tokio extension **2.5 MiB / 50 MiB**). |

### 2.2 Built-In-Code / Partially Verified (Real-World Verification Still Open)

| Area | What Exists Today | What Is NOT Yet Verified | Source |
|---|---|---|---|
| **M1 Hub Cutover & Unattended Reboot** | Running on hub under systemd; phone reached hub over cellular via double NAT | Reboot + disk-unlock recovery (criterion 2) and full interim-star cutover (criterion 5) not completed; boot passphrase prevents unattended hub reboot | [tools/status.toml](../tools/status.toml), [DESIGN.md](../DESIGN.md) §10.2 |
| **M2 Real-Hardware Mesh DNS & Outage Recovery** | Passes in `tests/m2-netns.sh` and `tests/docker/m2.sh` (stand-in `resolvectl`) | Real `systemd-resolved` under systemd sandbox (`ISSUES.md` #90/#91) and 10-min real-hardware Wi-Fi outage recovery unverified; `#101` (`m2-netns.sh` case 5 missing `--prune-policy`) open | [ISSUES.md](../ISSUES.md) #90, #91, #101 |
| **M3 Multi-Node Real-Kernel Relay Matrix & Path Persistence** | `PathManager`, `NetlinkPinDriver`, `LinkMonitor`, `hopak netcheck`, 10k-seed `hopak-sim` | Real multi-node kernel namespace matrix (M3 criteria 1–5) not run; path state not persisted across restarts (`#94`); network change bounces all direct peers (`#93`); `#96` asymmetric-NAT backoff flag missing | [tools/status.toml](../tools/status.toml), [ISSUES.md](../ISSUES.md) #93–#96 |
| **M4 iOS Full Mesh Member** | Spoke mode runs on iPhone; `hopak-engine` + `hopak-ffi` pass Miri; SwiftUI UI redesigned | Full-member SwiftUI/extension wiring incomplete; **Spike S6** (real-iPhone utun roaming, sleep/wake, 1-hr `< 30 MiB` jetsam soak) **not started**; **Spike S10** (`aws-lc-rs`/`rustls`/`quinn` iOS cross-compile & 64-peer memory) **not started**; depends on locally patched `xtool` 1.24 + third-party anisette server | [tools/status.toml](../tools/status.toml), [DESIGN.md](../DESIGN.md) §16.1, §17.1 |
| **M5 Security Verification & Test Hygiene** | **19 fuzz targets across 7 standalone fuzz packages** (`hopak-proto`, `hopak-trust`, `hopak-policy`, `hopak-core`, `hopak-host`, `hopak-coord`, `hopakd`; note `README.md` still says 10); `tests/docker/quic.sh` passes 8/9 checks | **0 seconds of fuzzing executed** (`cargo-fuzz` not installed, `#4`); **zero external cryptographic or protocol audit**; `#102` (`tests/docker/quic.sh` case 4b `owner-ca` on `hpk-gw0`) open; `rekey` drill automation missing | [README.md](../README.md), [ISSUES.md](../ISSUES.md) #4, #102 |

### 2.3 Designed Only vs. Completely Missing for Commercial Launch

| Category | Status | Concrete Impact on Commercial Viability | Source |
|---|---|---|---|
| **Windows, macOS, and Android Clients** | **Not started (non-goals in v1)** | Eliminates ~90%+ of enterprise/SMB knowledge-worker laptops and ~70%+ of global mobile phones. macOS can reuse `hopak-engine` + `NEPacketTunnelProvider`; Windows (Wintun + SCM) and Android (`VpnService` + JNI/UniFFI) require net-new platform work. | [DESIGN.md](../DESIGN.md) §1.1 R1, [designs/product-identity-and-access-control.md](../designs/product-identity-and-access-control.md) §4.3 |
| **Apple Organization Account, TestFlight & App Store** | **Missing (explicit v1 non-goal)** | Patched `xtool` sideloading with 1-year dev profiles cannot onboard external users. Zero commercial iOS distribution without an Apple Org Developer account, App Store encryption compliance, and macOS/Xcode CI signing. | [DESIGN.md](../DESIGN.md) §1.3, §15.6, §17.1 |
| **Shape-3 Public Control Plane, Multi-Tenancy & OIDC/SSO** | **Seams only (`DESIGN.md` §15.6)** | No public TLS/Noise control transport outside the tunnel, no v2 URL join token, no per-tenant DB isolation, no user accounts, no OIDC/SAML/SCIM integration. Cannot sell multi-user SaaS or team seats today. | [DESIGN.md](../DESIGN.md) §15.6 |
| **Web UI & Local-Signing Admin Console** | **Missing** | Only `hopak` CLI and `hopak dash` TUI exist. Non-CLI IT admins and team managers expect a web dashboard (e.g., browser WASM `hopak-trust` unsealing a locally held authority key via WebAuthn-PRF key-wrapping or a local `hopak-admin` bridge — preserving the keyless coordinator invariant without conflating WebAuthn assertion formats with raw Ed25519 Roster signatures). | [DESIGN.md](../DESIGN.md) §1.3, [designs/product-identity-and-access-control.md](../designs/product-identity-and-access-control.md) §4.3 |
| **Per-Node Roster Views & Large-Mesh Scaling** | **Missing (`ISSUES.md` #12)** | Every member currently receives the entire roster/policy, and `relay_pairs` scales as `n(n-1)/2` (~31,000 pairs at 250 nodes). Acceptable for <= 50–100 device personal/SMB meshes; blocks multi-tenant/contractor isolation and 500+ node fleets. | [DESIGN.md](../DESIGN.md) §15.6, [ISSUES.md](../ISSUES.md) #12 |
| **TCP/443 Blind-Relay Carrier** | **Missing (cut from v1)** | **"No UDP, no mesh"** (`DESIGN.md` §17.1 #7). Corporate guest Wi-Fi, hotels, airlines, and aggressive firewalls that drop UDP break Hopak completely — unlike Tailscale DERP (TCP/443 HTTPS) or NetBird relay (TLS/443). | [DESIGN.md](../DESIGN.md) §16.4, §17.1 |
| **Subnet Routers & Member Exit Nodes** | **Designed proposal only** | Currently only stock spokes can use a gateway as an IPv4 internet exit; Linux/iOS members cannot route to LAN subnets or exit through another member. Essential for homelab NAS/IoT access and SMB VPC bridging. | [DESIGN.md](../DESIGN.md) §1.3, §16.4, [designs/product-identity-and-access-control.md](../designs/product-identity-and-access-control.md) §3 |
| **Identity Beyond L3 (`WhoIs`, Policy v2, Zero-CA App mTLS / SSH)** | **Designed proposal only** | `designs/product-identity-and-access-control.md` specifies `WhoIs`, `PeerAuth` v2 (`#65`), `hopak serve`/`proxy`, `ssh-keys`, and path-aware Policy v2 (`[services]`, `paths`, `net:`), but **only `#11` (pre-sign check) and `#32` (non-destructive `nft`) are implemented**. | [designs/product-identity-and-access-control.md](../designs/product-identity-and-access-control.md) |
| **Distribution Packaging & Security Governance** | **Missing** | Currently `cargo build --release` from source + manual `sudo install`. No GitHub Releases binaries, `.deb`/`.rpm`/AUR packages, Docker images, `SECURITY.md`, or one-command Shape-2 VPS relay installer. | [README.md](../README.md) |

---

## 3. True Technical Moats vs. Table-Stakes Features

To avoid founder self-deception, Hopak's capabilities must be split strictly between **durable architectural moats**, **parity/table-stakes features**, and **glaring deficits**.

```mermaid
flowchart LR
    subgraph Moat["True Technical Moats (Hard for Incumbents to Retrofit)"]
        M1["Keyless AF_UNIX Coordinator + Signed Roster (Policy + Membership)"]
        M2["CNSA 2.0 Full PQC QUIC (ML-KEM-1024 + ML-DSA-87 at 2.84 Gbps)"]
        M3["Zero-Fingerprint 24B Static-DH Stealth Mux (0 B Scanner Reply)"]
        M4["Pre-Conntrack Adaptive UDP Defense (58 Mpps FastDrop, CGNAT-Safe)"]
        M5["Sans-IO 4-Ring Rust Core + 10k-Seed Sim + Miri FFI"]
    end
    subgraph Parity["Table Stakes (Expected by Every Buyer)"]
        P1["NAT Traversal & Blind Relaying (M3)"]
        P2["Mesh DNS & Declarative ACL Policy (M2)"]
        P3["Permissive License (MIT / Apache-2.0)"]
    end
    subgraph Deficit["Critical Deficits (Current Dealbreakers)"]
        D1["No Windows / macOS / Android Clients"]
        D2["No App Store / TestFlight iOS Distribution"]
        D3["No TCP/443 Fallback Carrier (No UDP = No Mesh)"]
        D4["No External Crypto Audit or Fuzzing Runs"]
        D5["No OIDC/SSO, Web UI, or Subnet Routers"]
    end
```

### Where Hopak Genuinely Beats Tailscale, NetBird, and Headscale
1. **Cryptographically Untrusted Control Plane *Including Policy*:** Tailscale's Tailnet Lock signs *node keys* (opt-in, famously tricky to operate) but still trusts Tailscale's control server to distribute ACLs/policy and network maps. NetBird and Headscale trust the management server as root of trust for both keys and policy. Hopak's coordinator holds **zero private keys**, runs inside `AF_UNIX`-only isolation, and cannot forge a member, spoke, role, or single firewall rule; even if it withholds a revocation, peer gossip/sync propagates the signed revocation in **< 1 s**.
2. **Full CNSA 2.0 Post-Quantum Mutual-TLS Tunneling (Not Just Hybrid PSK):** While Tailscale v1.106 added hybrid `ML-KEM-768` PSK injection (and NetBird is migrating from Rosenpass to `ML-KEM-1024` PSK), both still leave classical WireGuard identity authentication and 148-byte WireGuard framing on the wire. Hopak's `hopak-quinn` delivers **complete CNSA 2.0 compliance (`ML-KEM-1024` + `ML-DSA-87` mutual X.509 auth + `AES-256-GCM-SHA384`)** in both keyless `SelfIssued` and enterprise `OwnerCa` modes at **2.82–2.90 Gbps** loopback / **2.55–2.58 Gbps** Docker TUN TCP (**0.94–1.13 ms** cold handshake) — eliminating the performance excuse against full PQC.
3. **Zero-Fingerprint Stealth Wire Framing + Integrated Pre-Conntrack DDoS Defense:** Vanilla WireGuard (used by Tailscale, Headscale, NetBird) broadcasts an unmistakable 4-byte message header and 148-byte initiation that DPI boxes (Russia TSPU, Iran, China GFW) block instantly, and exposes outer UDP ports to `nf_conntrack` exhaustion under floods. Hopak's `hopak-quinn` emits a **24-byte random-looking static-DH AES-256-GMAC envelope** with **0 B** response to active probes, backed by a **pre-conntrack (`priority -300`) adaptive UDP firewall** proven to retain **93.9%–99.4%** goodput under live floods with **0%** CGNAT self-DoS.
4. **Permissive `MIT OR Apache-2.0` License Across Client *and* Server:** Tailscale's control plane is proprietary; NetBird's server (`management/`, `signal/`, `relay/`) is **AGPLv3**; ZeroTier is **BSL 1.1** (source-available). Hopak is 100% permissively dual-licensed `MIT OR Apache-2.0` with a clean `cargo deny` dependency tree — zero legal toxicity for commercial self-hosters or OEMs.
5. **Blind Kernel-Only Relaying with Zero Extra Protocol:** Hopak's nested WireGuard/QUIC relay runs inside the relay's kernel/TUN path with no custom relay daemon or protocol surface (unlike Tailscale DERP or NetBird Coturn/relay servers), keeping relay compute overhead minimal.

### Where Hopak Trails Badly
1. **Distribution & Platform Coverage:** Tailscale and NetBird run polished native clients on Linux, macOS, Windows, iOS, Android, tvOS, Docker, Kubernetes, and Synology/OpenWrt routers. Hopak runs on Linux (from source) and sideloaded iOS spoke mode.
2. **Zero-Config "Just Works" UX:** Tailscale takes 60 seconds with Google/GitHub login and MagicDNS + Tailscale SSH + Funnel + Subnet Routers + TCP/443 DERP fallback on hostile hotel Wi-Fi. Hopak requires Linux CLI setup, port forwarding (or a VPS), manual passphrase management, and UDP reachability.
3. **Trust Proof (Audit & Operational Track Record):** Tailscale has SOC 2 Type II, ISO 27001, multiple public security audits, and millions of production nodes. Hopak has zero external audits, zero fuzzing runs executed (`ISSUES.md` #4), and custom signed object/token wire formats (`DESIGN.md` §17.1 #5).

---

## 4. Target Customer Segments & ICPs (Ranked by Time-to-Value)

Segments are ranked strictly by **when Hopak can credibly deliver real value** — NOT by hypothetical market size.

| Rank | Segment / ICP | Time-to-Value Gate | Primary Trigger / Pain | Why Hopak Wins | Current Blocker |
|---|---|---|---|---|---|
| **1** | **Privacy / Sovereign Homelabbers & Linux/Rust Self-Hosters** | **Now → Months 1–4** (OSS Alpha + iOS TestFlight + macOS) | Distrust of Tailscale's proprietary cloud control plane; frustration with Headscale maintenance lag and NetBird's AGPLv3/heavy stack (Keycloak/Zitadel/Coturn); want a single lightweight Rust binary on a home Linux server + cheap EU VPS | Keyless coordinator, single-binary Rust ergonomics, `hopak dash` TUI, `MIT OR Apache-2.0`, zero cloud dependency, stock WireGuard QR fallback on day 1 | Binary/`.deb`/AUR/Docker packaging; `#101`/`#102`; real-hub soak; TestFlight iOS + macOS client |
| **2** | **Hostile-Network Power Users, Journalists, Activists & Field NGOs** | **Months 4–9** (iOS/Android/macOS + TCP/443 carrier + Shape-2 VPS one-liner) | Vanilla WireGuard (Tailscale/NetBird/wg-quick) blocked by national DPI (TSPU/GFW/Iran) or throttled; exposed VPS tunnel ports hammered by scanners/UDP floods; AmneziaWG lacks managed mesh/policy/revocation | Zero-fingerprint 24 B stealth mux (`0 B` active-probe reply) + pre-conntrack UDP port defense + blind nested relay + 2-second gossip revocation | **TCP/443 blind-relay carrier** (UDP blocks break Hopak today), Android/Windows/macOS clients, App Store/APK distribution, **independent crypto audit** |
| **3** | **Security-Conscious Engineering Teams & EU Sovereign SMBs (10–250 seats)** | **Months 6–12** (Cross-platform clients + Shape-3 + OIDC/SSO + Web UI + Subnet Routers) | EU NIS2 / post-*Schrems II* / CLOUD Act compliance anxiety over North American SaaS control planes; NetBird AGPLv3 friction; need zero-trust proof that the VPN vendor cannot inject rogue keys or widen firewall rules | Cryptographically verifiable owner-signed Roster (vendor cannot tamper with ACLs or keys even on managed Shape-3 cloud), EU-hosted Hetzner/OVH blind relays, permissive core, `WhoIs`/Policy v2 | Windows/macOS/Android clients, Shape-3 public control transport, OIDC/SSO, local-signing Web UI, subnet routers, external audit |
| **4** | **Regulated, Defense-Adjacent & CNSA 2.0 Early Adopters** | **Months 12–24** (Audit + FIPS-validated `aws-lc-rs` posture + HA/per-node views + SOC 2/ISO 27001) | NSA CNSA 2.0 **Jan 1, 2027** new-acquisition mandate and **2030** networking-equipment mandate require full `ML-KEM-1024 + ML-DSA-87 + AES-256-GCM` (not just `ML-KEM-768` PSK); air-gapped / sovereign PKI (`OwnerCa`) | Native `OwnerCa` offline `ML-DSA-87` X.509 Root CA + live signed-roster revocation + 2.84 Gbps CNSA 2.0 throughput + `MIT OR Apache-2.0` auditable Rust codebase | External cryptographic audit, FIPS 140-3 validated module configuration (`aws-lc-fips-sys`), per-node roster views (`#12`), enterprise SLAs & full OS coverage |

---

## 5. Value Proposition, Positioning Statement & Messaging Matrix

### Positioning Statement
> **For** sovereign infrastructure engineers, security-conscious teams, and hostile-network operators who refuse to hand control-plane trust to a proprietary SaaS vendor,  
> **Hopak** is an open-source (`MIT OR Apache-2.0`) Rust mesh VPN with a **cryptographically keyless coordinator**, **native CNSA 2.0 post-quantum stealth QUIC (`ML-KEM-1024` + `ML-DSA-87`)**, and **built-in pre-conntrack UDP port defense**.  
> **Unlike** Tailscale (proprietary SaaS control plane, vanilla WireGuard wire signatures) or NetBird (trusted management server, AGPLv3 server license),  
> **Hopak** proves every peer and firewall rule from an owner-signed roster verified locally on every node—so a compromised coordinator or relay can never forge access, widen policy, or read traffic.

### Core Value Pillars (Zero Hype, Verifiable Claims Only)
1. **Zero-Trust Control Plane by Construction:** Coordinator holds zero private keys and runs `AF_UNIX`-only; owner-signed `Roster` controls membership, roles, and default-deny firewall rules; peer gossip bypasses a malicious coordinator in `< 1 s`.
2. **Post-Quantum Stealth at Wire Speed:** Side-by-side Kernel WireGuard and CNSA 2.0 PQC QUIC (`ML-KEM-1024` + `ML-DSA-87` + `AES-256-GCM-SHA384`) delivering **2.82–2.90 Gbps** loopback (**2.55–2.58 Gbps** Docker TUN TCP) in **0.94–1.13 ms** cold handshakes behind a **0-byte-reply** zero-fingerprint stealth envelope.
3. **Hardened Against Real Internet Hostility:** Built-in `raw_prerouting` (`priority -300`) adaptive UDP firewall drops floods pre-conntrack at **58.05 Mpps** (`FastDropCache`), preserving **93.9%–99.4%** goodput under live attack with **0%** CGNAT self-DoS.
4. **Built Like Critical Infrastructure:** 4-ring sans-IO Rust core, zero production panics (`panic = "abort"`), **10,000-seed** deterministic path simulator, Miri-verified C FFI, and zero-rug-pull **`MIT OR Apache-2.0`** licensing.

### Verifiable Messaging Matrix (What to Say vs. What NEVER to Claim Today)

| Audience | Core Headline | Proof Points Allowed Today | Claims Strictly FORBIDDEN Until Built/Verified |
|---|---|---|---|
| **Hacker News / Rust & Linux Self-Hosters** | *"A Rust mesh VPN where the coordinator holds zero keys, every node compiles its own signed firewall, and CNSA 2.0 PQC QUIC hits 2.84 Gbps."* | 13-crate sans-IO Rust workspace; `AF_UNIX`-only coordinator; 10k-seed sim; Miri-clean `hopak-ffi`; 2.82–2.90 Gbps S7 / 2.55–2.58 Gbps Docker TUN; 58.05 Mpps `FastDropCache`; `MIT OR Apache-2.0` | Do NOT call it "production-ready", "audited", or a "drop-in Tailscale replacement" (no Windows/macOS/Android, no external audit, no fuzz runs yet) |
| **Privacy / Hostile-Network Power Users** | *"Silent outer UDP ports, zero-fingerprint PQC QUIC, blind nested relays, and built-in pre-conntrack DDoS defense."* | `0 B` reply across all S8 scanner/replay vectors; 93.9%–99.4% goodput under live Docker flood; CGNAT-safe peer immunity; blind nested relay verified in S2/S9 | Do NOT claim it bypasses UDP-blocking networks (no TCP/443 carrier yet) or guarantees state-level DPI circumvention without independent field testing against TSPU/GFW |
| **EU Sovereign SMBs & DevSecOps** | *"Cryptographic sovereignty without AGPL lock-in: self-host or use managed blind relays without ever trusting the coordinator."* | Owner-signed `Roster` + local `nftables` compilation; `MIT OR Apache-2.0` client & server; offline rank-1 recovery authority + `OwnerCa` `ML-DSA-87` PKI | Do NOT promise OIDC/SSO, SOC 2, Web UI, subnet routers, or Windows/macOS enterprise rollout until Phase 2–3 ships |
| **Defense / CNSA 2.0 Evaluators** | *"Evaluating full CNSA 2.0 (`ML-KEM-1024` + `ML-DSA-87`) mutual-TLS mesh tunneling at >2.5 Gbps over Linux TUN."* | Measured S7/S9 benchmarks (`SelfIssued` & `OwnerCa`); `aws-lc-rs` FIPS 203/204 primitives; instant signed-roster revocation without CRLs | Do NOT claim "CNSA 2.0 certified" or "FIPS 140-3 validated" (requires FIPS module build, independent cryptographic audit, and formal NIAP/CMVP validation) |

> [!CAUTION]
> **Mandatory Public Disclaimer (Until External Audit & Fuzzing Complete):** Every public README, landing page, and launch post MUST state prominently: *"Hopak is alpha software. Its wire formats, signed-roster state machine, and outer stealth framing have not yet undergone an independent third-party cryptographic audit or continuous fuzzing. Do not use it to protect high-risk life-or-safety communications yet."*
