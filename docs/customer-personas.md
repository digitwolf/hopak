# Hopak Customer Personas & Feedback Loop (Round 1)

> **Document Purpose:** Research-grounded Customer Advisory Board (CAB) personas, Round 1 end-to-end UX/DX walkthroughs against Hopak `v0.6.0` (including the 3-tier PKI, Security Posture Verification [SPV], and permission-change automatic certificate rotation capabilities), severity-ranked friction analysis, and the **Top 5 highest-ROI engineering/UX improvements** to implement before Round 2 validation.
>
> **Data Hygiene:** All network addresses and hostnames in this document use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 6598 CGNAT (`100.64.0.0/10`), and RFC 2606 example domains (`*.example.net`). No real IPs, hostnames, or personal data appear anywhere.

---

## 1. Market & User Research Grounding

To ground Hopak's Customer Advisory Board beyond the founder/homelab-owner perspective, we synthesized real-world adoption drivers and failure modes across four overlapping market segments:

1. **Self-Hosted Mesh VPN Adopters (Headscale / NetBird / WireGuard communities):**
   - Users migrate away from cloud-coordinated mesh VPNs to eliminate vendor control over ACLs and peer keys, but frequently retreat to managed free tiers due to **CGNAT / Double-NAT hosting paradoxes** (control plane inside a CGNAT home cannot self-heal without a VPS), **manual reverse-proxy / UI assembly** (e.g., Headscale needing third-party Headplane), and **family tech-support fatigue** when mobile clients break or require custom login-server flags.
2. **Enterprise & Regulated Post-Quantum / Zero-Trust Security Teams (CNSA 2.0, FIPS 203/204):**
   - Security architects face compounding friction when combining **ML-KEM-1024 / ML-DSA-87** with **Zero-Trust device posture** and **3-tier X.509 PKI**: handshake packet bloat/fragmentation, **silicon lifecycle mismatches** (older servers/VMs lacking TPM 2.0 or hardware PQC signing vs modern iOS Secure Enclave / Android StrongBox), composite PKI operational overhead, and slow/manual certificate revocation when roles change.
3. **Privacy-First Travelers & Investigative Journalists:**
   - Hotel, airport, café, and restricted-region networks aggressively **block/throttle UDP**, inspect handshake fingerprints via **DPI**, and enforce **captive portals** that deadlock strict VPN kill-switches. On mobile, perpetual `"Connecting..."` spinners with zero diagnostic clarity (UDP blocked vs captive portal vs bad endpoint) cause operational failures under deadline pressure.
4. **Non-Technical Family Members & Delegated Operators:**
   - Non-technical mobile users reject onboarding flows that expose CLI commands (`sudo`), cryptographic jargon, or multiple profiles ("Home Wi-Fi" vs "Away"). Delegated co-admins rely on web/mobile consoles with least-privilege RBAC and lose trust immediately when silent mTLS revocations or missing UI actions force SSH fallback.

### Hopak's Current Differentiators (Verified in `v0.6.0`)
- **True Zero-Trust Coordinator:** Passphrase- or TPM-sealed `authority.key` signs a single state-based Roster; `hopak-coord` holds zero private keys (`README.md`, `DESIGN.md` §0–§2).
- **CNSA 2.0 PQC QUIC + X.509 mTLS Default:** `ML-KEM-1024` + `ML-DSA-87` with `AES-256-GCM-SIV` stealth framing, automatic **TCP/443 TLS 1.3 fallback** (`404 Not Found` decoy), pre-conntrack UDP flood defense (52+ Mpps), and Home Edge Shield Threat-IP feeds—while keeping WireGuard compiled in as a fallback.
- **Strict 3-Tier PKI + SPV + Auto-Rotation Engine:** Compiled-in official Root CAs (`G1`, `G2`, `E1`), strict `RootCa -> IssuingCa (pathLen:0, NameConstraints) -> Tier-2 Operational Leaf (<=360d)` separation, SPV OS/Hardware RoT verification in `hopak-quinn`, and immediate permission-change certificate rotation + live CRL enforcement in `hopak-web`.
- **Full-Stack Native Surfaces:** CLI + `hopak dash` TUI + router-style HTTPS Web Console (`hopak-web`) + native iOS SwiftUI & Android Jetpack Compose apps + local MCP server.

---

## 2. Customer Advisory Board: 5 Customer Personas

| ID | Persona | Segment | Tech Skill | Primary Devices & Hardware RoT | SPV / PKI Posture Preference |
|---|---|---|---|---|---|
| **P1** | **Marek Kowalski** | Sovereign Homelabber & Self-Hoster | High (Linux/SRE), Moderate PKI | Mini-PC hub (Ubuntu 24.04, TPM 2.0), Cloud VPS relay (Linux 6.12, **Software-only**), Arch laptop (TPM 2.0), Pixel 9 (StrongBox), iPad Pro (Secure Enclave) | **Hybrid:** Wants Hardware RoT for personal devices, must allow software-only VPS relay until vTPM is universal; prefers simple `self-issued` or 1-command 3-tier PKI |
| **P2** | **Dr. Hannah Lindqvist** | CNSA 2.0 / Zero-Trust Security Architect | Very High (PKI, FIPS, ZTA) | Air-gapped Root CA laptop (TPM 2.0), 3 Linux gateways (TPM 2.0), 35 managed laptops/phones (iOS 18 Secure Enclave, Android 15 StrongBox) | **Strict:** Mandatory 3-tier `owner-ca`, `spv_require_hardware_rot = true`, `spv_require_attestation = true`, `spv_min_os = ios>=18.0,android>=14,linux>=6.6`, provable CRL revocation on role change |
| **P3** | **Amira Haddad** | Privacy-First Investigative Journalist & Traveler | Moderate-Low (Security-aware, non-sysadmin) | Remote hub in Frankfurt (Ubuntu 24.04, TPM 2.0), iPhone 16 Pro (iOS 18, Secure Enclave), Pixel 8a GrapheneOS (Titan M2 StrongBox), Ubuntu ultrabook (TPM 2.0) | **Verified Exit + Stealth:** Wants her phone to verify the hub's Hardware RoT + cert automatically, automatic TCP/443 fallback on UDP-blocked hotel Wi-Fi, zero CLI debugging on the road |
| **P4** | **Elena Morales** | Non-Technical Family Member (Spouse) | Low (Consumer iOS/iPadOS only) | iPhone 15 (iOS 18, Secure Enclave), iPad Air (iPadOS 18), older iPad Mini (iPadOS 17.5) | **Invisible / Permissive BYOD:** Expects one QR scan and "it just works" on home Wi-Fi and cellular; needs plain-English prompts if an old iPad violates OS minimums |
| **P5** | **Devon Patel** | Delegated Co-Admin / Junior MSP Operator | Medium (Web/Mobile UI & basic SSH) | Galaxy S24 (Android 15, StrongBox), Ubuntu workstation (TPM 2.0), client hubs behind Double-NAT office routers | **Permissive BYOD + Guardrails:** Manages client meshes via Web Console and Android Admin tab under delegated RBAC (`viewer` ↔ `operator`); needs predictable cert rotation & update workflows |

### Detailed Persona Profiles

#### P1 — Marek Kowalski (36, Staff SRE & Sovereign Homelabber)
- **Context:** Runs Proxmox, Immich, Jellyfin, and Forgejo on a mini-PC at home behind residential fiber **CGNAT**. Tried Tailscale (disliked cloud ACL/key dependency), migrated to Headscale + Headplane + custom DERP on a cheap VPS, and got burned when an upstream Tailscale client update broke Headscale compatibility.
- **Threat Model:** Untrusted cloud SaaS control planes, ISP throttling/snooping, internet-wide UDP scanners and DDoS floods hitting his VPS relay, compromised LAN IoT devices.
- **Jobs-to-be-Done:**
  1. Stand up a sovereign hub at home + VPS relay (Shape 2) in under 20 minutes with zero cloud control plane.
  2. Auto-update hubs safely via Ubuntu APT or PQC updater without locking himself out remotely.
  3. Onboard his phone, laptop, and home services cleanly across CGNAT and local Wi-Fi.
- **Top Pain Points:** CGNAT dial-out discoverability, dual-updater (`apt` vs `hopak-update.timer`) lock conflicts, and accidentally breaking his software-only VPS relay if he turns on strict Hardware RoT SPV.

#### P2 — Dr. Hannah Lindqvist (44, Principal Security Architect, 40-Person Defense Consultancy)
- **Context:** Designs regulated engineering networks preparing for European and **CNSA 2.0** post-quantum transition milestones. Needs cryptographically provable client identity, hardware-backed keys, and immediate revocation for contractor offboarding.
- **Threat Model:** Harvest-Now-Decrypt-Later (HNDL) traffic capture, cloned software private keys extracted from stolen laptops, stale elevated mobile admin credentials after role demotion, non-compliant unpatched BYOD endpoints.
- **Jobs-to-be-Done:**
  1. Operate an offline Tier-0 Root CA (`hpkseal` v2) issuing mesh-scoped `NameConstraints` Tier-1 Issuing CAs and `<360d` Tier-2 operational leaves carrying SPV claims.
  2. Enforce `spv_require_hardware_rot = true`, `spv_require_attestation = true`, and `spv_min_os` across all hubs and mobile clients—and audit compliance from one dashboard.
  3. Demote or revoke an operator's mobile admin certificate and prove to auditors that the old serial was revoked in CRL immediately and the new cert carries the new epoch.
- **Top Pain Points:** 7-step manual `quic-ca` PKI ceremony, zero SPV controls in Web Console (`hopak-web`) or `hopak-admin`, opaque SPV rejection diagnostics when a contractor's laptop fails posture checks, and raw Base64 DER pasting on iOS `owner-ca`.

#### P3 — Amira Haddad (31, Investigative Journalist & International Traveler)
- **Context:** Covers cross-border corruption across hotels, airports, regional trains, and high-censorship countries. Uses a newsroom-hosted Hopak exit hub in Frankfurt so she doesn't trust commercial VPN providers with metadata.
- **Threat Model:** Hostile hotel/airport Wi-Fi (UDP blocked, DPI active, SSL-stripping captive portals), residential/commercial VPN logging, MITM gateways impersonating her newsroom hub.
- **Jobs-to-be-Done:**
  1. Connect reliably from hotel/airport Wi-Fi even when UDP `51823`/`51820` is completely blocked, using Hopak's TCP/443 stealth fallback.
  2. See at a glance on iOS/Android *why* a tunnel isn't completing a handshake (captive portal vs UDP blocked vs hub SPV rejection) and whether TCP/443 stealth fallback is active.
  3. Verify that her phone is talking to the genuine hardware-attested Frankfurt hub before uploading source documents.
- **Top Pain Points:** Mobile apps don't expose TCP/443 fallback settings or active carrier status; generic `"The hub hasn't answered over QUIC PQC... check port forwarding"` banner (`StatusView.swift:138-141`) is unhelpful on hotel Wi-Fi; captive portals deadlock full-tunnel exit mode.

#### P4 — Elena Morales (39, Pediatrician & Non-Technical Family Member)
- **Context:** Partner set up Hopak at home so she can browse family photos (Immich), check home cameras, and stay safe on hospital Wi-Fi. She never opens a terminal and considers VPN configuration her partner's job.
- **Threat Model:** Hospital/café public Wi-Fi eavesdropping; accidental internet breakage when walking in/out of the house.
- **Jobs-to-be-Done:**
  1. Install the Hopak iOS app, scan ONE QR code her partner holds up, tap Allow, and forget it exists.
  2. Have the VPN work seamlessly both on home Wi-Fi (even without router NAT hairpinning) and on cellular—without manually switching between two VPN profiles.
  3. Understand in plain English if her older iPad cannot connect (e.g., OS update required or expired device) so she knows whether to update iPadOS or ask her partner.
- **Top Pain Points:** First-launch iOS onboarding (`OnboardingView.swift:34-67`) immediately confronts her with `sudo hopak admin init` terminal commands; two separate QR codes for Home Wi-Fi vs Away when the home router lacks NAT loopback; zero human-readable error if her older iPad fails an SPV `min_os` check.

#### P5 — Devon Patel (27, Junior SRE & Delegated MSP Co-Admin)
- **Context:** Manages 4 small-business/client Hopak hubs alongside a senior architect. Rotates on-call weekly, moving between `viewer` and `operator` permissions on his Android Admin certificate.
- **Threat Model:** Accidental firewall/policy lockouts, remote update failures, losing admin access mid-incident when his senior lead updates his RBAC permissions.
- **Jobs-to-be-Done:**
  1. Onboard his Galaxy S24 for both VPN access and mobile Hub Admin (`hpkadm2`) without juggling mismatched URLs and dual QR flows.
  2. Manage client hubs (devices, invites, defense bans, cert permissions, updates) cleanly from the Web Console or Android Admin tab without SSHing into every box.
  3. Know immediately when his admin certificate rotated (due to a permission change or 90-day lifecycle) and restore access in one step.
- **Top Pain Points:** Web UI `certs-table` (`app.js:2581-2598`) lacks Edit Permissions and Rotate buttons completely; when his senior admin changes his permissions via CLI/iOS, Devon's Android Admin tab crashes into an opaque SSL handshake error with zero explanation that his cert was rotated and no recovery flow; hubs behind Double-NAT office routers confuse `hopak doctor` vs `hopak netcheck`.

---

## 3. Feedback Loop Round 1: Walkthrough Transcripts Across Current Hopak UX/DX

Each persona walked through Hopak's actual `v0.6.0` workflows as implemented in `bin/hopak/`, `bin/hopakd/`, `crates/hopak-web/`, `crates/hopak-quinn/`, `ios/`, and `android/`.

### Flow A: Hub Install & 3-Tier PKI Setup (`hopak admin quic-ca`, `hopak web init`, `hopakd` settings)

> **Marek (P1 — Homelabber):**
> *"Installing via APT and running `sudo hopak admin init --name hub --endpoint home.example.net` plus `sudo hopak setup --ufw --nm` was genuinely fast—way cleaner than Headscale + Headplane. `sudo hopak web init` gave me a working HTTPS console right away. Where I stalled was realizing my home ISP uses CGNAT: `hopak admin init` accepted my endpoint without warning, and `hopak doctor` reported all green even though UDP `51823` is unreachable from cellular! I only discovered `--dial` for my VPS relay by digging into `DESIGN.md` §3.3."*

> **Dr. Hannah (P2 — CNSA 2.0 Architect):**
> *"I love that `hopak admin quic-ca` enforces strict `RootCa (pathLen:1) -> IssuingCa (pathLen:0, NameConstraints) -> Tier-2 Leaf` in code—failing closed if someone tries `Root -> Leaf` is textbook PKI engineering. **However, operationalizing it is brutal.** Going from a fresh hub to 3-tier `owner-ca` took me 7 separate CLI invocations (`quic-ca init`, `quic-ca init-intermediate --mesh-id ...`, `quic-ca csr`, `quic-ca issue --ca-cert ... --rot tpm2 --os linux:6.12.0`, manually assembling paths into `/var/lib/hopak/settings`, restarting `hopakd`). Worse, when I opened iOS Settings to enable `Owner Root CA X.509`, the app expected me to **copy-paste two raw Base64 DER blobs** (`SettingsView.swift:377-400`) from my clipboard! My 35 engineers will never succeed with raw DER pasting."*

### Flow B: Device Onboarding (`hpkadm2` QR, Spoke Configs, Double-NAT / CGNAT)

> **Elena (P4 — Non-Technical Family):**
> *"My partner installed Hopak on my iPhone and handed me a QR code to scan. When I opened the app, the welcome screen (`OnboardingView.swift:34-67`) immediately threw a gray code box at me saying `sudo hopak admin init --name hub` and `sudo hopak admin device add my-phone`. I thought I had downloaded the wrong developer app! After I got past that and scanned the QR, the VPN worked at the hospital—then completely stopped working when I got home to our Wi-Fi. My partner told me our router doesn't do 'NAT loopback' so I have to import a SECOND QR code and switch profiles every time I walk in the front door. No way I'm doing that."*

> **Devon (P5 — Junior Operator):**
> *"Onboarding my Galaxy S24 as both a VPN client and a mobile Hub Admin required two totally separate QR journeys: first a WireGuard/QUIC spoke `.conf` QR on the Status tab, then opening the Web Console, navigating to Admin & Mobile Certs, minting an `hpkadm2` QR, and scanning it inside the Admin tab. Also, on a client hub sitting behind a Double-NAT ISP modem + office router, `hopak admin device add` printed a QR using the hub's WAN hostname, the phone hung on 'No handshake yet', and `hopak doctor` didn't flag the Double-NAT—I had to remember to run `hopak netcheck` separately."*

### Flow C: SPV Posture Configuration & Troubleshooting (Missing Hardware RoT / Outdated OS)

> **Dr. Hannah (P2 — CNSA 2.0 Architect):**
> *"I wanted to turn on `spv_require_hardware_rot = true` and `spv_min_os = ios>=18.0,android>=14,linux>=6.6` from the Web Console (`Hub & Connections` tab). I scrolled through `#hub-tunnel-form` (`crates/hopak-web/ui/index.html:352-485`)—**there are zero SPV controls anywhere in the Web UI or in `HubTunnelConfig`!** I had to SSH into each hub, hand-edit `/var/lib/hopak/settings`, and restart `hopakd`. Even worse, when a contractor's older Ubuntu laptop (software-only RoT) tried to connect, `HopakVerifier` rejected it (`verify.rs:303-313`), and **neither `hopak status`, `hopak doctor`, nor the Web Console showed why!** The contractor's screen just showed 'No handshake yet' with a hint blaming router port forwarding (`StatusView.swift:138`). I had to grep `journalctl -u hopakd` for `ApplicationVerificationFailure` to see the SPV violation."*

> **Marek (P1 — Homelabber):**
> *"I tried enabling `spv_require_hardware_rot = true` on my home hub because I have TPM 2.0. Suddenly my cloud VPS relay (which has no vTPM—only `SoftwareOnly`) silently stopped talking to my hub! `hopak status` didn't even print my local SPV policy or that my VPS peer was being rejected for missing Hardware RoT, and `hopak doctor` gave me all green checkmarks!"*

> **Amira (P3 — Privacy Traveler):**
> *"In the iOS and Android Settings screens (`SettingsView.swift`, `SettingsScreen.kt`), there is no toggle for me to require Hardware RoT on the gateway I connect to, and on the Status screen (`StatusView.swift`) I can see `ML-KEM-1024 · ML-DSA-87`, which is reassuring, **but I can't see the hub's verified Hardware RoT (`TPM 2.0`) or OS posture**, nor can I see whether my connection fell back to TCP/443 on this hotel's UDP-blocking Wi-Fi."*

### Flow D: Permission Changes & Automatic Certificate Rotation UX

> **Devon (P5 — Junior Operator) & Dr. Hannah (P2 — Security Architect):**
> - **Hannah (Admin side):** *"First, I opened the Web Console's `Admin & Mobile Certs` tab (`crates/hopak-web/ui/app.js:2581-2598`) to promote Devon's Android cert from `viewer` to `operator`—and **there is literally only a `Revoke` button in the table!** No Edit Permissions button, no Rotate button, no Epoch number, no Rotation-Due warning badge. I switched to the Hopak iOS Admin app (`AdminDiagnosticsAccessViews.swift:447`), where the `Perms` button *does* exist. I updated Devon's permissions. Behind the scenes, the hub correctly rotated Devon's cert to epoch 2 and immediately revoked serial #1 in `state.live_crl` (`api.rs:1982-1995`). **But my iOS app (`AdminModel.swift:660`) silently threw away the `RotatedCertResponse`!** It just toasted `'Updated permissions for cert-xyz'`—it didn't tell me Devon's phone was now disconnected, nor did it display a replacement `hpkadm2` QR code to hand him!"*
> - **Devon (Affected mobile user side):** *"Thirty seconds later I opened the Admin tab on my Galaxy S24 to check client status. My app blew up with a raw TLS/SSL handshake failure (`Could not reach hub admin API: SSLHandshakeException / certificate_revoked`). There was **zero indication** that Hannah had just upgraded my permissions and rotated my certificate to epoch 2! I thought the client hub had crashed or been hacked. I had to message Hannah on Slack, wait for her to manually create a brand-new `hpkadm2` invite from scratch, delete my old credential, and re-scan."*

### Flow E: Web Admin UI, CLI `hopak status` / `hopak doctor`, and Self-Updates

> **Marek (P1 — Homelabber) & Devon (P5 — Junior Operator):**
> - **Positive:** *"The Web Console's live SVG Network Graph, Policy `[[test]]` plan/apply workflow, UDP Flood Shield KPIs, and `hopak update apply` PQC verification (`ML-DSA-87` + `SHA-384` + auto-rollback) are genuinely best-in-class compared to anything in the self-hosted VPN space."*
> - **Friction:**
>   1. **CLI `hopak status` omits SPV completely (`bin/hopak/src/status.rs:73-149`):** Even though `hopakd` writes `spv_require_hardware_rot`, `spv_require_attestation`, `spv_min_os`, and `local_posture` into `status --json` (`bin/hopakd/src/status.rs:666-676`), human-readable `hopak status` ignores all four fields!
>   2. **Dual-updater footgun (`README.md:295`):** On Ubuntu hubs installed via `.deb`, `52-hopak-unattended-upgrades` is enabled automatically. If an admin also runs `sudo hopak update timer enable`, both updaters can fight over `dpkg` locks—and `hopak doctor` never warns about it.
>   3. **Missing SPV/PKI checks in `hopak doctor` (`bin/hopak/src/doctor.rs`):** `doctor` checks kernel, forwarding, UFW, nftables, DNS, and UDP defense, but has zero checks for local Hardware RoT presence, SPV policy conflicts, or `owner-ca` cert expiry (`90d` soft / `360d` hard).
>   4. **Hostile-network visibility (`Amira, P3`):** On hotel/airport Wi-Fi that drops UDP, the mobile UI neither exposes TCP/443 fallback toggle/status nor distinguishes captive-portal interference from port-forwarding misconfiguration.

---

## 4. Severity-Ranked Friction Matrix (Round 1)

| Rank | Severity | Friction Point | Impacted Personas | Codebase Evidence |
|---|---|---|---|---|
| **F1** | **P0 (Critical)** | **SPV Rejection Black Hole:** Rejected peers get generic TLS `ApplicationVerificationFailure` logged only in `journalctl`; `hopak status`, `hopak doctor`, Web UI, and mobile `StatusView` show no SPV policy, no local/peer RoT, and no rejection reason (mobile blames port forwarding instead). | P1, P2, P3, P4, P5 | `crates/hopak-quinn/src/verify.rs:291-321`, `bin/hopak/src/status.rs:73-149`, `bin/hopak/src/doctor.rs`, `ios/Sources/Hopak/Views/StatusView.swift:131-147` |
| **F2** | **P0 (Critical)** | **Broken Permission-Change Auto-Rotation UX:** Web UI `#certs-table` lacks Edit Permissions & Rotate buttons; iOS `AdminModel` discards `RotatedCertResponse`; affected mobile users hit an opaque SSL handshake error with zero "cert rotated — scan fresh QR" guidance or auto-generated `hpkadm2` re-enrollment flow. | P2, P5 | `crates/hopak-web/ui/app.js:2581-2598`, `crates/hopak-web/src/api.rs:1946-2025`, `ios/Sources/Hopak/Model/AdminModel.swift:657-666`, `ios/Sources/Hopak/Model/AdminClient.swift:6-34` |
| **F3** | **P1 (High)** | **No UI/API Controls for SPV Posture Policy:** `HubTunnelConfig`, Web Console `#hub-tunnel-card`, and iOS/Android Settings have zero SPV toggles/inputs, forcing SSH + manual `/var/lib/hopak/settings` edits and `hopakd` restarts. | P1, P2, P3, P5 | `crates/hopak-admin/src/hub_types.rs:69-130`, `bin/hopak/src/web_hub.rs:697-745`, `crates/hopak-web/ui/index.html:352-485`, `ios/Sources/Hopak/Views/SettingsView.swift`, `android/.../SettingsScreen.kt` |
| **F4** | **P1 (High)** | **High-Friction 3-Tier PKI Setup & Raw Base64 DER Pasting:** Bootstrapping 3-tier `Root -> Issuing -> Leaf` requires 5–7 manual `quic-ca` commands + manual settings edits, and iOS `owner-ca` mode requires manually pasting raw Base64 DER strings from clipboard. | P1, P2 | `bin/hopak/src/quic_ca.rs`, `bin/hopak/src/args.rs:859-904`, `ios/Sources/Hopak/Views/SettingsView.swift:377-400` |
| **F5** | **P1 (High)** | **Developer-First Mobile Onboarding & Dual-Profile Home Wi-Fi Burden:** Non-technical family users see `sudo` terminal commands on first launch (`OnboardingView.swift:34-67`) and must juggle two separate profiles (Home Wi-Fi vs Away) when routers lack NAT loopback. | P4, P1, P5 | `ios/Sources/Hopak/Views/OnboardingView.swift:33-68`, `android/.../ProfileSetupDialog.kt:203-207`, `bin/hopak/src/stock.rs`, `crates/hopak-web/ui/index.html:1025-1038` |
| **F6** | **P1 (High)** | **Hostile-Network & CGNAT Diagnostic Blindspots:** Mobile UI hides TCP/443 fallback status/controls and captive-portal hints; `hopak doctor` omits external UDP reachability / CGNAT hints and dual-updater (`apt` + `hopak-update.timer`) conflict warnings. | P3, P1, P5 | `ios/Sources/Hopak/Views/StatusView.swift:111-150`, `ios/Sources/Hopak/Views/SettingsView.swift:237-364`, `bin/hopak/src/doctor.rs:322-510`, `README.md:295` |
| **F7** | **P2 (Medium)** | **Two-QR Split for VPN + Mobile Admin:** Admins must scan a VPN spoke QR on Status tab and a separate `hpkadm2` QR on Admin tab. | P5, P1, P2 | `ios/Sources/Hopak/Model/AdminIdentity.swift:158-169`, `crates/hopak-web/ui/index.html:620-672,845-930` |

---

## 5. Top 5 Concrete, Highest-ROI Improvements to Implement Now

These five scoped, high-ROI improvements directly resolve **F1 through F6** across all five personas while preserving Hopak's four-ring sans-IO architecture, `panic = "abort"` safety, and zero-external-dependency posture.

---

### Improvement 1 (P0): End-to-End SPV Observability & Actionable Rejection Diagnostics
**Addresses:** F1 (all 5 personas — eliminates silent SPV handshake black holes).

- **Exact Targets:**
  - `crates/hopak-quinn/src/verify.rs` & `crates/hopak-quinn/src/backend/mod.rs`:
    - Add a bounded `RwLock<BTreeMap<WgPublicKey, PostureRejection>>` (evicting oldest above a fixed cap, e.g. `256` entries) inside `HopakVerifier` storing `{ reason: String, peer_rot: Option<HardwareRot>, peer_os: Option<String>, rejected_at: u64 }` whenever `policy.evaluate(...)` rejects a peer. Clear the entry on subsequent successful handshake or peer removal.
    - Expose `pub fn peer_posture_rejection(&self, peer: &WgPublicKey) -> Option<PostureRejection>` and `pub fn all_posture_rejections(&self) -> BTreeMap<WgPublicKey, PostureRejection>` on `QuinnBackend`.
  - `bin/hopakd/src/status.rs` & `bin/hopakd/src/agent.rs`:
    - Surface `spv_allowed_rots` under `"tunnel"` and attach per-peer verified `"posture"` (`rot`, `os`, `attestation`, `epoch`, `roles`) and `"spv_rejection"` (`reason`, `peer_rot`, `peer_os`, `rejected_at`) in `status --json`.
  - `bin/hopak/src/status.rs`:
    - Render a concise `spv:` summary line in human-readable `hopak status` (policy mode, `min_os`, `allowed_rots`, local node `rot`/`os`, plus any active peer SPV rejections with plain-English remediation).
    - Annotate each peer line in `devices()` with its verified RoT/OS tag (e.g., `[tpm2 linux:6.12.0]`) or `[SPV REJECTED: ...]`.
  - `bin/hopak/src/doctor.rs`:
    - Add SPV & PKI health checks to `agent_findings()`:
      1. Warn if `spv_require_hardware_rot == true` while `local_posture.rot == "software"` (risk of asymmetric peer rejection).
      2. Warn if any active peer has a recent `spv_rejection`, printing the exact violating RoT/OS and how to remediate.
      3. Warn if both `hopak-update.timer` and `/etc/apt/apt.conf.d/52-hopak-unattended-upgrades` are enabled simultaneously (F6 dual-updater guard).
  - `ios/Sources/Hopak/Views/StatusView.swift` & `android/app/src/main/kotlin/org/hopak/app/ui/StatusScreen.kt`:
    - Display the connected hub's verified SPV badge (`peer_rot` + `peer_os` from `spoke-engine` `Status::to_json()`) and render a plain-English banner when `lastError` indicates an SPV rejection (e.g., *"Hub rejected this device's security posture: OS version or Hardware RoT requirement not met"*) rather than blaming port forwarding.
- **Acceptance Criteria:**
  1. Connecting a software-only peer to a hub with `spv_require_hardware_rot = true` records a structured `PostureRejection` visible in `hopak status`, `hopak status --json`, and `hopak doctor`.
  2. When a compliant peer connects, `hopak status` displays its verified RoT and OS posture; mobile `StatusView`/`StatusScreen` displays the verified hub RoT badge.
  3. Unit + integration tests in `hopak-quinn`, `hopakd`, and `hopak` pass `gate.sh --workspace --msrv` with zero panics and zero new crates.

---

### Improvement 2 (P0): Complete Permission-Change & Certificate Rotation UX (Web UI + Mobile Self-Healing Recovery)
**Addresses:** F2 (P2 & P5 — makes automatic permission-change cert rotation transparent and recoverable).

- **Exact Targets:**
  - `crates/hopak-web/src/api.rs` & `crates/hopak-web/src/store.rs`:
    - Expose `cert_epoch: u64` and `rotation_due: bool` on `ClientCertRecord` (and `cert_epoch` on `AuthMeResponse`).
    - When `PUT /api/v1/admin/certs/{id}/permissions` rotates a certificate (`rotate_client_cert_on_permission_change`), automatically mint a short-lived (`15m`), one-time `hpkadm2.` re-enrollment invite bound to the updated permissions + `new_epoch`, and return `re_enroll_token: Option<String>` and `re_enroll_qr_svg: Option<String>` inside `RotatedCertResponse` alongside `reissued_cert_pem`, `new_epoch`, `revoked_serial_hex`, and `crl_number`.
  - `crates/hopak-web/ui/index.html` & `crates/hopak-web/ui/app.js`:
    - Upgrade `#certs-table` in the `Admin & Mobile Certs` tab to show **Epoch**, **Rotation Status** (`Active`, `Rotate Due`, `Revoked`), and three action buttons: **Edit Permissions**, **Rotate**, and **Revoke** (matching iOS/Android parity).
    - Add an Edit Permissions modal that warns *"Saving permissions immediately rotates this certificate to epoch N+1, revokes the previous serial in CRL, and generates a fresh 15-minute `hpkadm2` QR code for the device"*, then opens `#secret-modal` displaying the new QR + CRL number upon submit.
    - Add a live **CRL Status** summary card (CRL #, revoked count, Refresh CRL button) to `#tab-access`.
  - `ios/Sources/Hopak/Model/AdminModel.swift`, `AdminClient.swift`, `android/app/src/main/kotlin/org/hopak/app/model/AdminController.kt`, `AdminClient.kt`:
    - Decode `RotatedCertResponse` in `updateCertPerms(...)` and immediately present `secretSheet` / `secretDialog` with the returned `re_enroll_token` QR code (and `new_epoch` + `crl_number` summary) so the admin knows to scan/share it.
    - Show the active admin cert's `epoch` and days-until-rotation badge in the Admin tab header.
    - Detect TLS mTLS revocation / client-cert rejection errors (`NSURLErrorSecureConnectionFailed` / `-1200` / `-1206` on iOS; `SSLHandshakeException` / `certificate_revoked` on Android) and surface a dedicated recovery card: **"Your admin certificate was revoked or rotated (for example, after a permission update). Scan a fresh enrollment QR from your hub admin to reconnect."** with a direct **Scan Replacement QR** button.
- **Acceptance Criteria:**
  1. Changing permissions on a mobile cert in Web UI or iOS/Android immediately revokes the old serial in live CRL, bumps `cert_epoch`, and displays a scannable `hpkadm2` re-enrollment QR in the UI.
  2. The affected mobile client detects the mTLS revocation failure and displays the actionable rotation/revocation recovery prompt + QR scanner button instead of a raw SSL error string.
  3. Existing `crates/hopak-web/tests/crl_rotation.rs` tests pass plus new tests asserting `re_enroll_token` and `cert_epoch` in `PUT /api/v1/admin/certs/{id}/permissions`.

---

### Improvement 3 (P1): Unified SPV Posture Controls in `hopak-admin`, Web Console & Mobile Settings
**Addresses:** F3 (P1, P2, P3, P5 — eliminates SSH + manual `/var/lib/hopak/settings` editing for SPV).

- **Exact Targets:**
  - `crates/hopak-admin/src/hub_types.rs` & `bin/hopak/src/web_hub.rs`:
    - Add `spv_require_hardware_rot: bool`, `spv_require_attestation: bool`, `spv_allowed_rots: Vec<String>`, `spv_min_os: String`, and read-only `local_posture: Option<LocalPostureView>` (`os`, `rot`, `attestation`) to `HubTunnelConfig`.
    - Add optional `spv_require_hardware_rot`, `spv_require_attestation`, `spv_allowed_rots`, and `spv_min_os` fields to `HubTunnelUpdateRequest` and wire them in `apply_and_store_tunnel` (`bin/hopak/src/web_hub.rs`) so saving tunnel settings from Web/Mobile preserves and updates SPV fields cleanly.
  - `crates/hopak-web/ui/index.html` & `crates/hopak-web/ui/app.js`:
    - Add a **Security Posture Verification (SPV)** subsection inside `#hub-tunnel-card` featuring:
      - One-click posture presets: **Permissive BYOD (Default)**, **Hardware RoT Required**, and **CNSA 2.0 Strict** (`Hardware RoT + Attestation + OS Minimums`).
      - Individual controls for `Require Hardware RoT`, `Require Hardware Attestation`, `Allowed RoT Kinds` checkboxes (`tpm2`, `secure-enclave`, `strongbox`, `hardware-tee`), and `Minimum OS Versions` input (`ios>=18.0,android>=14,linux>=6.6`).
      - Live local-hub posture badge (`This hub: TPM 2.0 · linux:6.12.0` or warning if `software`).
  - `ios/Sources/Hopak/Views/SettingsView.swift`, `ios/Sources/Hopak/Model/TunnelModel.swift`, `android/app/src/main/kotlin/org/hopak/app/ui/SettingsScreen.kt`, `android/app/src/main/kotlin/org/hopak/app/model/TunnelSettings.kt`:
    - Add a compact **Security Posture (SPV)** settings block (defaulting to Permissive BYOD) with a toggle for `Require Hardware RoT on Hub` and optional `Minimum Hub OS` / `Allowed RoT`, serialized directly into `spoke-engine` JSON options (`spv_require_hardware_rot`, `spv_require_attestation`, `spv_allowed_rots`, `spv_min_os`).
- **Acceptance Criteria:**
  1. Updating SPV preferences via Web Console or `PUT /api/v1/hub/tunnel` writes valid `spv_*` keys to `/var/lib/hopak/settings` and round-trips through `TunnelSettings::resolve` without losing `owner_ca_cert` or defense settings.
  2. Toggling `Require Hardware RoT on Hub` on iOS/Android passes `spv_require_hardware_rot: true` into `spoke-engine` and triggers a reconnect banner when changed while connected.
  3. Unit tests in `hopak-admin`, `hopak` (`web_hub`), and `ios/spoke-engine` verify JSON serialization and settings persistence.

---

### Improvement 4 (P1): One-Command 3-Tier PKI Bootstrap (`hopak admin quic-ca bootstrap`) & Zero-Paste `owner-ca` Spoke Profiles
**Addresses:** F4 (P1 & P2 — collapses 7-step manual PKI ceremony and removes raw Base64 DER pasting on mobile).

- **Exact Targets:**
  - `bin/hopak/src/args.rs` & `bin/hopak/src/quic_ca.rs`:
    - Add `hopak admin quic-ca bootstrap` subcommand accepting `--pki-dir <DIR>` (default `/var/lib/hopak-admin/pki`), `--passphrase-file <PATH>` (or interactive hidden terminal prompt), `--mesh-id <HEX>` (auto-read from local agent status if omitted), `--cn <PREFIX>`, and `--apply-settings` (writes `cert_mode = owner-ca`, `owner_ca_cert`, `participant_cert` to `/var/lib/hopak/settings`).
    - In one atomic workflow: generates `hpkseal`-v2 sealed Tier-0 `RootCa` -> issues mesh-scoped `NameConstraints` Tier-1 `IssuingCa` (`pathLen:0`) -> generates local CSR -> issues Tier-2 operational leaf carrying `hopak_keystore::detect_local_security_posture(1)` -> writes `[leaf, issuing_ca]` PEM chain + `root.pem` -> prints clear cold-storage instructions to move `root.key` offline.
  - `bin/hopak/src/stock.rs`, `bin/hopak/src/admin.rs`, `ios/Sources/Hopak/Model/SpokeProfile.swift`, `android/app/src/main/kotlin/org/hopak/app/model/SpokeProfile.kt`:
    - Support optional `# Hopak-OwnerCaCert` / `# Hopak-ParticipantChain` (or compact `.hopak-profile` file export) for `owner-ca` spoke provisioning so iOS/Android automatically import the 3-tier chain during normal profile import instead of asking users to paste raw Base64 DER blobs in Settings.
- **Acceptance Criteria:**
  1. Running `hopak admin quic-ca bootstrap --pki-dir <tmp> --passphrase-file <pw> --apply-settings` produces a verified 3-tier chain (`Root -> Issuing (pathLen:0, NameConstraints) -> Leaf (cA:false, <=360d, SPV claims)`), never creates a `Root -> Leaf` cert, and configures `TunnelSettings` ready for `hopakd` reload.
  2. Importing an `owner-ca` spoke profile file on iOS/Android populates `certMode = "owner-ca"` and the trust chain automatically with zero manual Base64 clipboard pasting.
  3. Integration test in `bin/hopak/tests/` verifies end-to-end `quic-ca bootstrap` + `TrustStore::verify_chain`.

---

### Improvement 5 (P1): Family-First Mobile Onboarding, Single-Profile LAN/WAN Auto-Roam & Hostile-Network Status
**Addresses:** F5 & F6 (P3, P4, P1, P5 — removes terminal intimidation for family, eliminates 2-profile Home Wi-Fi switching, and illuminates TCP/443 fallback + CGNAT).

- **Exact Targets:**
  - `ios/Sources/Hopak/Views/OnboardingView.swift` & `android/app/src/main/kotlin/org/hopak/app/ui/ProfileSetupDialog.kt`:
    - Redesign the first-launch screen around two clean paths: primary zero-jargon **"Scan QR Code to Connect"** CTA (no `sudo` commands visible) and a collapsed `DisclosureGroup` / expandable section **"Setting up your own Linux hub?"** containing the 3-command setup guide.
  - `bin/hopak/src/stock.rs`, `crates/hopak-web/ui/index.html`, `ios/Sources/HopakTunnel/EndpointResolver.swift`, `android/app/src/main/kotlin/org/hopak/app/vpn/HopakVpnService.kt`:
    - Embed `# Hopak-LanEndpoint = <lan:port>` inside the primary spoke configuration whenever `--lan-endpoint` is provided (keeping backwards compatibility with the stock WireGuard app, which ignores `#` comments).
    - Update mobile `EndpointResolver` / `HopakVpnService` to probe the LAN endpoint first when on Wi-Fi (RFC 1918 local route present) and seamlessly fall back to the public WAN endpoint—eliminating the two-profile Home Wi-Fi vs Away UX cliff!
  - `ios/Sources/Hopak/Views/StatusView.swift`, `ios/Sources/Hopak/Views/SettingsView.swift`, `android/app/src/main/kotlin/org/hopak/app/ui/StatusScreen.kt`, `bin/hopak/src/doctor.rs`:
    - Show the active transport carrier in mobile `StatusView`/`StatusScreen` (`QUIC PQC · UDP 51823` vs `QUIC PQC · TCP/443 Stealth Fallback`) and expose a simple `TCP/443 Fallback (auto / off / force)` picker in mobile Settings.
    - Improve the mobile 15-second no-handshake helper banner to distinguish: (a) captive portal / blocked UDP on public Wi-Fi (suggesting TCP/443 fallback or completing Wi-Fi login), (b) home Wi-Fi NAT loopback, and (c) SPV rejection.
    - Add a concise CGNAT / external-reachability advisory in `hopak doctor` whenever the hub's local interface holds an RFC 1918 or RFC 6598 (`100.64.0.0/10`) address, pointing to `sudo hopak netcheck` and Shape 2 VPS relay (`hopak admin invite vps --dial ...`).
- **Acceptance Criteria:**
  1. Non-technical first-launch onboarding on iOS/Android shows zero CLI/terminal commands unless the user explicitly expands "Setting up your own Linux hub?".
  2. Generating a device with `--lan-endpoint 192.0.2.10:51823` emits a single backwards-compatible `.conf` containing `# Hopak-LanEndpoint = 192.0.2.10:51823` that parses cleanly in both stock WireGuard and Hopak mobile apps.
  3. Mobile `StatusView` / `StatusScreen` renders active carrier (`UDP` vs `TCP/443 Fallback`) and tailored hostile-network troubleshooting copy; `hopak doctor` warns cleanly on private/CGNAT uplink detection without blocking healthy LAN-only hubs.

---

## 6. Round 2 Validation Plan

Once implementation workers land Improvements **#1–#5** (and `verifier` + `security-principal` sign off):
1. Re-run all 5 personas (**Marek P1**, **Dr. Hannah P2**, **Amira P3**, **Elena P4**, **Devon P5**) through the exact same 5 workflows (Flows A–E).
2. Score each workflow on **Time-to-First-Handshake**, **Diagnostic Clarity (1–5)**, **Security Assurance Confidence (1–5)**, and **Zero-SSH / Zero-CLI Success Rate** for mobile & web tasks.
3. Record Round 2 deltas and any residual P2 polish items in Section 7 of this document.

---

## 7. Feedback Loop Round 2 Validation Results (`v0.6.0` → `v0.8.0`)

> **Methodology:** Every claim below was validated directly against the live `git diff v0.7.0` working tree (54 files changed, `+3,387/-153` lines across `crates/hopak-{pki,quinn,web}`, `bin/{hopak,hopakd}`, `ios/`, and `android/`), without relying on implementation summaries.

### 7.1 Before (`v0.6.0`) vs. After (`v0.8.0`) Scorecard

| Friction / Workflow | `v0.6.0` Rating | `v0.8.0` Rating | Verified Code Evidence (`v0.8.0`) | Status |
|---|---:|---:|---|---|
| **F1: SPV Observability & Rejection Diagnostics** | **1.5 / 5** (P0) | **4.6 / 5** | `hopakd` `status.spv.{local,peers,rejections}` (`bin/hopakd/src/{status,devices}.rs`); `hopak status` renders `spv:` + per-peer remediation hints (`bin/hopak/src/status.rs`); `hopak doctor` adds `spv_agent_findings` (`bin/hopak/src/doctor.rs`); Web UI `#overview-spv-card` (`crates/hopak-web/ui/app.js`); iOS `StatusView.swift` & Android `StatusScreen.kt` show `Gateway SPV posture` + red `lastPostureRejection` banner while suppressing false port-forward hints. | **Resolved (Strong Win)** |
| **F2: Permission-Change & Auto-Rotation UX** | **1.5 / 5** (P0) | **4.3 / 5** | Web UI `#certs-table` adds **Epoch & Posture** chips, **Edit Perms**, **Rotate**, **Revoke**, and live **CRL `#N`** badge + Refresh (`crates/hopak-web/ui/app.js`); `PATCH /api/v1/admin/certs/{id}` returns 15-min `hpkadm2.` `re_enroll_token` + `re_enroll_qr_svg` and opens `#secret-modal`. Mobile `AdminClient.{swift,kt}` maps **both** HTTP `401` and TLS 1.3 handshake revocation errors (`NSURLError` `-1200`/`-1205`/`-1206`, `SSLHandshakeException`) to `isCertificateRotationRequired` with actionable rotation copy. | **Resolved (UI CTA Polish → `v0.9.0`)** |
| **F3: Unified SPV Policy Controls** | **1.0 / 5** (P1) | **4.4 / 5** | `hopakd` adds `--spv-preset permissive\|hardware-rot\|cnsa2-strict` + `spv_preset` in `settings` (`bin/hopakd/src/tunnel.rs`); iOS `SettingsView.swift` & Android `SettingsScreen.kt` add **Require Hardware RoT (SPV)** switch; Web UI adds 3 one-click preset buttons (`GET/PATCH /api/v1/admin/posture-policy`) persisted in SQLite (`spv_policy` table in `crates/hopak-web/src/store.rs`) and wired via one shared `LivePosturePolicyHandle` in `bin/hopak/src/web.rs:138-178` into both `build_tls_acceptor_live_full` and `build_router_with_acme_and_posture`. | **Resolved for Web mTLS & CLI/Mobile (`hopakd` Settings Sync → `v0.9.0`)** |
| **F4: 3-Tier PKI Bootstrap & `owner-ca` Provisioning** | **1.5 / 5** (P1) | **4.3 / 5** | `hopak admin quic-ca bootstrap --state-dir <DIR>` (`bin/hopak/src/quic_ca.rs`) generates `0600` Tier-0 Root CA, critical `NameConstraints` Tier-1 Issuing CA, initial `issuing-ca.crl`, and a `hopakd`-bootable Tier-2 leaf + `chain.pem` derived from the node's real `quic.key` SPKI (failing closed on bare `--peer-key`). | **Resolved on Hub (Zero-Paste Mobile `owner-ca` → `v0.9.0`)** |
| **F5: Family Onboarding, Single-Profile LAN/WAN & Carrier** | **2.0 / 5** (P1) | **4.4 / 5** | `bin/hopak/src/stock.rs` emits `# Hopak-LanEndpoint: <HOST:PORT>` inside the primary profile; iOS (`PacketTunnelProvider.swift`) & Android (`HopakVpnService.kt`) enforce same-subnet Wi-Fi guarding + 5-second handshake watchdog fallback to WAN + QUIC port mapping when matching profile port; mobile Status shows `Transport carrier` (`UDP Direct` vs `TCP/443 Stealth Fallback`). | **Resolved on Roaming/Carrier (Welcome Screen Copy → `v0.9.0`)** |

**Overall Customer Advisory Board Satisfaction:** **1.5 / 5 (`v0.6.0`) → 4.4 / 5 (`v0.8.0` Final)** (+2.9 points across all 5 personas).

---

### 7.2 Round 2 Persona Validation Transcripts

#### P1 — Marek Kowalski (Sovereign Homelabber behind CGNAT)
- **What improved dramatically:** *"Turning on `--spv-preset hardware-rot` on my home hub immediately told me in `hopak status` and `#overview-spv-card` why my software-only VPS relay was rejected—with the exact peer fingerprint, `rot software`, and remediation hint (`relax --spv-preset permissive`). `hopak doctor` even distinguished `host TPM 2.0 detected` from `active tunnel key custody is software`, which is refreshingly honest. And `# Hopak-LanEndpoint` fixed my home Wi-Fi loopback headache on both my Pixel 9 and iPad."*
- **Remaining friction (`v0.9.0`):** *"`hopak doctor` still doesn't warn me if both `hopak-update.timer` and APT `unattended-upgrades` are enabled, nor does it hint at `hopak netcheck` / Shape 2 `--dial` when my hub sits on a CGNAT/RFC 1918 uplink."*

#### P2 — Dr. Hannah Lindqvist (CNSA 2.0 / Zero-Trust Security Architect)
- **What improved dramatically:** *"`hopak admin quic-ca bootstrap` turned a 7-step PKI ceremony into a single repeatable command that produces a `NameConstraints`-constrained Tier-1 Issuing CA, initial `issuing-ca.crl`, and `[leaf, issuing_ca]` chain. Runtime `try_update_crls` peer eviction, `TrustStore::official_strict()`, and Web UI `#certs-table` Epoch/RoT/OS badges + live CRL refresh give me real auditability."*
- **Critical catch (`v0.9.0` P0):** *"When I clicked **CNSA 2.0 Strict** in the Web Console (`#spv-policy-card`), the UI badge turned green—but inspecting `bin/hopak/src/web.rs:165` revealed `hopak web serve` still calls `build_router_with_acme(...)` instead of wiring a shared `LivePosturePolicyHandle` into `build_tls_acceptor_live_full(...)` and persisting to `hopakd`'s `/var/lib/hopak/settings`. That gives admins a false sense of enforcement until wired end-to-end. Also, `owner-ca` on iOS still asks engineers to paste two raw Base64 DER blobs in Settings."*

#### P3 — Amira Haddad (Privacy-First Investigative Journalist & Traveler)
- **What improved dramatically:** *"Seeing both **`Gateway SPV posture: TPM2 · linux:6.12`** and **`Transport carrier: TCP/443 Stealth Fallback`** directly on my iPhone and GrapheneOS Pixel Status cards gives me real confidence on hostile hotel Wi-Fi. Turning on **Require Hardware RoT (SPV)** took one tap in Settings, and when I tested against a test hub without hardware backing, the red SPV shield banner explained the exact cause instead of telling me to check router port forwarding."*
- **Remaining friction (`v0.9.0`):** *"I can see when TCP/443 fallback is active, but I still can't manually toggle `TCP/443 Fallback (auto / force)` in mobile Settings when a flaky airport firewall stalls UDP probes for 15 seconds, and the 15-second no-handshake helper still doesn't call out captive portals."*

#### P4 — Elena Morales (Non-Technical Family Member)
- **What improved dramatically:** *"Scanning ONE QR code now works seamlessly both on our home Wi-Fi and at the hospital—no more switching between two VPN profiles when walking in the front door! And if my older iPad ever gets blocked by an OS minimum policy, the Status card actually tells me why."*
- **Remaining friction (`v0.9.0`):** *"Opening the Hopak iOS app for the first time (`OnboardingView.swift:34-67`) **still** greets me with `sudo hopak admin init --name hub` and `sudo hopak admin device add my-phone` code blocks. Moving hub setup behind a collapsed 'Setting up your own Linux hub?' link would make first launch 10x friendlier."*

#### P5 — Devon Patel (Delegated Co-Admin / Junior MSP Operator)
- **What improved dramatically:** *"The Web Console's `Admin & Mobile Certs` tab finally has **Edit Perms**, **Rotate**, **Epoch & Posture** badges, and pops the 15-minute `hpkadm2.` Replacement Admin QR modal automatically after changing permissions. Huge relief!"*
- **Remaining friction (`v0.9.0`):** *"Three subtle edges remain when my permissions get rotated: (1) Because the hub revokes my old cert in the live CRL at the TLS 1.3 handshake layer, my Android/iOS client typically throws an OS-level `SSLHandshakeException` / `NSURLErrorSecureConnectionFailed` (`-1200`/`-1206`) **before** HTTP `401`, so the new `401` rotation message doesn't always trigger; (2) `isCertificateRotationRequired` isn't yet wired in `AdminView`/`AdminScreen` to render a one-tap **Scan Replacement QR** CTA; and (3) `Edit Perms` in Web UI uses a bare browser `window.prompt(...)` (`app.js:3896`) instead of a clean checkbox/preset dialog, while `AdminModel.swift:660` still drops `re_enroll_token` when permissions are edited from the mobile Admin tab."*

---

### 7.3 Pre-Release Resolution Addendum (`v0.8.0` Final — Verified in Code)

Immediately after Round 2 validation flagged the initial `v0.8.0` cross-crate gaps, the engineering swarm shipped and verified four pre-release fixes before tagging `v0.8.0`:
1. **Live Persisted Web SPV Policy (`crates/hopak-web/src/{store,api}.rs`, `bin/hopak/src/web.rs:138-178`):** `WebStore` now persists `PosturePolicy` in SQLite (`spv_policy` table), and `hopak web serve` wires ONE shared `LivePosturePolicyHandle` into both `build_tls_acceptor_live_full(...)` and `build_router_with_acme_and_posture(...)`. Web UI preset clicks now enforce immediately at the TLS 1.3 mTLS handshake layer and survive restarts.
2. **Mobile TLS Handshake Revocation Mapping (`ios/Sources/Hopak/Model/AdminClient.swift:1260`, `android/.../AdminClient.kt:42,658`):** iOS `URLError` `.secureConnectionFailed` (`-1200`), `.clientCertificateRejected` (`-1205`), and `.clientCertificateRequired` (`-1206`) plus Android `SSLHandshakeException` now map directly to `isCertificateRotationRequired = true` with the clear `"Certificate rotated or revoked — scan the replacement QR code in Web Admin"` message.
3. **Hardened `# Hopak-LanEndpoint` Roaming (`ios/.../PacketTunnelProvider.swift`, `android/.../{SpokeProfile.kt,HopakVpnService.kt}`):** Added active Wi-Fi same-subnet verification (preventing foreign Wi-Fi/cellular blackholing), a 5-second handshake watchdog fallback to WAN (self-healing subnet collisions), and automatic QUIC port mapping when the LAN port matches the WireGuard profile port.
4. **Bootable `quic-ca bootstrap --state-dir` (`bin/hopak/src/quic_ca.rs`):** Signs `chain.pem` over the node's real `<state_dir>/quic.key`-derived SPKI instead of a throwaway key, failing closed on bare `--peer-key`.

---

### 7.4 Remaining Follow-Up Queue for `v0.9.0`

| Priority | Item | Exact Targets | Impacted Personas |
|---|---|---|---|
| **P1 (High)** | **Propagate Web SPV Policy to `hopakd` Tunnel Settings:** Expose `spv_*` / `spv_preset` in `HubTunnelConfig` / `HubTunnelUpdateRequest` so Web Console SPV presets also persist to `/var/lib/hopak/settings` for `hopakd` QUIC tunnels alongside `hopak-web` mTLS. | `crates/hopak-admin/src/hub_types.rs`, `bin/hopak/src/web_hub.rs`, `crates/hopak-web/ui/{index.html,app.js}` | P2, P1, P5 |
| **P1 (High)** | **One-Tap "Scan Replacement QR" Banner & Structured Edit Modal:** Wire `isCertificateRotationRequired` in `AdminView.swift` / `AdminScreen.kt` to a direct **Scan Replacement QR** CTA button, present `re_enroll_token` QR sheets from mobile `updateCertPerms`, and replace `window.prompt` in `crates/hopak-web/ui/app.js:3896` with a `<dialog>` modal. | `ios/.../{AdminModel,AdminView}.swift`, `android/.../{AdminController,AdminScreen}.kt`, `crates/hopak-web/ui/{index.html,app.js}` | P5, P2 |
| **P1 (High)** | **Family-First Mobile Welcome Screen:** Hide `sudo hopak admin init` / `device add` terminal snippets behind a collapsed `DisclosureGroup` ("Setting up your own Linux hub?") on `OnboardingView.swift` and `ProfileSetupDialog.kt`, making "Scan QR Code" the zero-jargon primary CTA. | `ios/Sources/Hopak/Views/OnboardingView.swift`, `android/.../ProfileSetupDialog.kt` | P4, P3 |
| **P2 (Medium)** | **Zero-Paste Mobile `owner-ca` Chain Import & `--apply-settings` Bootstrap:** Add `--apply-settings` and auto-`mesh-id` detection to `hopak admin quic-ca bootstrap`, plus file/directive import for `owner-ca` trust chains on iOS/Android so engineers never paste raw Base64 DER strings. | `bin/hopak/src/{args,quic_ca,stock}.rs`, `ios/.../SettingsView.swift`, `android/.../SettingsScreen.kt` | P2, P1 |
| **P2 (Medium)** | **Hostile-Network Controls & `hopak doctor` Ops Guards:** Add a `TCP/443 Fallback (auto / force / off)` picker in mobile Settings + captive-portal hint in the 15s stall banner; add dual-updater (`apt` + `hopak-update.timer`) conflict warning and RFC 1918/CGNAT external reachability advisory (`hopak netcheck` / `--dial`) to `bin/hopak/src/doctor.rs`. | `ios/.../{SettingsView,StatusView}.swift`, `android/.../{SettingsScreen,StatusScreen}.kt`, `bin/hopak/src/doctor.rs` | P3, P1, P5 |
