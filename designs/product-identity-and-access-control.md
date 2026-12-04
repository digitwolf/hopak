# Hopak Product Usability, Mutual Authentication, and Path-Aware Access Control

Date: 2026-12-04
Status: Consolidated Design Proposal (synthesizes product usability, mesh-wide mutual authentication, and `version = 2` path-aware access control; complements `DESIGN.md` and `designs/quinn-pqc-backend.md`)

> **Scope note:** This document specifies proposed post-M1/M2/M3 enhancements for owner review. Implemented post-quantum QUIC (`hopak-quinn`, CNSA 2.0 `SelfIssued` + `OwnerCa`, Linux `hopakd` + iOS `spoke-engine` + Swift UI) is documented separately in `designs/quinn-pqc-backend.md`.

---

## 1. Executive Summary & Design Goals

Hopak's core architecture delivers a zero-trust control plane (owner-signed `Roster`, device-signed `NodeRecord`, unprivileged `AF_UNIX`-only coordinator), dual sibling data-plane backends (in-kernel WireGuard and userspace CNSA 2.0 PQC QUIC on Linux and iOS), and blind nested relays. Three product-level gaps remain before wide customer adoption:

1. **Identity stops at L3:** Applications see only tunnel IPs (`100.80.7.x` / ULA) with no local `WhoIs` directory, no peer-sync mutual auth (`TCP 8767`), and no zero-CA application mTLS / zero-TOFU SSH integration.
2. **Access control lacks a path axis and pre-sign safety:** Policy v1 controls *who* and *ports* but cannot express *path* (`local`, `direct`, `relay:<x>`, `e2e`, `gateway:<x>`, `exit:<x>`, `via:<x>`), and removing a referenced member/device can fail policy compilation (`ISSUES.md` #11).
3. **Operational & connectivity ergonomics:** Backups/offline authority recovery wait until M5; spokes expire silently at 180 days; non-hairpin routers require dual QR codes; minimal Linux hosts lack `systemd-resolved`; and UDP-blocked networks have no TCP/443 blind-relay carrier.

All proposals below preserve Hopak's core invariants: **no trusted coordinator, no online CA server, sans-IO inner crates (Rings 0–1), default-deny allow-only reply-stateful filtering, and unbrickable control plane.**

| # | Area | Proposed Capability |
|---|---|---|
| **P1** | **Universal Device Identity** | Roster-anchored `DeviceIdentity` (`node_id`, `name`, `owner`, `display_name`, `tags`, `roles`, `auth_level`, SAS fingerprint) exposed via `/run/hopak/whois.sock`, `hopak ls`/`whois`, DNS `TXT`, and iOS `Network` tab. |
| **P2** | **Honest Assurance Tiers** | Explicit distinction everywhere between **`e2e_mutual`** (members with Ed25519 `identity_pub` + E2E tunnel) and **`gateway_vouched`** (stock spokes terminated at a named gateway). |
| **P3** | **Protocol Mutual Auth (`PeerAuth` v2)** | Symmetric nonce + channel-bound Ed25519 auth on `sync_port` (`TCP 8767`) and Shape-3 control streams, closing local port-squatting (`ISSUES.md` #65). |
| **P4** | **Zero-CA App mTLS & SSH** | Rotating `tls_pub` / `ssh_pub` in signed `NodeRecord` verified directly against `TrustState` (`hopak serve`, `hopak proxy`, `hopak ssh-keys`, `hopak ssh-known-hosts`). |
| **P5** | **Path-Aware Access Control (`version = 2`)** | `[services]`, `owner:`, `kind:device` (`ISSUES.md` #79), `net:internet`, `net:<cidr>`, and `paths` enforced with `@relay_gate` + rate-limited `nflog` → `Suspect` probe + non-destructive `nft` reloads (`ISSUES.md` #32). |
| **P6** | **Pre-Sign Policy Safety** | Mandatory pre-sign `compile` + `check` and `--prune-policy` on `revoke`/`device rm`/`node set` (`ISSUES.md` #11); `hopak policy why`; keep-last-valid-policy fallback (with revocations applied immediately). |
| **P7** | **Day-1 Resilience & Onboarding** | Earlier `backup create/restore` + paper recovery kit + offline rank-1 authority key; Diceware SAS fingerprints; single-passphrase `invite`→`confirm`; `Head.boot_nonce` (`ISSUES.md` #75); `/etc/hosts` DNS fallback. |
| **P8** | **iOS & Reachability Polish** | Single-profile WAN/LAN failover & expiry alerts via wg-quick comments; in-app exit toggle, Ping, Copy buttons, SSID exclusions; unified Roster subnet routes & exit nodes; TCP/443 blind-relay carrier seam. |

---

## 2. Mutual Authentication & Universal Visible Device Identity

### 2.1 Identity & Assurance Model

Every entity in `TrustState` projects to a verified **`DeviceIdentity`**:
- **Identifiers:** `node_id`, `name`, `fqdn` (`<name>.<dns_suffix>`), optional `display_name`, optional `owner`, `kind` (`member` | `device`), `tags`, `roles`, `app_ips`, `standing`, live `path`.
- **Assurance levels:**
  - `e2e_mutual`: Full member (`hopakd` or M4 iOS full member) with Ed25519 `identity_pub` in the owner-signed `Roster`. Neither coordinator nor relay can read or impersonate traffic.
  - `gateway_vouched`: Stock WireGuard or spoke-mode device authenticated to gateway `<gw>` (`vouched_by = <gw>`). Services requiring strict E2E assurance set `--require-auth e2e` or `paths = ["e2e"]`.

### 2.2 Layer 1: Protocol-Level Mutual Auth (`PeerAuth` v2)

On peer sync (`TCP 8767`, negotiated via `Hello.cap >= 3`) and Shape-3 public control streams, both sides sign distinct domain-separated transcripts (`hopak/v1/peer-auth-resp` and `hopak/v1/peer-auth-init`) over `(mesh_id, node_a, node_b, nonce_a, nonce_b, channel_binding)`:
- On in-tunnel streams, `channel_binding = SHA-256(wg_pub_B || wg_pub_A)`; on outer TLS/Noise transports, the TLS exporter / Noise handshake hash.
- Prevents an unprivileged local process from squatting on `sync_port` (`ISSUES.md` #65) since it cannot read `identity.key` (`0600 root`).
- `hopak-coord` remains keyless in Shape 1/2; Shape-3 hosted coordinators hold a Roster-listed coordinator signing key.

### 2.3 Layer 2: Zero-CA Application mTLS & Zero-TOFU SSH

- **Key separation:** Members generate a rotating TLS leaf keypair (`tls_secret`, mode `0600`) and optional `ssh_pub`, publishing public keys in their 7-day refreshed `NodeRecord` (never reusing `identity.key` for TLS).
- **Direct `TrustState` verification (Ring 0 sans-IO):** `hopak_trust::verify_peer_tls_key` checks that the connecting peer is in force, its `NodeRecord` is unexpired, and `record.tls_pub` matches the presented X.509 certificate public key (`spiffe://hopak.<mesh_id_16>/node/<node_id>/<name>`). Revocation takes ~2 s via `Roster` with zero online CA, CRL, or OCSP infrastructure.
- **Ergonomic tooling:**
  - `hopak serve --listen :8443 --upstream 127.0.0.1:3000 --require-auth e2e` terminates mTLS via a restricted `/run/hopak/tls-signer.sock` (`0660`, group `hopak-serve`) and injects authenticated `X-Hopak-{Node-Id,Device,Owner,Tags,Auth-Level,Identity-Fp}` headers (stripping untrusted incoming copies).
  - `hopak proxy` wraps legacy clients in Hopak mTLS; optional host-local loopback cross-signing enables green-padlock browser access without a mesh-wide shared CA private key.
  - `hopak ssh-keys` (`AuthorizedKeysCommand`) and `hopak ssh-known-hosts` (`KnownHostsCommand`) eliminate manual `authorized_keys` distribution and SSH TOFU prompts.

### 2.4 Layer 3: Read-Only `WhoIs` Directory

Keep `/run/hopak/agent.sock` strictly `0600 root`. Expose a separate read-only `/run/hopak/whois.sock` (`0666`) serving immutable `Arc<DirectorySnapshot>` queries (`WhoIs`, `ListDirectory`, `ExplainPolicy`) with zero secrets:
- Surfaces verified identity in `hopak ls`, `hopak whois <ip|name>`, DNS `TXT` records (`"v=hpk1 id=... owner=... auth=... fp=... tags=..."`), and the iOS `Network` tab.
- **Shape-3 scoping seam:** `Params.directory_visibility` (`1 = all` default for personal/team meshes; `2 = policy_peers` for multi-tenant/contractor isolation).

---

## 3. Path-Aware Access Control (`version = 2`)

Extends `DESIGN.md` §8 while keeping `version = 1` byte-for-byte unchanged.

### 3.1 Policy Language (`version = 2`, LL(1) Canonical Grammar)

- **`[services]`:** Maps `<name>` to non-empty primitive port specs (`tcp/`, `udp/`, `icmp`); no nested `svc/` recursion; bounded expansion (≤ 8,192 ranges per rule).
- **Selectors (`src` / `dst`, colon-namespaced):** `*`, `<name>`, `tag:<tag>`, `owner:<owner>`, `kind:member` (`kind:node`), `kind:device` (alias `kind:spoke`, closing `ISSUES.md` #79), plus `dst`-only `net:internet` and canonical `net:<ip>/<len>` (host bits zero, never `/0`).
- **Ports (slash-namespaced, never containing `:` or `@`):** `*`, `icmp`, `tcp/<N[-M]>`, `udp/<N[-M]>`, `svc/<name>`. `TestTarget` splits unambiguously via `split_once('@')` then `rsplit_once(':')` even for IPv6 prefixes (`net:2001:db8:10::/48:tcp/8123@via:hub`).
- **Paths (`paths` in `[[allow]]`):**
  - `local` (on-link LAN direct), `direct` (`local` ∪ non-LAN direct), `relay:*`, `relay:<name>`, `relay:tag:<tag>`, `e2e` (`["direct", "relay:*"]`), `gateway:*`, `gateway:<name>`, `exit:<name|tag:t>` (`dst = ["net:internet"]` only), `via:<name>` (`dst` contains `net:<cidr>` covered by `Member.advertised_routes`), `*` (all mesh paths, never `exit:`/`via:`).
  - Mesh rules default to `paths = ["*"]`; external `net:` rules require explicit `paths` and cannot mix with mesh destinations in one rule.

### 3.2 Multi-Hop Path Geometry & Subnet Disjointness

Because gateways and relays have static endpoints (`DESIGN.md` §5.4), there is no relay×gateway cross-product:
- **Member ↔ Member:** `Local`, `DirectWan`, or one `Relay(r)`.
- **Spoke `S(G)` ↔ Member `B`:** Allowed iff `G ∈ R.gateways` (enforced at both `G` forward and `B` ingress so a compromised gateway cannot inject traffic for unauthorized rules).
- **Spoke `S1(G1)` ↔ Spoke `S2(G2)`:** Allowed iff **both** `G1 ∈ R.gateways` and `G2 ∈ R.gateways`.
- **Subnet route disjointness:** `Roster::from_payload` rejects overlapping non-`/0` `Member.advertised_routes` across members (preserving `AllowedIPs` disjointness on `hpk0`); multiple members may advertise `0.0.0.0/0` / `::/0` as exit nodes.

### 3.3 Enforcement: Zero-Race, Zero-Deadlock, DoS-Safe

1. **Mixed per-port path rules (`@relay_gate` + rate-limited `nflog` → `Suspect` probe):**
   - While Member `A` is on a `direct` path and has `direct`-only ports alongside relayed ports, `ula:<relay>::A` is held in `@relay_gate` (`drop` before WireGuard, zero packet leak).
   - Dropping a packet in `@relay_gate` emits a rate-limited `nflog` group 87 wakeup to `hopakd`, which enters `PathManager::Suspect` and sends a direct `Probe`:
     - If direct is alive (spoofed packet from a compromised relay), `ProbeAck` keeps `A` on direct with zero disruption (DoS defeated).
     - If direct is genuinely dead (e.g. `A` moved to cellular while `B` was idle), `SUSPECT_WAIT` expires, `B` atomically removes `A` from `@peers_on_direct`, adds `A` to `@peers_via_<relay>`, opens `@relay_gate`, and calls `SetEndpoint` (idle-responder deadlock eliminated).
2. **`local` (on-link LAN) guarantees:**
   - 100% packet-exact against relays/spokes on Linux and iOS, and 100% exact against WAN roaming in `hopak-engine` (iOS).
   - On WAN-exposed Linux hubs with `@peers_on_local` non-empty, `@known_outer_endpoints` triggers immediate `nflog` eviction on unexpected non-LAN outer sources (preventing TCP handshake completion on `local`-only ports).
3. **Non-destructive `nft` reloads (fixes `ISSUES.md` #32):**
   - Replace `delete table inet hopak` with idempotent table/dynamic-set declaration plus atomic `flush chain` / `flush set @allowed_nested_src` inside a single `nft -f -` transaction, preserving `@pinned`, `@relay_gate`, and `@peers_on_*` across unrelated roster updates.
4. **Compiler & `Reachability` efficiency:**
   - `PathPorts` shares canonical `(PathSet, Ports)` buckets via `Arc` memoized by `RuleSet` bitmask.
   - `Compiled::without(&gone)` deterministically prunes vanished peers, relays, and gateways without re-parsing TOML.
   - `Reachability::diff` (`policy plan`) omits `@...` whenever a change holds across all feasible paths (keeping v1 diffs noise-free).

---

## 4. Operational Safety, Onboarding, and Connectivity Proposals

### 4.1 Pre-Sign Policy Safety & Resilient Failure Semantics (`ISSUES.md` #11)
- Every mutating admin command (`revoke`, `device rm`, `node set`) runs `hopak_policy::compile` + `check` on the candidate roster **before** prompting for the authority passphrase.
- `--prune-policy` interactively removes dangling references in `src`, `dst`, `paths`, and `[[test]]` and displays the `policy plan` diff before signing.
- `hopak policy why <src> <dst> <port> [--path <path>]` explains both the static rule verdict and live path compliance.
- **Fallback semantics (proposed row 57 amendment):** If a verified roster carries uncompilable policy text, always apply membership changes and revocations immediately while retaining the last valid `Compiled` policy stripped by `Compiled::without(&revoked_or_gone)` and raising `Alarm::PolicyFault` (falling back to `Compiled::without_rules` only at cold start).

### 4.2 Day-1 Recovery & Low-Friction Enrolment
- **Early backups & offline recovery:** Pull `backup create/restore` and `authority add --offline` forward; prompt for a printable/QR rank-1 paper recovery kit during `hopak admin init` while keeping the working passphrase-sealed key at rank 2, and support secondary break-glass revocation keys.
- **Enrolment UX:** Diceware SAS fingerprints alongside Base32 `EnrolFingerprint`; single-passphrase `mlock`'d wait across interactive `invite` → `confirm`; optional idle-bounded `mlock`'d signing session in `hopak dash`; one-command `hopak admin invite <name> --via-ssh user@host`; `Head.boot_nonce` fixing 60 s post-restart `--force` warnings (`ISSUES.md` #75).

### 4.3 Seamless Connectivity, DNS & iOS Experience
- **Single-profile WAN/LAN failover & expiry alerts on iOS:** Embed wg-quick-safe comments (`# hopak-lan-endpoint`, `# hopak-expires`, `# hopak-device`) so `HopakTunnel` prefers LAN on Wi-Fi without dual QR codes and schedules local expiry reminders before 180-day spoke expiry.
- **iOS UI polish:** In-app "Test Connection" (Ping + RTT), visible one-tap Copy buttons for IPs/keys, Wi-Fi SSID on-demand exclusions, in-app exit toggle, and upstreaming `xtool` patches / TestFlight pipeline before external rollout.
- **Portable Linux DNS fallback:** Atomic `# BEGIN/END hopak-managed` `/etc/hosts` (or NM dnsmasq) fallback when `systemd-resolved` is absent.
- **Proactive `init` / `doctor` & `hopak diagnose`:** Auto-detect LAN IP, UPnP/NAT-PMP/PCP, and external UDP reachability early; combine `WhoIs`, `policy why`, live path/RTT, and `nft` drop counters in `hopak diagnose <peer> [port]`.
- **TCP/443 blind-relay carrier & Shape-3 readiness:** Optional TLS-over-TCP/443 carrier on Shape 2/3 relays encapsulating end-to-end tunnel datagrams on UDP-blocked Wi-Fi; local-signing Web UI for team meshes; macOS app reuse of `hopak-engine`/`NEPacketTunnelProvider`.

---

## 5. Backwards-Compatible Wire Schema Additions (Proposed, `cap >= 3`)

- `objects.proto`: `Params.directory_visibility` (field 11); `Member.{owner, display_name, advertised_routes}` (9–11); `Spoke.{owner, display_name}` (10–11); `Invite.{owner, display_name}` (9–10); `NodeRecord.{tls_pub, ssh_pub}` (14–15).
- `control.proto`: `Envelope.peer_auth` (15); `Challenge.node_id` (4).
- `inband.proto`: `Head.boot_nonce` (4).

---

## 6. Phased Rollout & Open Owner Decisions

| Phase | Scope |
|---|---|
| **Phase 1 — Safety & Quick UX** | Pre-sign policy gate + `--prune-policy` (`#11`), `kind:device` (`#79`), `Head.boot_nonce` (`#75`), Diceware SAS + single-passphrase `invite`/`confirm`, iOS WAN/LAN failover + expiry alerts + Copy/Ping, `/etc/hosts` DNS fallback. |
| **Phase 2 — Identity & Mutual Auth** | `owner`/`display_name` + `tls_pub`/`ssh_pub`, `PeerAuth` v2 (`#65`), `/run/hopak/whois.sock`, `hopak ls`/`whois`/`diagnose`, DNS `TXT`, `ssh-keys`/`ssh-known-hosts`, early `backup create/restore` + offline recovery kit. |
| **Phase 3 — Policy v2 & App mTLS** | `hopak-policy` v2 (`[services]`, `paths`, `net:`, `why`), non-destructive `nft` (`#32`), `@relay_gate` + `nflog` → `Suspect` probe, `hopak serve`/`proxy`, unified subnet routes & member exit nodes + iOS exit toggle & `Network` tab. |
| **Phase 4 — Restricted Networks & Shape 3** | TCP/443 blind-relay carrier, `directory_visibility = policy_peers`, local-signing Web UI, macOS app & TestFlight/App Store distribution. |

**Open decisions before amending `DESIGN.md`:**
1. Keep last valid compiled policy (with revocations applied immediately) on malformed policy text, or preserve strict fail-closed `Compiled::without_rules` (row 57)?
2. Use a dedicated rotating `ssh_pub` in `NodeRecord` or reuse `Member.identity_pub`?
3. Allow an opt-in 5-minute `mlock`'d signing session in `hopak dash` + single passphrase across `invite`→`confirm`?
4. Narrow `init`'s default `kind:device` rule from `*` to an explicit preset during `device add`?
