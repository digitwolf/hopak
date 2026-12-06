# 03 — Linux Kernel/Host Firewall, Web Admin Console (`hopak-web`), & Auto-Updater (`hopak-update`)

**Audited Subsystems:**
- **Ring 2 Linux Adapters:** `crates/hopak-kernel`, `crates/hopak-host` (`filter.rs`, `filter_edge.rs`, `filter_defense.rs`, `edge_nflog.rs`, `nft_batch.rs`), `bin/hopakd` (`uplink.rs`, `devices.rs`, `agent.rs`)
- **Ring 3 Web Admin Console:** `crates/hopak-web` (`api.rs`, `session.rs`, `store.rs`, `tls.rs`, `pki.rs`, `ui/app.js`, `systemd/hopak-web.service`) & `bin/hopak/src/{web.rs,web_backend.rs}`
- **Ring 3 PQC Auto-Updater:** `crates/hopak-update` (`lib.rs`, `crypto.rs`, `http.rs`, `install.rs`, `state.rs`) & `bin/hopak/src/update.rs`

---

## 1. Subsystem Security Summary

The Linux netlink, firewall, and updater adapters show thoughtful foundational design:
- **Zero-leak WireGuard Generic Netlink (`crates/hopak-kernel/src/genl.rs`, `message.rs`):** Avoids `netlink-proto` trace logging completely, enables `NETLINK_CAP_ACK` so the kernel never echoes refused private/preshared keys, pre-sizes `PEER_ATTRIBUTES = 5` so `Vec` never reallocates unwiped PSKs, and wipes both send/receive datagrams and `WireguardDump` replies on drop (`Zeroizing` + `Wiped` drop guard).
- **Zero-shell Netlink `nf_tables` batching (`crates/hopak-host`):** Applies dynamic `@pinned`, `@udp_ban_*`, and `@edge_quarantine_v4` set updates directly over netlink without shell out or table flush races.
- **PQC-signed release verification (`crates/hopak-update`):** Pins TLS 1.3 (`X25519MLKEM768` + `TLS_AES_256_GCM_SHA384` + embedded Mozilla WebPKI roots), verifies `ML-DSA-87` manifest signatures *before* downloading release binaries, enforces `SHA-384` streaming digest comparison under a `128 MiB` cap, and strips HTTP `Authorization` headers across GitHub CDN host redirects.

At the same time, **16 security findings (`2 Critical, 8 High, 5 Medium, 1 Low`)** were confirmed—most critically in `hopak-web`'s privilege/RBAC/vault architecture (`WEB-01`..`WEB-05`), Linux `member_exits` and Home Edge Shield `nftables` interactions (`HOST-01`..`HOST-03`), and `hopak-update` anti-freeze/concurrency guarantees (`UPD-01`..`UPD-04`).

---

## 2. Detailed Findings & Proposed Solutions

---

### A. Web Admin Console (`crates/hopak-web`, `bin/hopak/src/web*.rs`)

#### [WEB-01] CRITICAL — Root Network-Exposed Web Daemon Holding Process-Global `AuthoritySecretKey` + Unthrottled `2 GiB` Argon2id Unlock OOM/Brute-Force

- **Severity:** Critical | **CWE:** CWE-250 (Execution with Unnecessary Privileges) / CWE-269 / CWE-400
- **Locations:**
  - `crates/hopak-web/systemd/hopak-web.service:6-18`
  - `crates/hopak-web/src/session.rs:239-341` (`AuthorityVault`)
  - `crates/hopak-web/src/api.rs:721-787` (`authority_unlock`, `authority_lock`)
  - `crates/hopak-trust/src/seal.rs:98-103` (`RFC9106_FIRST` = `2 GiB` RAM)

##### Root Cause & Impact
1. **Violates `DESIGN.md` §§4.6, 10.1, & 11.1 (`hopak-web.service:6-18`):** `hopak-web.service` runs as **`uid 0` (`root`) with full ambient/bounding capabilities** listening on **`0.0.0.0:8443`** across all WAN/LAN interfaces, holding the unsealed mesh root `AuthoritySecretKey` in the same process that parses untrusted internet TLS/HTTP traffic!
2. **Process-global `AuthorityVault` cross-principal key sharing (`session.rs:239-341`):** `AuthorityVault` stores a single global `UnlockedKey` shared across **all** sessions and mTLS certificates. For 15 minutes after an admin unlocks the vault, *any* delegated user or mTLS client holding limited `Permission::Devices` or `Permission::Invites` can sign rosters using the owner's unlocked `AuthoritySecretKey` without knowing the passphrase! Conversely, `POST /api/v1/authority/lock` (`api.rs:769-775`) requires only `Permission::Read`, allowing a read-only viewer to repeatedly lock out admins mid-operation.
3. **Zero rate limit & zero concurrency cap on `2 GiB` Argon2id `authority/unlock` (`api.rs:721-767`):** Unlike `/auth/login`, `POST /api/v1/authority/unlock` has **no rate limiter and no semaphore**. When `authority.key` is sealed with `SealParams::RFC9106_FIRST` (`m_cost = 2_097_152 KiB = 2 GiB`, `seal.rs:98-103`), just **4 to 8 concurrent `/authority/unlock` requests allocate `8–16 GiB` of RAM simultaneously**, triggering an immediate Linux OOM kill of `hopak-web` (or hub daemons) and permitting unthrottled online passphrase guessing by any authenticated `Certs`/`Invites`/`Devices`/`Nodes`/`Policy` principal.

##### Proposed Solution
1. **Bind `hopak-web` strictly to `127.0.0.1:8443` and the node's Hopak mesh app IP by default** (`hopak-web.service` + CLI default, requiring an explicit `--unsafe-expose-wan` flag otherwise), run `hopak-web.service` under a dedicated unprivileged `User=hopak-web` (`SupplementaryGroups=hopak-admin`, `CapabilityBoundingSet=`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectProc=invisible`), and delegate privileged host/update operations via a narrow root-owned socket/systemd unit.
2. **Scope `AuthorityVault` to the unlocking `PrincipalId` (`SessionId` or `CertId`):** Store `UnlockedKey` bound to the exact session/certificate that unlocked it (never process-wide!), require `Permission::Nodes | Policy | Invites | Devices` (or same principal) on `/authority/lock`, and prefer per-action passphrase unsealing for destructive roster changes.
3. **Guard all Argon2id operations behind a global `tokio::sync::Semaphore::new(2)`** (`try_acquire` -> `429 Too Many Requests`) plus strict per-principal and global exponential backoff on failed `/authority/unlock` attempts.

---

#### [WEB-02] CRITICAL — Full RBAC Privilege Escalation via `Permission::Certs` (`api.rs:1336-1606`)

- **Severity:** Critical | **CWE:** CWE-269 (Improper Privilege Management — Privilege Amplification)
- **Locations:**
  - `crates/hopak-web/src/api.rs:1336-1443` (`admin_cert_issue`, `admin_cert_rotate`), `1515-1606` (`admin_user_create`, `admin_user_set_perms`, `admin_user_set_password`)

##### Root Cause & Impact
Every certificate-issuance and user-management endpoint checks only `auth.require(Permission::Certs)?` and **never checks `requested_perms.is_subset_of(auth.permissions)`** (nor protects accounts holding supersets of `auth.permissions`). A delegated operator granted only `Permission::Read | Permission::Certs` (to onboard viewer/device-manager badges) can:
1. Issue a new mTLS client cert or web user with `PermissionSet::FULL` (`Nodes | Policy | Updates | Certs | Defense | Edge`), or
2. Call `POST /api/v1/admin/users/{id}/password` (`api.rs:1575-1606`) to overwrite the root owner's web admin password and hijack their full-admin account.

##### Proposed Solution
Enforce strict RBAC attenuation (`!target_perms.difference(auth.permissions).is_empty()` -> `403 Forbidden`) across `admin_cert_issue`, `admin_cert_rotate`, `admin_user_create`, and `admin_user_set_perms`, and forbid modifying, rotating, revoking, or resetting passwords of any user/certificate whose `permissions` are not a subset of `auth.permissions`.

---

#### [WEB-03] HIGH — Cross-Origin Browser CSRF Against mTLS-Authenticated Mutating Endpoints

- **Severity:** High | **CWE:** CWE-352 (Cross-Site Request Forgery on Client-Certificate Sessions)
- **Locations:**
  - `crates/hopak-web/src/api.rs:315-333` (`authenticate`), `769, 1252, 1286, 1608, 1649, 1725`

##### Root Cause & Impact
When a browser imports an admin client certificate (mTLS), the browser sends that certificate **automatically on cross-origin requests** just like a `SameSite=None` cookie! Yet `authenticate()` (`api.rs:315-333`) returns `AuthMethod::Mtls` immediately and **skips `require_csrf` as well as `Sec-Fetch-Site` / `Origin` validation**. Six mutating `POST` endpoints (`POST /api/v1/update/rollback`, `/authority/lock`, `/admin/certs/{id}/revoke`, `/admin/certs/{id}/rotate`, `/edge/adblock/resume`, `/defense/flood/clear`) require **no JSON body** (or `Option<Json<...>>`), allowing a malicious webpage via `<form method="POST" action="https://<hub>:8443/api/v1/update/rollback">` or `fetch(..., { mode: 'no-cors' })` to trigger state mutations using the victim's mTLS client cert!

##### Proposed Solution
On **every** mutating method (`POST`, `PUT`, `PATCH`, `DELETE`) regardless of `AuthMethod`:
1. Require a custom non-CORS-safelisted header (e.g., `X-Hopak-Request: 1`, which forces a CORS preflight that `hopak-web` rejects for cross-origin callers and works seamlessly for non-browser CLI/iOS `AdminClient` callers), and
2. Reject any request carrying `Sec-Fetch-Site: cross-site` or an `Origin` header not matching the hub's `Host`.

---

#### [WEB-04] HIGH — Login Rate-Limiter Lexicographic `BTreeMap` Eviction Bypass, `8 GiB` Login Argon2id OOM, & Username Enumeration Timing Oracle

- **Severity:** High | **CWE:** CWE-307 (Improper Restriction of Excessive Authentication Attempts) / CWE-400 / CWE-208
- **Locations:**
  - `crates/hopak-web/src/session.rs:193-204` (`LoginRateLimiter`)
  - `crates/hopak-web/src/store.rs:565-569, 1173` (`verify_user_password`)
  - `crates/hopak-web/src/api.rs:520-565`

##### Root Cause & Impact
1. **Deterministic `BTreeMap` rate-limiter bypass (`session.rs:193-204`):** When `LoginRateLimiter` reaches `MAX_RATE_ENTRIES = 512`, `guard.keys().next().cloned()` evicts the **lexicographically smallest key**! Because `"192.0.2.9:admin"` sorts before `"192.0.2.9:zzzz0001"`..`"192.0.2.9:zzzz0512"`, sending 512 failed logins for `"zzzz*"` usernames deterministically purges `"ip:admin"`'s lockout counter, enabling unlimited brute-force guesses from a single IP.
2. **`8 GiB` concurrent login Argon2id OOM (`store.rs:565-569`):** Up to `128` concurrent `/auth/login` connections each spawn a `64 MiB` Argon2id verification on Tokio's blocking pool (`128 × 64 MiB = 8 GiB` RAM).
3. **Username timing oracle (`store.rs:1173`):** Non-existent usernames return `None` in `< 0.1 ms` without running Argon2id (`~200 ms` for valid users).

##### Proposed Solution
Key the primary rate limiter by **source IP alone** (`/32` v4, `/64` v6) plus a separate per-username bucket using LRU/oldest-`window_start` eviction (never `BTreeMap::keys().next()`), share a bounded `tokio::sync::Semaphore` (`permits = 2..4`) across all Argon2id calls, and verify against a precomputed dummy Argon2id hash when `username` is absent to equalize response latency.

---

#### [WEB-05] HIGH — 7-Day `live_crl` Expiration Time-Bomb Permanently Locks Out All iOS & mTLS Clients

- **Severity:** High | **CWE:** CWE-299 / CWE-613 (Unhandled CRL `nextUpdate` Expiry)
- **Locations:**
  - `crates/hopak-web/src/tls.rs:97, 147-165`
  - `crates/hopak-web/src/pki.rs:79` (`CRL_VALIDITY_SECS = 7 * 86_400`)
  - `bin/hopak/src/web.rs:98-103`

##### Root Cause & Impact
`hopak-web` signs an X.509 v2 CRL (`live_crl`) at startup with a **7-day `nextUpdate`** (`pki.rs:79`) and refreshes it *only* when `/admin/certs/{id}/revoke` is called over the Web API (`cli` revocations in `web.db` are also never picked up!). There is **zero background timer** re-signing `live_crl` (or rotating the server TLS cert). Exactly **7 days after `hopak-web.service` starts**, `webpki::Error::CrlExpired` rejects **100% of iOS app and mTLS client handshakes** until the daemon is manually restarted! Also, `tls.rs:97` calls `.with_safe_default_protocol_versions()`, enabling TLS 1.2 alongside TLS 1.3.

##### Proposed Solution
Spawn a background maintenance task in `hopak-web` that reloads revocations from `web.db` every `60 s` (picking up CLI revocations immediately), re-signs `live_crl` every `24 h` (well ahead of the 7-day `nextUpdate`), auto-renews the server TLS leaf certificate 30 days before expiry, and pins `.with_protocol_versions(&[&rustls::version::TLS13])` in `tls.rs:97`.

---

#### [WEB-06] MEDIUM — Enrolment Fingerprint Rubber-Stamping in Web UI & Unencrypted `AdminCa` Root Key in `web.db`

- **Severity:** Medium | **CWE:** CWE-345 / CWE-312
- **Locations:**
  - `crates/hopak-web/ui/app.js:332, 770-778`
  - `crates/hopak-web/src/store.rs:215-260`

##### Root Cause & Proposed Solution
1. `ui/app.js:332, 770-778` reads `red.fingerprint` directly from the coordinator's `/enrolments` API response and pre-populates it into a single-click Confirm button—defeating `DESIGN.md` §3.4's out-of-band SAS verification against a malicious coordinator substituting a rogue `NodeRecord` during join. Require the admin to type or select the out-of-band fingerprint words shown on the joining device before enabling Confirm.
2. `web.db` stores the `AdminCa` ECDSA P-256 private key unencrypted in SQLite (`store.rs:215-260`); seal the CA private key or restrict it to a root-only/HSM-backed key file separate from general SQLite session tables.

---

### B. Linux Host Firewall & Home Edge Shield (`crates/hopak-host`, `crates/hopak-kernel`, `bin/hopakd`)

#### [HOST-01] HIGH — `member_exits` (`Roles::EXIT`) Bypasses `@exit_blocked_v4` Connected-Subnet SSRF Guard & Drops Return Packets in `inet hopak-exit`

- **Severity:** High | **CWE:** CWE-918 (Server-Side Request Forgery to Host-Connected Subnets)
- **Locations:**
  - `bin/hopakd/src/state.rs:286`, `bin/hopakd/src/uplink.rs:1016-1021`, `bin/hopakd/src/devices.rs:1007`, `bin/hopakd/src/agent.rs:2325`
  - `crates/hopak-host/src/filter.rs:554-565, 979-992`

##### Root Cause & Impact
`Facts::has_exits()` in `crates/hopak-host/src/filter.rs:554` enables forwarding and SNAT masquerading for both spoke exits (`netmap.exits()`) and mesh member exits (`netmap.member_exits()`). **However**, all four host plumbing sites in `bin/hopakd` check **only `!netmap.exits().is_empty()`** and ignore `netmap.member_exits()`! Consequently, on a pure `Roles::EXIT` node (not a spoke gateway):
1. Host-connected public/DMZ subnets and resolved gateway endpoints are **never added to `@exit_blocked_v4`**, allowing authorized exit members to reach adjacent cloud VPC/public-subnet hosts via masqueraded SSRF!
2. IPv4 sysctl forwarding (`uplink.rs:1016`) is not enabled and `inet hopak-exit` (`agent.rs:2325`) omits `hpk0`, breaking or asymmetrically dropping return traffic when `inet hopak-exit` is active.

##### Proposed Solution
Introduce a single `netmap_has_any_exits(netmap: &Netmap) -> bool` helper (`!netmap.exits().is_empty() || !netmap.member_exits().is_empty()`) across `state.rs:286`, `uplink.rs:1016`, `devices.rs:1007`, and `agent.rs:2325`, and include `hpk0` alongside `hpk-gw0` in `inet hopak-exit` return rules when `member_exits` is non-empty.

---

#### [HOST-02] HIGH — Cross-Table `inet hopak` Drops `lan -> hpk0` Home Edge Traffic & `edge_dns_output` Leaks Unmasqueraded `<WAN_ISP_IP>` Inside Exit Tunnel

- **Severity:** High | **CWE:** CWE-200 (ISP Source-IP Leak Inside VPN Tunnel) / Firewall Conflict
- **Locations:**
  - `crates/hopak-host/src/filter.rs:407, 919` (`inet hopak` `forward`)
  - `crates/hopak-host/src/filter_edge.rs:458, 636-652` (`edge_dns_output`, `edge_postrouting_nat`)

##### Root Cause & Impact
1. **Netfilter multi-table `accept` semantics break `lan -> hpk0` forwarding:** In Linux `nf_tables`, `accept` in `table inet hopak-edge` (`priority filter - 10`) terminates *only* `hopak-edge`—the packet still traverses `table inet hopak` (`priority filter = 0`)! In `crates/hopak-host/src/filter.rs:407`, `iifname != "hpk0" oifname != "hpk0" return` does **not** match `iifname "lan0" oifname "hpk0"`, so every Home Edge Shield packet routed into a Hopak mesh exit (`lan0 -> hpk0`) falls through `inet hopak` `forward` to **unconditional `drop` at line 919**!
2. **Router-originated Edge DNS queries leak `<WAN_ISP_IP>` (`filter_edge.rs:458, 636-652`):** When `hopakd`'s local Edge DNS proxy forwards queries out to `1.1.1.1:53`, the kernel selects source `<WAN_ISP_IP>` before `edge_dns_output` (`type route hook output`) marks the packet (`0x57`) and reroutes it into `table 87` (`hpk0` / `hpk-ext0`). Because `edge_postrouting_nat` (`line 642`) masquerades only `ip saddr $lan_cidr` and **omits `meta mark 0x57`**, packets leave `hpk0`/`hpk-ext0` carrying raw `<WAN_ISP_IP>` as source IP—failing `AllowedIPs` cryptokey routing on WireGuard exits and leaking the home's real ISP IP if forwarded!

##### Proposed Solution
1. Add explicit `iifname "<lan_if>" oifname "hpk0"` exit-forwarding rules inside `inet hopak` `forward` (gated on active Home Edge Shield exit routing and `@exit_blocked_v4` so LAN hosts still cannot spoof into arbitrary mesh member IPs unless `allow_lan_to_mesh` policy permits).
2. Add `meta mark 0x00000057 oifname { "hpk0", "hpk-ext0" } masquerade` to `edge_postrouting_nat` (`filter_edge.rs:642`) so router-originated upstream DNS queries take the tunnel's internal address.

---

#### [HOST-03] HIGH — Home Edge Shield IPv6 `wan_bogon_v6` Breaks WAN NDP/DHCPv6 in `prerouting raw`, & `inet` IPv4-Only Rules Bypass IPv6 Rogue DNS/DoT/DoH/Quarantine

- **Severity:** High | **CWE:** CWE-284 / CWE-436 (`inet` Address-Family Mismatch & Premature Link-Local Drop)
- **Locations:**
  - `crates/hopak-host/src/filter_edge.rs:308-315, 428-446, 487-509, 540, 595-602`
  - `crates/hopak-core/src/exit.rs:82-90` (`EXIT_BLOCKED_V6`)

##### Root Cause & Impact
1. **`wan_bogon_v6` drops `fe80::/10` and `::/128` in `prerouting raw`, breaking WAN IPv6 (`filter_edge.rs:308-315, 429`):** `wan_bogon_v6` copies `EXIT_BLOCKED_V6` (`fe80::/10` link-local + `::/128` DAD) directly into `edge_raw_pre` (`iifname "{wan}" ip6 saddr @wan_bogon_v6 drop`). Because ISP routers send Router Advertisements (RA), Neighbor Solicitations/Advertisements (NS/NA), and DHCPv6-PD replies from **`fe80::/10` link-local addresses**, `edge_raw_pre` unconditionally drops them *before* `edge_input` (`lines 595-602`) ever runs—killing WAN IPv6 connectivity once neighbor state expires! Meanwhile, `edge_input`'s NDP accept (`lines 595-602`) omits `ip6 hoplimit 255` (RFC 4861 §6.1.2 off-link NDP spoofing check).
2. **`ip saddr != @edge_dns_bypass_v4` silently skips all IPv6 packets in an `inet` chain (`filter_edge.rs:442, 487, 540`):** In `nftables` `inet` tables, any rule containing `ip saddr ...` implicitly prepends `meta nfproto ipv4`. Thus under `Ipv6Mode::Tunnel`, **100% of IPv6 rogue DNS (`53`), DoT (`853`), DoH (`443`), port-scan meters, and `@edge_quarantine_v4` rules are bypassed over IPv6**!

##### Proposed Solution
1. Build a dedicated `WAN_BOGON_V6` list for `edge_raw_pre` that **excludes `fe80::/10` (for ICMPv6 NDP + UDP `547->546` DHCPv6) and `::/128` (for ICMPv6 NS DAD)**, while enforcing `ip6 hoplimit 255` on inbound ICMPv6 `nd-router-advert`, `nd-neighbor-solicit`, `nd-neighbor-advert`, and `nd-redirect` (dropping redirects!). Also add `64:ff9b::/96` (NAT64), `64:ff9b:1::/48`, and `2002::/16` (6to4) to `EXIT_BLOCKED_V6` so IPv6 exits cannot reach RFC 1918 targets via NAT64/6to4 translation.
2. Add family-agnostic or paired `ip6` rules (`@edge_dns_bypass_v6`, `@edge_doh_v6`, `@edge_quarantine_v6` `/64` or `/128`) for DNS redirect, DoT `853` reject, DoH `443` reject, and client quarantine in `filter_edge.rs`.

---

#### [HOST-04] MEDIUM — Overlapping `nftables` Interval Set Crashes in `filter_edge.rs` & IPv4-Mapped IPv6 Ban Bypass (`::ffff:x.x.x.x`)

- **Severity:** Medium | **CWE:** CWE-20 / CWE-180
- **Locations:**
  - `crates/hopak-host/src/filter_edge.rs:316-328, 740-775` (`wan_bogons_v4`, `edge_bypass_v4` / `edge_admin_v4` interval sets)
  - `crates/hopak-host/src/defense_sets.rs` / `BanHandle` (`IpAddr::V6` `to_ipv4_mapped()`)

##### Root Cause & Proposed Solution
1. Unlike `filter.rs:667` (which calls `coalesce_ipv4_prefixes`), `filter_edge.rs:316-328` emits user-supplied `bypass_v4`, `admin_v4`, and `dns_bypass_v4` directly into `flags interval` sets without coalescing overlapping/adjacent CIDRs (`nft -f` rejects overlapping intervals on Linux kernels without `auto-merge`, failing the entire firewall load!), and `wan_bogons_v4` (`lines 740-775`) drops the entire enclosing RFC 1918 `/8` or `/12` when `wan_connected_v4` is e.g. `192.168.1.0/24` instead of subtracting only `192.168.1.0/24` from `192.168.0.0/16` (allowing WAN spoofing of `192.168.50.0/24` `lan_cidr`!). Coalesce all `flags interval` sets and perform exact prefix-subtraction on `wan_connected_v4`.
2. Canonicalize `IpAddr::V6(v6)` via `if let Some(v4) = v6.to_ipv4_mapped() { IpAddr::V4(v4) }` at the `BanHandle` / `FastDropCache` boundary so dual-stack `[::]` sockets reporting `::ffff:198.51.100.9` match `@udp_ban_v4` / IPv4 `FastDropCache` entries rather than inserting `::ffff:0:0/64`!

---

#### [KERN-01] LOW — Defense-in-Depth Stack Frame Zeroization in `hopak-kernel` `NetlinkMessage` Serialization

- **Severity:** Low | **CWE:** CWE-226
- **Locations:**
  - `crates/hopak-kernel/src/genl.rs:221-230, 280-294` (`exchange`, `encode`)
  - `crates/hopak-kernel/src/message.rs:47-56, 108-114`

##### Root Cause & Proposed Solution
`hopak-kernel` already wipes heap-allocated `Vec<WireguardAttribute>` and `Zeroizing<Vec<u8>>` netlink buffers on every path (`Wiped` guard + `Replies::drop`). As defense-in-depth against compiler stack spills when constructing `WireguardAttribute::PrivateKey(*private_key.expose_bytes())` (`[u8; 32]` by value on stack), serialize `set_device` / `PresharedKey` attributes directly into a `Zeroizing` byte slice (or `box` the attribute vector in place before copying the 32-byte key into the heap slot).

---

### C. Post-Quantum Auto-Updater (`crates/hopak-update`, `bin/hopak/src/update.rs`)

#### [UPD-01] HIGH — Indefinite Freeze Attack & Superseded-`latest` Downgrade (Missing Signed Timestamp & Monotonic High-Water Mark)

- **Severity:** High | **CWE:** CWE-494 / CWE-294 (Software Update Freeze & Rollback to Historical Signed Release)
- **Locations:**
  - `crates/hopak-update/src/crypto.rs:31, 889-902` (`manifest_transcript`)
  - `crates/hopak-update/src/lib.rs:394-443, 488-508` (`check_with_client`, `apply_with_client`)

##### Root Cause & Impact
1. **No signed timestamp / expiry in `SHA384SUMS` (`crypto.rs:889-902`):** `manifest_transcript` signs `(domain, tag, raw_sums)` with no `issued_at` or `expires_at`, enabling an untrusted mirror/proxy/CDN to serve an old release forever (**freeze attack**) with zero staleness warning.
2. **No high-water mark check against `CachedUpdateState.latest_version` (`lib.rs:396-440, 491-508`):** Although `CachedUpdateState` persists `latest_version`, `apply_with_client` checks only `release_ver > current_ver` (`line 494`), **not `release_ver >= highest_seen_version`**! If a router on `v0.1.0` previously observed `latest = v0.3.0` (fixing a vulnerability in `v0.2.0`), an attacker compromising a GitHub release-management token (without the offline `ML-DSA-87` key) can repoint GitHub `latest` to historically signed `v0.2.0`, causing `hopak-update.timer` on `v0.1.0` nodes to install vulnerable `v0.2.0`.

##### Proposed Solution
Persist `highest_seen_version` (and `highest_manifest_issued_at`) in `CachedUpdateState`, refuse automatic updates when `release_ver < highest_seen_version` unless `--version` + `--allow-downgrade` are explicitly passed, embed a signed `# hopak-issued-at: <unix_ts>` header line inside `SHA384SUMS` (covered by `raw_sums` while remaining `sha384sum -c` compatible!), and surface manifest staleness (`> 30d`) in `hopak status`.

---

#### [UPD-02] MEDIUM — Concurrent Update Staging Race (Missing `flock` + Shared `<pid>` Paths) & `hopak-web.service` `ProtectSystem=strict` `EROFS`

- **Severity:** Medium | **CWE:** CWE-362 (Concurrent Execution Using Shared Resource with Improper Synchronization)
- **Locations:**
  - `crates/hopak-update/src/lib.rs:619-628`, `install.rs:200-212, 365`, `state.rs:330, 347`
  - `crates/hopak-web/systemd/hopak-web.service:14-16`

##### Root Cause & Proposed Solution
1. **Intra-process & cross-process staging collision:** `download_and_verify_artifact` writes to fixed `staging/<asset_name>`, `install_tarball` extracts into `staging/extract-<pid>` (`install.rs:200`), and temp files use `.<name>.tmp.<pid>`. Two concurrent `POST /api/v1/update/apply` calls inside the **same `hopak-web` process share the exact same `PID`**, truncating/deleting each other's verified staging tree (`fs::remove_dir_all(&stage)` at `install.rs:202`) mid-install! Acquire a non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on `/var/lib/hopak/updates/.lock` and append a 64-bit CSPRNG hex nonce to every temp file and staging directory.
2. **`hopak-web.service` `EROFS` (`hopak-web.service:14-16`):** `ProtectSystem=strict` mounts `/usr` and `/var/lib/dpkg` read-only and omits `/var/lib/hopak` from `ReadWritePaths`, causing Web UI updates to fail with `EROFS` (and `restart_services` omits `hopak-web.service`). Keep `hopak-web.service` unprivileged + `ProtectSystem=strict`, and trigger `hopak-update.service` asynchronously via systemd/polkit or a root-owned one-shot helper rather than writing `/usr/bin` from the web daemon.

---

#### [UPD-03] MEDIUM — GitHub API URL Path Traversal via Unvalidated `requested_version` Before `SemVer` Parse

- **Severity:** Medium | **CWE:** CWE-22 (Path Traversal in Constructed API URL)
- **Locations:**
  - `crates/hopak-update/src/lib.rs:487-491, 889-896` (`normalize_tag`, `apply_with_client`)
  - `crates/hopak-update/src/http.rs:317-325` (`fetch_release`)

##### Root Cause & Proposed Solution
`apply_with_client` passes `opts.requested_version` (`POST /api/v1/update/apply` JSON `version`) through `normalize_tag` into `format!("{}/repos/{}/releases/tags/{tag}", ...)` **before** parsing `SemVer` (`lib.rs:493`). Any string beginning with `'v'` (`"v/../../../../repos/other/fork/releases/latest"`) passes `normalize_tag` and `api.github.com` host validation, traversing outside `/repos/digitwolf/hopak/`. Parse `SemVer` *before* calling `fetch_release`, construct `tag = format!("v{}", ver)`, and assert `release.tag_name == tag`.

---

#### [UPD-04] MEDIUM — `.deb` Rollback Desynchronizes `dpkg`, Unverified `rollback.json` Binary Digests/Names, & `0755` Staging Directories

- **Severity:** Medium | **CWE:** CWE-353 / CWE-732
- **Locations:**
  - `crates/hopak-update/src/state.rs:211, 247-302` (`capture_rollback_snapshot`, `restore_rollback_snapshot`)
  - `crates/hopak-update/src/lib.rs:620`, `install.rs:447-469`

##### Root Cause & Proposed Solution
1. Create `/var/lib/hopak/updates/{staging,rollback}` with mode `0700` (`DirBuilderExt::mode(0o700)` + `set_permissions`) instead of `0755`.
2. Store per-binary `Sha384Digest`s in `RollbackRecord`, reject any `bin_name` not in `MANAGED_BINARIES`, verify `Sha384Digest::ct_eq` prior to restoring, retain the prior `.deb` package on `.deb`-managed hosts so `dpkg -i` keeps `/var/lib/dpkg/status` and systemd unit files synchronized on rollback, and check `stdout.contains(&target_version)` in `verify_post_update_health` (`install.rs:447-469`).
