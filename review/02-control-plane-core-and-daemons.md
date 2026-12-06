# 02 — Sans-IO Core, Coordinator, Node Daemon (`hopakd`), & CLI/TUI (`hopak`)

**Audited Subsystems:**
- **Ring 1 (Sans-IO Core):** `crates/hopak-core` (`control`, `gossip`, `sync`, `path`, `dns`, `edge_dns`, `defense`, `edge`, `threat`, `exit`, `netmap`, `diff`, `candidate`)
- **Ring 3 (Control Plane & Binaries):** `crates/hopak-coord`, `bin/hopakd`, `bin/hopak`

---

## 1. Subsystem Security Summary

The foundational mesh control plane and CLI exhibit strong engineering discipline:
- **Verify-before-decode across every persistence & network boundary:** `hopak-coord/src/store.rs`, `bin/hopakd/src/cache.rs`, and `bin/hopak/src/admin.rs` re-verify every `Signed<Roster>`, `Signed<NodeRecord>`, `Signed<FreshnessStmt>`, and `Signed<RevocationList>` from the local `Anchor` on load—never trusting SQLite or `cache.bin` on disk without cryptographic verification.
- **Pointer-free authoritative Mesh DNS (`crates/hopak-core/src/dns.rs:238-330`):** Zero-allocation RFC 1035 parser capped at `512 B`, refusing compression pointers (`len >= 64`), enforcing `CLASS_IN`, and refusing recursion outside mesh zones.
- **Process, TTY, & IPC secret hygiene:** `bin/hopakd` and secret-handling `hopak` commands set `RLIMIT_CORE = 0` and `PR_SET_DUMPABLE = 0`; `/run/hopak/agent.sock` enforces `0700` dir + `0600` socket + `SO_PEERCRED` (`uid == euid == 0`); passphrases and join tokens are read exclusively from `/dev/tty` with `ECHO` disabled and `TCIFLUSH` anti-typeahead (`args.rs:2437` enforces via unit test that zero CLI flags accept passphrases or secret keys); and `untrusted::printable` strips terminal CSI/C0/C1/BiDi escape sequences across CLI and `hopak dash`.

However, **13 security vulnerabilities and fail-open defects (`1 Critical, 6 High, 4 Medium, 2 Low`)** were confirmed—concentrated in **Home Edge Shield** (`edge/`, `edge_dns/`, `threat/`), **SQLite backup restoration** (`hopak-coord/src/backup.rs`), **dynamic path probing** (`hopak-core/src/path/round.rs`), **`UdpDefense` state transitions**, and **Coordinator write amplification**.

---

## 2. Detailed Findings & Proposed Solutions

### [CORE-01] CRITICAL — Home Edge Shield Exit Health Probes Never Invoked (Silent 100% Cleartext WAN Leak or Total Blackhole) & `edge.json` Silent Deletion of `ext_exits` / `doh_v4`

- **Severity:** Critical | **CWE:** CWE-636 (Not Failing Securely / Silent Cleartext Bypass) / CWE-20
- **Locations:**
  - `bin/hopakd/src/edge/mod.rs:126-127, 273, 470-488, 1048-1060`
  - `bin/hopakd/src/edge/ext_wg.rs:113`
  - `crates/hopak-core/src/edge/router.rs:181-201, 289-322, 355-432`
  - `bin/hopakd/src/edge/config.rs:198, 314, 318, 323-455`
  - `bin/hopak/src/admin.rs:2128-2143`

#### Root Cause
1. **Unwired exit health probes (`observe_hopak_exits` & `probe_external_exit_healthy` have zero callers):** `EdgeRouter::new` (`router.rs:181-201`) initializes all configured exits in `ExitHealth::Unknown` and enters `ExitState::FailOpenDegraded` (when `fail_mode == FailMode::Open`, the default) or `ExitState::FailClosed`. `best_healthy_exit` (`router.rs:355-372`) promotes an exit **only** upon receiving `EdgeEvent::ExitProbeResult { rtt_ms: Some(_) }`. Repository-wide inspection confirms neither `EdgeRuntime::observe_hopak_exits` (`bin/hopakd/src/edge/mod.rs:273`) nor `ext_wg::probe_external_exit_healthy` (`ext_wg.rs:113`) is called anywhere in `bin/hopakd` (`run_edge_loop` at `edge/mod.rs:470-488` emits only `EdgeEvent::Tick`).
2. **Silent loss of `ext_exits` and `doh_v4` on `EdgeSettings::load` (`config.rs:314, 318` vs. `405-455`):** `EdgeSettings::to_json` serializes `"doh_v4"` and `"ext_exits"`, **but `EdgeSettings::from_json` / `parse_edge_lists` never reads either key**! Loading `edge.json` silently resets `ext_exits` and `doh_v4` to empty `Vec`s, and any subsequent `hopak edge` mutation overwrites `edge.json` without them.
3. **`hopak admin node set --allow-exit` rejected (`bin/hopak/src/admin.rs:2128-2143`):** `validate_node_set_args` omits `!args.allow_exits.is_empty() || args.clear_allowed_exits` from `has_change`, failing standalone `--allow-exit` mutations with `"nothing to change"`.
4. **Threat-IP feed category ignored (`bin/hopakd/src/edge/mod.rs:1048-1060`):** `compile_filter` skips `category == "threat_ip"`, leaving `@edge_threat_v4` / `@edge_threat_v6` unpopulated from threat-IP blocklists.

#### Security Impact
An operator enabling Home Edge Shield (`mode = enforce`, default `fail_mode = open`) to route home LAN traffic through an encrypted Hopak exit or third-party WireGuard tunnel experiences **100% permanent cleartext WAN egress** (`@edge_fail_open_active` permanently asserted) while believing traffic is protected—or a **100% permanent LAN blackhole** under `fail_mode = closed`.

#### Proposed Solution
1. Wire `edge.observe_hopak_exits(...)` into `Agent`'s netmap/device poll loop in `bin/hopakd/src/agent.rs` (checking `Roster::member(me).allowed_exits()` handshake freshness `<= 180 s`), and poll `ext_wg::probe_external_exit_healthy` every `5 s` inside `run_edge_loop` (`bin/hopakd/src/edge/mod.rs:470-488`), feeding `EdgeEvent::ExitProbeResult` into `EdgeRouter::handle`.
2. Deserialize `"doh_v4"` (defaulting to the curated DoH IPv4 set matching `doh_v6`) and `"ext_exits"` inside `parse_edge_lists` (`bin/hopakd/src/edge/config.rs:405-455`), backed by a `proptest` round-trip `EdgeSettings::from_json(&s.to_json()) == Ok(s)`.
3. Include `!args.allow_exits.is_empty() || args.clear_allowed_exits` in `validate_node_set_args` (`bin/hopak/src/admin.rs:2130`), and parse `"threat_ip"` feeds into `@edge_threat_v4` / `@edge_threat_v6` (`edge/mod.rs:1048`).

---

### [CORE-02] HIGH — Edge DNS Forwarder Cache Poisoning: Unconnected UDP Socket & Zero TXID, Source, `TC`-Bit, or Question Validation

- **Severity:** High | **CWE:** CWE-350 (Reliance on Reverse DNS / Improper DNS Response Validation) / CWE-345
- **Locations:**
  - `bin/hopakd/src/edge/dns.rs:102-135, 252-286, 299-325` (`forward_udp_upstream`, `cache_put`, `cache_get`)
  - `crates/hopak-core/src/edge_dns/inspect.rs:104-128, 207-245`

#### Root Cause & Impact
`forward_udp_upstream` (`bin/hopakd/src/edge/dns.rs:308-322`) binds an unconnected `0.0.0.0:0` / `[::]:0` UDP socket, forwards the client's unrandomized 16-bit TXID, calls `sock.recv(&mut resp)` without `sock.connect(upstream)` or source-address verification, and **never checks**:
1. `resp[0..2] == expected_txid` (0 bits of TXID verification!),
2. `(flags & 0x0200) == 0` (`TC == 0` truncation flag), or
3. Response `QDCOUNT == 1` and `(QNAME, QTYPE, QCLASS)` matching the outbound query (`inspect.rs:224-227` blindly skips `qdcount` names).

`shared.cache_put(&info.qname, info.qtype, &resp)` (`dns.rs:283`) caches the unverified packet for `120 s` across all LAN clients and rewrites future clients' TXIDs onto it (`dns.rs:114-118`). In `EdgeMode::Monitor` (where `edge_input` accepts unsolicited LAN UDP) or from an on-path/shared-upstream peer, spraying ephemeral ports (`32768..60999`) requires **zero TXID guesses** to poison the shared LAN DNS cache.

#### Proposed Solution
1. Call `sock.connect(upstream).await?` in `forward_udp_upstream`, generate an independent 16-bit CSPRNG `upstream_txid` (`getrandom`), loop on `recv` until `deadline` rejecting packets where `resp_txid != upstream_txid`, restore `client_txid` only after verification, and retry over TCP (`TcpStream::connect(upstream)`) when `TC == 1` (`(flags & 0x0200) != 0`).
2. Pass `(expected_txid, expected_qname, expected_qtype)` into `inspect_upstream_response` (`inspect.rs:207`), requiring `QDCOUNT == 1`, `QCLASS == 1`, `OPCODE == 0`, and exact case-insensitive `QNAME` + `QTYPE` equality before returning `Clean` or caching.

---

### [CORE-03] HIGH — Edge DNS Malware/C2 Sinkhole, CNAME-Cloaking, & DNS-Rebinding Bypasses (`trie.rs` Non-LDH Fail-Open, `ancount > 64`, & `HTTPS`/`SVCB`)

- **Severity:** High | **CWE:** CWE-180 / CWE-436 (Incorrect Canonicalization Order & Truncated Security Inspection)
- **Locations:**
  - `crates/hopak-core/src/edge_dns/inspect.rs:19, 29-31, 229-296, 378-386`
  - `crates/hopak-core/src/edge_dns/trie.rs:298-305, 361-380`

#### Root Cause & Impact
1. **Non-LDH wire labels fail open with `DnsVerdict::Allow` (`inspect.rs:381-386` vs. `trie.rs:298-305`):** `inspect::decode_name` accepts any `is_ascii_graphic()` byte (`+`, `~`, `*`, `!`, `$`, and even embedded `.` inside a wire label!), whereas `DomainFilter::evaluate` calls `normalize_reversed_into`, which returns `None` whenever any character falls outside `[a-zA-Z0-9-_]`, causing `evaluate` (`trie.rs:300`) to **immediately return `DnsVerdict::Allow`** without checking blocked parent suffixes! Malware querying `id+1.evil-c2.example` (against an attacker's wildcard `*.evil-c2.example` NS) or CNAME cloaking via `sub~1.tracker.example` completely bypasses `MALWARE`/`C2`/`PHISHING` blocking.
2. **Truncated `MAX_INSPECTED_RRS = 64` loop (`inspect.rs:19, 230`):** `inspect_upstream_response` inspects `usize::from(ancount).min(64)` records and returns `ResponseInspection::Clean` when `ancount > 64`, forwarding uninspected RR `#65+` (e.g., `A 192.168.50.1` or `A 100.80.7.1`) raw to the LAN client!
3. **Uninspected `HTTPS` (`65`) / `SVCB` (`64`) and `Additional` glue (`inspect.rs:244-293`):** `QTYPE_HTTPS` and `QTYPE_SVCB` are defined (`lines 29-31`) but ignored during response inspection, allowing CNAME-equivalent `TargetName` cloaking and `ipv4hint`/`ipv6hint` (RFC 9460 keys `4` and `6`) DNS rebinding in modern Safari/iOS/Chrome clients, as well as uninspected `ARCOUNT` glue records.

#### Proposed Solution
1. Reject embedded `.` (`0x2E`) inside wire labels in `decode_name` (`EdgeDnsError::MalformedName`), and in `DomainFilter::evaluate` (`trie.rs:298-323`) walk parent suffixes from the right (`rsplit('.')`) so non-LDH child labels still match blocked parent domains (or reject non-LDH `A`/`AAAA`/`HTTPS`/`SVCB` hostnames outright).
2. Return `Err(EdgeDnsError::MalformedName)` (never `Ok(Clean)`) whenever `usize::from(ancount) > MAX_INSPECTED_RRS`, inspect Authority/Additional `A`/`AAAA` RRs (`nscount + arcount`, capped at `MAX_INSPECTED_RRS` total across all sections), and validate `QTYPE_SVCB` / `QTYPE_HTTPS` `TargetName` + `ipv4hint` / `ipv6hint` SvcParams against `DomainFilter` and `exit_forwards_to` / `exit_forwards_to_v6`.

---

### [CORE-04] HIGH — Untrusted SQLite Backup Restore Allows Anchor Hijack, Silent Revocation Rollback, SQLite `VIEW`/CTE DoS, & `hopak-coord.service` Permission Lockout

- **Severity:** High | **CWE:** CWE-345 / CWE-400 / CWE-732
- **Locations:**
  - `crates/hopak-coord/src/backup.rs:343-497, 545-592, 742-794`
  - `bin/hopak/src/backup.rs:56-66, 648-670`

#### Root Cause & Impact
1. **Unchecked anchor replacement & rollback (`hopak-coord/src/backup.rs:372-383, 742-794`):** `restore_from_backup` accepts `expected_mesh: None` and `expected_anchor: None` from the CLI and overwrites `target_db` without checking `target_db`'s existing `mesh_id`, `anchor_key`, `roster_serial`, or `crl_number`—allowing silent anchor replacement or CRL/roster rollback.
2. **SQLite `VIEW` / recursive-CTE execution (`hopak-coord/src/backup.rs:351-354, 545-592`):** `Connection::open_with_flags` neither enables `SQLITE_DBCONFIG_DEFENSIVE` nor disables `SQLITE_DBCONFIG_TRUSTED_SCHEMA` (`PRAGMA trusted_schema = OFF`), checks `sqlite_schema.type = 'table'` only for `crl`, and eagerly loads unbounded rows/BLOBs into RAM. A tiny crafted `.db` defining `roster` as a recursive-CTE `VIEW` triggers CPU/OOM DoS during `verify-backup` or `restore`.
3. **Post-restore `EACCES` lockout (`bin/hopak/src/backup.rs:663-669`):** Running `sudo hopak admin backup restore` writes `/var/lib/hopak-coord/coord.db` as `0600 root:root`, locking out `hopak-coord.service` (`User=hopak-coord`, empty `CapabilityBoundingSet=`). `AGENT_FILES` (`lines 56-66`) also omits `next_mesh.key`, `edge.json`, and `ext-exits/*.key`.

#### Proposed Solution
1. Enable `DbConfig::SQLITE_DBCONFIG_DEFENSIVE = true` and `DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA = false` immediately on backup open, verify `symlink_metadata` file size (`<= 256 MiB`), assert every schema object has `type IN ('table', 'index')`, and enforce SQL `LIMIT` + `octet_length(payload)` bounds.
2. When `target_db` already exists, verify matching `(mesh_id, anchor)` and monotonic `(roster_serial, crl_number)` unless explicit `--force-new-anchor` / `--allow-rollback` flags are supplied.
3. In `bin/hopak/src/backup.rs`, run `hopak_coord::backup::verify_backup` before installing `coord.db`, restore ownership from `/var/lib/hopak-coord`'s directory `uid:gid` (`fchown`), use `symlink_metadata` rather than `exists()`, and include `next_mesh.key`, `edge.json`, and `ext-exits/*.key`.

---

### [CORE-05] HIGH — `ThreatMonitor` Unbounded Heap OOM Past 512 Quarantines, 2-Packet Intra-LAN UDP Spoof Quarantine, & `NatDownstream` Public-IP Blackholing

- **Severity:** High | **CWE:** CWE-400 / CWE-290 (Spoof-Triggered Automated Quarantine / Self-DoS)
- **Locations:**
  - `crates/hopak-core/src/threat/monitor.rs:713-733, 850-879, 1098-1172, 1217-1232`
  - `crates/hopak-host/src/filter_edge.rs:421, 539-548, 581-586`

#### Root Cause & Impact
1. **Unbounded `self.clients` growth (`monitor.rs:1217-1232`):** Once `512` profiles have active `quarantined_until > now`, `evict_ip` is `None`, yet line 1229 **unconditionally inserts** new `ClientProfile` entries (`O(N)` scan per packet -> unbounded RAM + CPU DoS under spoofed source IPs in `Monitor` mode or `/16` LANs).
2. **2-packet spoofed UDP/53 LAN quarantine (`monitor.rs:713-733, 1098-1134`):** Two spoofed UDP/53 queries for a `MALWARE`/`C2` domain (`2 × 40 = 80 >= QUARANTINE_SCORE`) quarantine any LAN IP—including `admin_v4` workstations or `lan_gw_ip`—for 1 hour without TCP/DNS-Cookie source confirmation.
3. **`NatDownstream` arbitrary public-IP blackholing (`monitor.rs:1103-1112, 1149-1172`):** In Eero `NatDownstream` mode, `profile.quarantined_until` is never set (`line 1105`), leaving `already_quarantined == false` on **every subsequent packet** once the NAT IP crosses score `80`. Any device behind the NAT sending 1 TCP SYN to `<public_ip>:445` (e.g., `1.1.1.1:445`, Coordinator IP`:445`, or major web services`:445`) triggers `TempBlockDestination`, inserting `<public_ip>` into `@edge_threat_v4` and **blocking all ports (`443`, `53`, `51821`) of up to 65,536 arbitrary public IPs for the entire household**.

#### Proposed Solution
1. Refuse insertion into `self.clients` when `self.clients.len() >= MAX_CLIENT_PROFILES` and no entry is evictable; ignore `src_ip` outside `lan_cidr` or matching `lan_gw_ip` / `admin_v4`.
2. Require verified source reachability (DNS Cookie RFC 7873 or TCP retry) before crediting UDP/53 events toward `QuarantineClient`, and **remove `TempBlockDestination` on `BlockedEgressPort` events** (`@edge_blocked_tcp` already drops ports `25`/`445`/`23` cleanly without blackholing the destination IP across all ports), while exempting Coordinator, Relay, and upstream DNS IPs from dynamic `@edge_threat_*` insertion.

---

### [CORE-06] HIGH — Missing Candidate Sanitisation in `DynPath::respond` & `finish_commit` Enables Tunnel Loops & Permanent `pin.until` Probing Wedge

- **Severity:** High | **CWE:** CWE-20 / CWE-400 (State-Machine Wedge & Routing Loop via Unsanitized Peer Input)
- **Locations:**
  - `crates/hopak-core/src/path/round.rs:349, 356, 372-376, 554-561, 583-613, 640-653`
  - `crates/hopak-core/src/path/peer.rs:284-286`

#### Root Cause & Impact
1. While `next_attempt` (`round.rs:356`) calls `sanitise` (albeit hardcoding `CandidateClass::Local` instead of checking `cand.class`), **neither `respond()` (`round.rs:588-592`) nor `finish_commit()` (`round.rs:645-648`) calls `sanitise()` or `!is_own()` on `s.to_peer`**!
2. Worse, when a malicious peer advertises its own mesh IP (`100.80.x.y:51821`) in `PathOffer` and sends `Probe { step: 1 }`:
   - `respond()` writes the mesh IP as the peer's outer WireGuard endpoint (creating an `hpk0` tunnel self-loop),
   - `Base::set_endpoint_if` clears `base.pin.on = false` because `is_mesh` is true (`peer.rs:284-286`), and
   - `respond()` immediately sets `base.pin.until = Some(until)` (`round.rs:607`) while `base.pin.on == false`!
   - On every subsequent tick, `pin_tick` (`round.rs:374`) returns early because `!base.pin.on`, while `next_attempt` (`round.rs:349`) aborts forever because `base.pin.until.is_some()`—**permanently wedging direct-path discovery for that peer until daemon restart**.

#### Proposed Solution
1. Filter incoming `candidates` through `sanitise(ctx.plan, cand.class, cand.addr)` and `!is_own(cand.addr)` immediately inside `DynPath::offered` and `DynPath::answered` (and re-check in `respond` / `finish_commit`), passing `cand.class` rather than hardcoded `CandidateClass::Local` in `next_attempt`.
2. In `pin_tick` (`round.rs:373-376`), clear `base.pin.until = None` whenever `!base.pin.on` (maintaining the invariant `pin.until.is_some() ==> pin.on`), and cap `commit.txids` (`round.rs:558`) to `MAX_COMMIT_TXIDS = 16`.

---

### [CORE-07] HIGH — Single-Member Coordinator `NodeRecord` Write Amplification & `StoreOwner` Queue Starvation DoS

- **Severity:** High | **CWE:** CWE-400 (Uncontrolled Resource Consumption / Synchronous `fsync` Amplification)
- **Locations:**
  - `crates/hopak-coord/src/store.rs:507-564, 1351-1445` (`publish_record`, `commit_state`)
  - `crates/hopak-coord/src/service.rs:513-545`

#### Root Cause & Impact
`hopak-coord` enforces no per-member rate limit on valid rising-`seq` `NodeRecord`s (`wire::Update` carries up to `1,024` records per frame). `service.rs:513-545` splits one `Update` into `1,024` sequential `StoreService` requests, and each `Stored` record invokes `commit_state` (`store.rs:1351-1445`), which clones `TrustState`, `DELETE`s and re-`INSERT`s **every** row in `record`, `freshness`, and `crl`, runs a `PRAGMA synchronous = FULL` `fsync`, and broadcasts a cloned `Snapshot` to all 128 sessions—saturating `REQUEST_QUEUE = 256` and starving legitimate control/admin sessions (`StoreUnavailable`).

#### Proposed Solution
Enforce a per-`NodeId` token bucket on `PublishRecord` / `Update.records` (e.g., burst `8`, refill `1 / 10 s`), execute an entire `wire::Update` batch inside a **single** SQLite `BEGIN IMMEDIATE` transaction (`1` `fsync`), and replace full-table `DELETE` + `INSERT` in `commit_state` with targeted `INSERT ... ON CONFLICT(node_id) DO UPDATE` statements.

---

### [CORE-08] MEDIUM — Compromised Mesh Peer Can Clear Manual Operator Bans (`BanOrigin::Manual`) & Stuff `@known_peer_ep_*` via `PathOffer`/`PathAnswer`

- **Severity:** Medium | **CWE:** CWE-284 (Improper Access Control over Firewall Ban State)
- **Locations:**
  - `bin/hopakd/src/agent/path.rs:85-93`, `bin/hopakd/src/agent/defense.rs:178-228`, `bin/hopakd/src/defense.rs:969-993`
  - `crates/hopak-core/src/defense/handlers.rs:14-20`, `peers.rs:154-158`

#### Root Cause & Proposed Solution
`Agent::path_on_in_band` (`agent/path.rs:87`) calls `defense_on_path_in_band` *before* `PathManager::step` validates or sanitises `PathOffer`/`PathAnswer` candidates, inserting arbitrary external `ip:port`s into Tier-1 `@known_peer_ep_*` (`notrack accept`) and calling `unban_host_for_peer` (`handlers.rs:14-20`), which deletes **even `BanOrigin::Manual` bans** set by `hopak defense ban`! Never remove `BanOrigin::Manual` entries in `unban_host_for_peer`, invoke `note_probe_candidates` only *after* `PathManager` accepts sanitised candidates, and evict superseded `probing_candidates` on overwrite (`defense.rs:978`).

---

### [CORE-09] MEDIUM — `UdpDefense` Off-Path Spoofing Against Cold Static/CGNAT Peers, IPv6 `/64` Collateral Bans, & Allowlist Truncation

- **Severity:** Medium | **CWE:** CWE-290 / CWE-400
- **Locations:**
  - `bin/hopakd/src/agent/defense.rs:113-153`
  - `crates/hopak-core/src/defense/{handlers.rs:14-20, 173-196, 232-235, peers.rs:220-249, score.rs:100-119}`
  - `crates/hopak-host/src/filter_defense.rs:37-40, 724-783`

#### Root Cause & Proposed Solution
1. `defense_on_netmap` does not add static Coordinator/Relay/Gateway IPs from the signed `Roster` into Tier-2 `@known_peer_v4`/`@known_peer_v6`, allowing an off-path attacker sending `> 6 pps` of spoofed small UDP packets (`udp_strict_v4`) to autoban a cold Relay/Coordinator IP (or shared CGNAT IP) before handshake. Add verified `Roster` static peer IPs to `@known_peer_v4`/`@known_peer_v6`.
2. Skip `escalate_ipv6_slash64` (`handlers.rs:173-196`) when an active peer resides in that `/64` (and clear auto `BanKey::V6Net` on authenticated peer handshake); add `fc00::/7` to `BUILTIN_ALLOW_V6` when `allow_lan = true`; pin `mesh4` and `ula` before `.truncate(128)` (`handlers.rs:232-235`); and replace the double `4,096`-entry scan in `SourceTable::record` (`score.rs:100-119`) with `k = 8` bounded sampling.

---

### [CORE-10] MEDIUM — Equivocation Rival Rosters, Standalone CRLs, & `FreshnessStmt` Propagation Gaps + Unpruned Coordinator Roster Table

- **Severity:** Medium | **CWE:** CWE-436 / CWE-400
- **Locations:**
  - `crates/hopak-core/src/gossip.rs:353-385, 443-469`
  - `crates/hopak-core/src/control/reconcile.rs:125-164`
  - `crates/hopak-coord/src/store.rs:947-955`

#### Root Cause & Proposed Solution
When `TrustState` holds rival rosters `{R_low, R_high}` at serial `S`, `gossip::head()` advertises only `(S, H_low)`, so peers holding `{R_low}` view themselves as synchronized and never pull `{R_high}` (suppressing equivocation detection over gossip). Likewise, `InBand::Head` omits `crl_number` (so standalone emergency CRLs do not trigger gossip sync), `PeerHeld::lacking` (`reconcile.rs:125-164`) omits `FreshnessStmt`, and `hopak-coord` loads every historical `roster` row into RAM forever on `Store::open`. Advertise a contested-head indicator + `crl_number` in `InBand::Head`, include `FreshnessStmt` in initial sync reconciliation, and compact old non-bridge historical `roster` rows in `hopak-coord`.

---

### [CORE-11] MEDIUM — Secret Zeroization Gaps (`hopakd` Key Reads & `web_backend` Strings), `write_secret_file` `0644`/Symlink Truncation, & `hopak web` TLS SAN Lookup

- **Severity:** Medium | **CWE:** CWE-226 / CWE-732 / CWE-367
- **Locations:**
  - `bin/hopakd/src/state.rs:264-274, 402-418`, `bin/hopakd/src/files.rs:38-67`
  - `bin/hopak/src/web_backend.rs:528-543, 988-1018`, `bin/hopak/src/edge.rs:457-460`
  - `bin/hopak/src/quic_ca.rs:28-34`, `bin/hopak/src/web.rs:474-505, 536-547`, `bin/hopak/src/update.rs:370-385`

#### Root Cause & Proposed Solution
1. **Unzeroized secret reads/strings:** `hopakd/src/state.rs` reads raw 32-byte `.key` files via `files::read_bounded` into plain `Vec<u8>`, and `web_backend.rs` (`InviteCreateResult`, `DeviceAddResult`) copies `TokenText` and WireGuard `PrivateKey`/`PresharedKey` configs into plain `String`s. Introduce `read_bounded_secret -> Result<Zeroizing<Vec<u8>>, _>` and `Zeroizing<String>` wrappers.
2. **`write_secret_file` preserves `0644` / follows symlinks (`quic_ca.rs:28`, `web.rs:536`, `update.rs:370`):** `OpenOptions::new().create(true).truncate(true).mode(0o600)` ignores `mode` on existing files! Replace all three with atomic `create_new(true)` + `O_NOFOLLOW` + CSPRNG temp suffix + explicit `fchmod(0o600)` + `sync_all()` + `rename` (and apply the same CSPRNG temp suffix + `O_NOFOLLOW` + `symlink_metadata().is_dir()` check in `bin/hopakd/src/files.rs`).
3. **`hopak web` TLS SAN discovery (`bin/hopak/src/web.rs:474-505`):** Queries nonexistent `/node/app4` and `/node/app6` keys in `hopakd` status JSON; compute hub mesh IPs via `AddressPlan::app(node_id)` from `/roster/mesh4`, `/node/mesh_id`, and `/node/node_id`.

---

### [CORE-12] LOW — `bugreport.rs` Redaction Bypasses for `hpkadm1.`, `hopak-mldsa87-seed-v1:`, URL-Embedded External IPs, & Quoted Secrets

- **Severity:** Low (Medium if operator shares uninspected bundle) | **CWE:** CWE-532 (Insertion of Sensitive Information into Diagnostic Bundle)
- **Locations:**
  - `bin/hopak/src/bugreport.rs:51-63, 97-143, 238-259, 295-365`

#### Root Cause & Proposed Solution
`bugreport.rs` strips `hpk1.` join tokens, **but omits `hpkadm1.` (portable iOS/CLI admin mTLS private-key bundles) and `hopak-mldsa87-seed-v1:` (release signing seeds)** (`lines 97-115`), leaves external IPs inside URLs (`https://198.51.100.42:8443`), bracketed lists (`[198.51.100.42, 203.0.113.5]`), and IPv6 zone suffixes (`2001:db8::1%eth0`) unredacted because `'/'`, `'['`, and `']'` are not split before IP parsing, and truncates quoted multi-word `passphrase="word1 word2"` redaction at the first space. Add `hpkadm1.` and `hopak-mldsa87-seed-v1:` prefix redactors, parse host authorities out of `://` URLs and `[...]` brackets (stripping `%iface`), and consume full quoted strings / tab separators in `redact_inline_kv`.

---

### [CORE-13] LOW — Coordinator Pre-Roster `[::]:8765` Handover Retention, Local Socket Timeouts, SQLite `0600` Enforcement, & Systemd `ProtectProc`

- **Severity:** Low | **CWE:** CWE-250 / CWE-732
- **Locations:**
  - `crates/hopak-coord/src/{handover.rs:218-231, listen.rs:34, 195, session.rs:257, store.rs:253}`
  - `crates/hopak-coord/systemd/hopak-coord.service`, `bin/hopakd/systemd/hopakd.service`, `bin/hopak/systemd/hopak-update.service`

#### Root Cause & Proposed Solution
1. Reject unspecified `[::]` / `0.0.0.0` handover listeners in `hopak-coord` unless `--control-listen` explicitly names them (or rebind to `<coord_ula>:8765` once Roster 1 is stored, per `DESIGN.md` §4.2).
2. Apply `FIRST_MESSAGE_TIMEOUT` (`10 s`) to `admin.sock` initial `Hello`, restrict `agent.sock` mode from `0666` to `0660` (group `hopak-coord`) to prevent unprivileged `SO_PEERCRED` log-spam loops, and enforce explicit `0600` permissions on `coord.db` and `VACUUM INTO` `.bak` files independent of process `umask`.
3. Add `ProtectProc=invisible` (`+ ProcSubset=pid` on `hopak-coord.service`) and `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `RestrictRealtime=yes`, `ProtectKernelTunables=yes`, `UMask=0022` on `hopak-update.service`.
