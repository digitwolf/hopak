# Hopak Principal Security Engineering Review

**Scope:** Complete repository security audit across Rings 0–3 (`crates/*`, `bin/*`), mobile FFI & iOS app (`crates/hopak-ffi`, `ios/*`), router appliance (`deploy/ubuntu-appliance/*`), operational scripts (`tools/*`, `interim-star/*`), and CI/release workflows (`.github/workflows/*`).

---

## 1. Executive Summary

Hopak's **foundational mesh architecture (Rings 0–2 core WireGuard control & data plane)** is among the cleanest, most thoughtfully engineered Rust security codebases at this stage of maturity:
- **Strict four-ring sans-IO isolation** (`check-layers.py` passing across 15 workspace packages), `#![forbid(unsafe_code)]` across all non-FFI crates, Clippy bans on `.unwrap()`/`.expect()`/`panic!`/unchecked indexing, and `panic = "abort"` release profiles.
- **Verify-before-decode cryptographic discipline:** Every `Roster`, `NodeRecord`, `FreshnessStmt`, and `RevocationList` is verified (`ed25519-dalek` `verify_strict` + small-order point rejection + canonical re-encoding) *before* `prost` touches untrusted bytes—including objects reloaded from local `coord.db` and `cache.bin`.
- **Zero-leak kernel netlink & TTY secret handling:** Custom WireGuard generic netlink (`hopak-kernel`) avoids `netlink-proto` debug logging, enables `NETLINK_CAP_ACK`, pre-sizes attribute vectors, and wipes key buffers on drop; CLI passphrases and tokens are read directly from `/dev/tty` with `ECHO` off, `TCIFLUSH` anti-typeahead, `PR_SET_DUMPABLE = 0`, and zero secret CLI flags (enforced by unit test).

**Where the critical risk lies:** Almost every high-impact vulnerability discovered in this review lives in **newer feature rings added around that core**—specifically the **PQC QUIC backend (`hopak-quinn`)**, **Web Admin Console (`hopak-web`)**, **Home Edge Shield (`edge/`, `edge_dns/`, `threat/`, `filter_edge.rs`)**, **Ubuntu Appliance (`deploy/ubuntu-appliance/`)**, and **GitHub Actions release pipeline (`.github/workflows/release.yml`)**—where security invariants established in `DESIGN.md` were bypassed or left partially wired.

### Finding Breakdown (56 Canonical Findings + 3 Architectural Divergences)

| Volume | Scope | Critical | High | Medium | Low | Total |
|---|---|---:|---:|---:|---:|---:|
| [01 — Cryptography, Trust, Policy, & PQC QUIC](./01-cryptography-trust-and-quic.md) | `hopak-proto`, `hopak-trust`, `hopak-policy`, `hopak-quinn` | 3 | 2 | 8 | 2 | **15** |
| [02 — Control Plane, Core, & Daemons](./02-control-plane-core-and-daemons.md) | `hopak-core`, `hopak-coord`, `bin/hopakd`, `bin/hopak` | 1 | 6 | 4 | 2 | **13** |
| [03 — Linux Host, Web Console, & Auto-Updater](./03-linux-host-web-and-updater.md) | `hopak-kernel`, `hopak-host`, `hopak-web`, `hopak-update` | 2 | 7 | 5 | 1 | **15** |
| [04 — Engine, Mobile FFI/iOS, Appliance, & Supply Chain](./04-ios-ffi-deploy-and-supply-chain.md) | `hopak-engine`, `hopak-ffi`, `ios/*`, `deploy/*`, `.github/*`, `tools/*` | 3 | 7 | 2 | 1 | **13** |
| **Total** | **Full Repository** | **9** | **22** | **19** | **6** | **56** |

---

## 2. Top Systemic Risk Themes

1. **Post-Quantum & QUIC Transport Breakdowns (`CRYPTO-01`..`CRYPTO-04`):**
   - `hopak-quinn` deterministically derives each node's `ML-DSA-87` signing key via HKDF from `WgSecretKey`, whose Curve25519 public key `X25519(secret, 9)` is public in every `NodeRecord`—allowing a quantum adversary (Shor's algorithm + 64 clamping candidates) to recover the `ML-DSA-87` private key in `< 5 ms` (`CRYPTO-01`).
   - Inbound QUIC handshakes fail to bind the outer static-DH peer slot to the inner TLS certificate identity while defaulting `SelfIssued` peers to unpinned TOFU (`BindOnFirstSession`), enabling any authorized peer (including untrusted `infra` relays) to impersonate any mesh peer (`CRYPTO-02`).
   - Outer stealth headers feed wall-clock `tx_seq` into static-key `AES-256-GMAC` (`Nonce::assume_unique_for_key`), causing GHASH key recovery and permanent `ReplayWindow` lockouts on clock rollback or RTC-less boot (`CRYPTO-03`), while `rustls`'s default TLS 1.3 PSK session resumption bypasses `HopakVerifier` across CRL revocations (`CRYPTO-04`).

2. **Web Admin Privilege & Vault Architecture (`WEB-01`..`WEB-05`):**
   - `hopak-web.service` runs as `root` on `0.0.0.0:8443` holding a process-global `AuthorityVault` (sharing an unlocked `AuthoritySecretKey` across all users/certs) with unthrottled `2 GiB` Argon2id `/authority/unlock` calls (`4–8` concurrent requests = `8–16 GiB` OOM kill, `WEB-01`), trivial RBAC escalation from `Permission::Certs` to full owner (`WEB-02`), mTLS browser CSRF (`WEB-03`), lexicographic `BTreeMap` login rate-limiter eviction bypass (`WEB-04`), and a 7-day `live_crl` expiry time-bomb that locks out all iOS/mTLS clients (`WEB-05`).

3. **Home Edge Shield Silent Fail-Open, Firewall Conflicts, & DNS Spoofing (`CORE-01`..`CORE-03`, `CORE-05`, `HOST-02`, `HOST-03`):**
   - `observe_hopak_exits` and `probe_external_exit_healthy` have **zero callers** in `bin/hopakd`, and `EdgeSettings::from_json` silently drops `ext_exits` and `doh_v4`—leaving Home Edge Shield permanently in `FailOpenDegraded` (**100% silent cleartext WAN leak**) or `FailClosed` (**100% LAN blackhole**) (`CORE-01`).
   - Even when exits are active, `table inet hopak` drops `lan -> hpk0` traffic, `edge_dns_output` leaks unmasqueraded `<WAN_ISP_IP>` inside the tunnel (`HOST-02`), `wan_bogon_v6` drops `fe80::/10` link-local WAN NDP/DHCPv6 in `prerouting raw` while `inet` IPv4 rules pass 100% of IPv6 rogue DNS/DoT/DoH (`HOST-03`), and the Edge DNS proxy uses unconnected UDP sockets with **zero TXID/source/question checks** (`CORE-02`) plus fail-open non-LDH trie normalization and `ancount > 64` truncation (`CORE-03`).

4. **Release Pipeline Secret Injection & Unversioned Appliance Baselines (`CI-01`..`CI-03`, `DEPLOY-01`, `DEPLOY-02`):**
   - `.github/workflows/release.yml` interpolates `${{ inputs.tag || github.ref_name }}` directly into `bash` scripts inside jobs holding `HOPAK_RELEASE_MLDSA87_SEED` and `APT_GPG_PRIVATE_KEY` (`CI-01`) with **zero CI workflow** running `gate.sh` (`CI-02`).
   - Root `.gitignore` wildcards (`*.conf`, `*.deb`, `*.iso`) silently exclude 7 critical Ubuntu Appliance files (`Dockerfile.deb`, `Dockerfile.iso`, `lan/nftables.conf`, SSH & sysctl hardening, `DEPLOY-01`), while `lan/nftables.conf` `chain forward { policy accept; }` + Docker `0.0.0.0:8096` `PREROUTING` DNAT expose media containers to WAN IPv6 (`DEPLOY-02`).

---

## 3. Trust Boundaries & Concentration of Findings

```mermaid
flowchart TD
    subgraph SupplyChain["CI/CD & Appliance Provisioning"]
        GHA["GitHub Actions release.yml / pages.yml<br/>(CI-01..03)"]
        UPD["hopak-update PQC Updater<br/>(UPD-01..04)"]
        APP["Ubuntu Appliance & .gitignore<br/>(DEPLOY-01..03)"]
    end

    subgraph AdminPlane["Admin & Persistence Surface (Ring 3)"]
        WEB["hopak-web :8443 + AuthorityVault<br/>(WEB-01..06)"]
        IOSADM["iOS AdminClient / hpkadm1.<br/>(IOS-01)"]
        COORD["hopak-coord SQLite & Backup<br/>(CORE-04, CORE-07, CORE-10)"]
    end

    subgraph CoreTrust["Sans-IO Trust & Core (Rings 0 & 1)"]
        TRUST["hopak-proto / hopak-trust / hopak-policy<br/>(CRYPTO-05, CRYPTO-07, CRYPTO-09, CRYPTO-11..15)"]
        PATH["hopak-core PathManager & UdpDefense<br/>(CORE-06, CORE-08, CORE-09)"]
        EDGECORE["hopak-core EdgeRouter / EdgeDNS / ThreatMonitor<br/>(CORE-01..03, CORE-05)"]
    end

    subgraph DataPlane["Transport & Packet Filters (Ring 2)"]
        QUINN["hopak-quinn PQC QUIC + Stealth Mux + GRO<br/>(CRYPTO-01..04, CRYPTO-06, CRYPTO-08, CRYPTO-10)"]
        HOST["hopak-host nftables + hopak-kernel<br/>(HOST-01..04, KERN-01)"]
        ENG["hopak-engine + hopak-ffi + spoke-engine<br/>(ENGINE-01..04, IOS-02)"]
    end

    GHA --> UPD
    WEB --> COORD
    IOSADM --> WEB
    COORD --> TRUST
    TRUST --> PATH
    TRUST --> QUINN
    TRUST --> HOST
    TRUST --> ENG
    EDGECORE --> HOST
```

---

## 4. Automated Verification Gate Audit

All mandatory repository verification gates were executed directly during this review:

| Gate Check | Command | Result | Security Note |
|---|---|---|---|
| Four-Ring Dependency Layering | `python3 .claude/skills/rust-dev/scripts/check-layers.py` | **PASS** | All 15 workspace crates strictly obey inward ring dependencies. |
| Workspace Build, Clippy (`-D warnings`), Tests, Doctests, Rustdoc | `.claude/skills/rust-dev/scripts/gate.sh --workspace` | **PASS** | Zero warnings or test failures across workspace & `ios/spoke-engine`. |
| MSRV `1.95` Check | `gate.sh --msrv` | **PASS** | Compiles cleanly across all workspace targets on Rust `1.95`. |
| Workspace `cargo-deny` | `gate.sh` (`cargo deny check`) | **PASS** | Root `Cargo.lock` passes licences, advisories, bans, and sources. |
| Standalone iOS `spoke-engine` `cargo-deny` | `cargo deny --config deny.toml --manifest-path ios/spoke-engine/Cargo.toml check` | **FAIL (`ENGINE-03`)** | Excluded from `gate.sh`; hits `RUSTSEC-2026-0620` & yanked `pin-project-lite 0.2.18`. |
| Miri (`hopak-ffi` unsafe C FFI) | `gate.sh --miri hopak-ffi` | **PASS (9/9)** | Passes Tree Borrows + Strict Provenance cleanly. |
| Miri (`hopak-host` netlink parsers) | `gate.sh --miri hopak-host` | **FAIL (`CI-02`)** | `edge_nflog.rs:321` `proptest!` omits `failure_persistence: None`, calling `getcwd` under Miri isolation. |

---

## 5. Master Vulnerability Index (56 Findings)

### Critical Severity (9)

| ID | Component | Title | CWE | Doc |
|---|---|---|---|---|
| **CRYPTO-01** | `hopak-quinn` | `ML-DSA-87` key deterministically derived from public-exposed `X25519` `WgSecretKey` collapses PQC to classical ECC | CWE-325 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-02** | `hopak-quinn`, `hopak-engine` | Missing inbound outer-slot to inner-TLS peer channel binding + unpinned `BindOnFirstSession` TOFU impersonation | CWE-290 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-03** | `hopak-quinn` | Static-DH `AES-256-GMAC` wall-clock `tx_seq` nonce reuse (GHASH recovery) & permanent replay lockout | CWE-323 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CORE-01** | `bin/hopakd`, `hopak-core`, `bin/hopak` | Home Edge Shield exit probes never called (100% silent cleartext WAN leak / blackhole) & `edge.json` drops `ext_exits`/`doh_v4` | CWE-636 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **WEB-01** | `hopak-web` | Root `0.0.0.0:8443` daemon holding shared `AuthorityVault` + unthrottled `2 GiB` Argon2id `/authority/unlock` OOM | CWE-250 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **WEB-02** | `hopak-web` | Full RBAC privilege escalation & admin password reset via `Permission::Certs` | CWE-269 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **CI-01** | `.github/workflows/release.yml` | GitHub Actions `${{ ... }}` script injection in jobs holding `HOPAK_RELEASE_MLDSA87_SEED` & `APT_GPG_PRIVATE_KEY` | CWE-78 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **DEPLOY-01** | `.gitignore`, `deploy/ubuntu-appliance` | Root `.gitignore` wildcards (`*.conf`, `*.deb`, `*.iso`) silently exclude appliance firewall, hardening configs, & Dockerfiles | CWE-540 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **DEPLOY-02** | `deploy/ubuntu-appliance` | Docker `0.0.0.0:8096` `PREROUTING` DNAT + `policy accept` forward chain expose LAN media services to WAN IPv6 | CWE-284 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |

### High Severity (22)

| ID | Component | Title | CWE | Doc |
|---|---|---|---|---|
| **CRYPTO-04** | `hopak-quinn`, `hopak-trust` | `update_crls` leaves active QUIC sessions open & default `rustls` TLS 1.3 resumption skips `HopakVerifier` | CWE-299 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-05** | `hopak-trust`, `hopak-proto` | Compromised rank-1 authority can brick mesh CRL (`u64::MAX`), survive own removal, & break `TrustState::restore` | CWE-269 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CORE-02** | `bin/hopakd`, `hopak-core` | Edge DNS forwarder uses unconnected UDP socket with zero TXID, source, `TC`, or Question verification | CWE-350 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-03** | `hopak-core` (`edge_dns`) | Edge DNS malware/C2 sinkhole & rebinding bypasses (`trie.rs` non-LDH fail-open, `ancount > 64`, `HTTPS`/`SVCB`) | CWE-180 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-04** | `hopak-coord`, `bin/hopak` | Untrusted SQLite backup restore anchor hijack, `VIEW`/CTE DoS, silent rollback, & `root:root` daemon lockout | CWE-345 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-05** | `hopak-core` (`threat`) | `ThreatMonitor` unbounded OOM past 512 quarantines, 2-packet LAN UDP spoof quarantine, & `NatDownstream` IP blackhole | CWE-400 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-06** | `hopak-core` (`path`) | Missing candidate `sanitise` in `DynPath::respond`/`finish_commit` causes tunnel loop & permanent `pin.until` wedge | CWE-20 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-07** | `hopak-coord` | Single-member `NodeRecord` write amplification (`1,024` table rewrites + `fsync`s per `Update`) starves `StoreOwner` | CWE-400 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **WEB-03** | `hopak-web` | Cross-origin browser CSRF against mTLS-authenticated mutating `POST` endpoints | CWE-352 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **WEB-04** | `hopak-web` | Login rate-limiter lexicographic `BTreeMap` eviction bypass, `8 GiB` Argon2id OOM, & username timing oracle | CWE-307 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **WEB-05** | `hopak-web` | 7-day `live_crl` expiration time-bomb permanently locks out all iOS/mTLS clients without background refresh | CWE-299 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **HOST-01** | `bin/hopakd`, `hopak-host` | `member_exits` (`Roles::EXIT`) omits connected subnets from `@exit_blocked_v4` (SSRF) & drops returns in `hopak-exit` | CWE-918 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **HOST-02** | `hopak-host` | Cross-table `inet hopak` drops `lan -> hpk0` Edge traffic & `edge_dns_output` leaks `<WAN_ISP_IP>` inside tunnel | CWE-200 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **HOST-03** | `hopak-host`, `hopak-core` | `wan_bogon_v6` drops `fe80::/10` WAN NDP/DHCPv6 in `raw`, & IPv4-only `inet` rules bypass IPv6 DNS/DoT/DoH/quarantine | CWE-284 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **UPD-01** | `hopak-update` | Indefinite release freeze attack & superseded-`latest` downgrade (missing signed timestamp & high-water mark) | CWE-494 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **CI-02** | `.github/workflows`, `hopak-host` | Missing CI gate workflow on PRs/`master`/releases & broken `hopak-host` Miri `proptest` isolation config | CWE-693 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **CI-03** | `.github/workflows` | Mutable `@v4`/`@stable` Action tags in secret-bearing jobs & unvalidated `relpath` copy in `pages.yml` | CWE-829 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **DEPLOY-03** | `deploy/ubuntu-appliance` | Unpinned TOFU APT GPG keyring download & shell `source` / `sed` / YAML injection in appliance scripts | CWE-494 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **ENGINE-01** | `hopak-engine` | IPv6 extension-header outbound infra-port filter bypass, IPv4 initial fragments, & missing outbound source/policy checks | CWE-436 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **ENGINE-02** | `ios/spoke-engine`, `ios/rust-probe` | Missing `std::panic::catch_unwind` across `extern "C"` FFI entrypoints | CWE-248 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **ENGINE-03** | `ios/spoke-engine`, `gate.sh` | Standalone `ios/spoke-engine` excluded from `cargo-deny`: `RUSTSEC-2026-0620`, yanked crate, & 3 crypto backends | CWE-1395 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **IOS-01** | `ios/Sources/Hopak` | Unencrypted `hpkadm1.` private key `UIPasteboard`/Universal-Clipboard leak, `urlPathAllowed` `/` injection, & TLS 1.2 | CWE-200 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |

### Medium Severity (19)

| ID | Component | Title | CWE | Doc |
|---|---|---|---|---|
| **CRYPTO-06** | `hopak-quinn` | Partial Short-Header outer tag mutates `ReplayWindow` & tears down TCP/443 sessions before inner AEAD check | CWE-345 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-07** | `hopak-proto`, `hopak-trust`, `hopak-quinn` | Mandatory 360-day key/certificate lifetime bypassable across `NodeRecord` succession & `OwnerCa` verification | CWE-324 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-08** | `hopak-quinn` (`tun/gro.rs`) | `GroCoalescer` launders unverified TCP/IPv4 checksums into `VIRTIO_NET_HDR_F_NEEDS_CSUM` & IPv6 Routing-Header bug | CWE-354 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-09** | `hopak-policy` | Unbounded `Bound.unions` memoization cache enables ~4 GiB RAM / ~1B-step amplification on `< 128 KiB` Roster | CWE-770 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-10** | `hopak-quinn` (`mux/tcp.rs`) | Unauthenticated 32-slot TCP/443 slowloris starvation evades `DefenseTelemetry` & simultaneous dials clobber sessions | CWE-400 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-11** | `hopak-trust`, `hopak-proto` | Incomplete CRL scope (invites, enrolment, `gw_pub`, roster signers) & missing CRL gossip/witness binding | CWE-299 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-12** | `hopak-trust` (`fresh.rs`) | Unbounded future-dated `FreshnessStmt` permanently satisfies witness quorum slot & poisons monotonicity | CWE-347 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-13** | `hopak-trust` (`roster.rs`) | Equal-serial rival Roster hash-grinding overrides `policy_toml`/`FreshnessMode` & rank-1 `MAX_STEP` evicts bridges | CWE-436 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CORE-08** | `bin/hopakd`, `hopak-core` | Compromised peer can clear `BanOrigin::Manual` bans & stuff `@known_peer_ep_*` via unsanitised `PathOffer`/`PathAnswer` | CWE-284 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-09** | `bin/hopakd`, `hopak-core` | `UdpDefense` off-path spoofing against cold Roster/CGNAT peers, IPv6 `/64` collateral bans, & allowlist truncation | CWE-290 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-10** | `hopak-core`, `hopak-coord` | Equivocation rival rosters, standalone CRLs, & `FreshnessStmt` sync propagation gaps + unpruned `roster` table | CWE-436 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-11** | `bin/hopakd`, `bin/hopak` | Secret zeroization gaps, `write_secret_file` `0644`/symlink truncation, & broken `/node/app4` TLS SAN lookup | CWE-732 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **WEB-06** | `hopak-web` | Enrolment fingerprint rubber-stamping in Web UI & unencrypted `AdminCa` private key in `web.db` | CWE-345 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **HOST-04** | `hopak-host` | Uncoalesced `filter_edge.rs` interval sets, coarse `wan_bogons_v4` subtraction, & `::ffff:` ban bypass | CWE-20 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **UPD-02** | `hopak-update`, `hopak-web` | Concurrent update staging race (missing `flock` + shared `<pid>` paths) & `hopak-web.service` `EROFS` | CWE-362 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **UPD-03** | `hopak-update` | GitHub API URL path traversal via unvalidated `requested_version` prior to `SemVer` parsing | CWE-22 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **UPD-04** | `hopak-update` | `.deb` rollback desynchronizes `dpkg`, unverified `rollback.json` digests/names, & `0755` staging dirs | CWE-353 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **CI-04** | `tools/*`, `interim-star/*` | `interim-star` `$ENDPOINT` config injection, `dashboard.py --serve` DNS rebinding, & DDNS/APT script validation | CWE-94 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |
| **ENGINE-04** | `hopak-ffi` | Production `hopak-ffi` JSON config accepts `wall_time_s` & deterministic `seed_hex` overrides | CWE-489 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |

### Low Severity (6)

| ID | Component | Title | CWE | Doc |
|---|---|---|---|---|
| **CRYPTO-14** | `hopak-proto` | Missing `Zeroize` on `wire::SpokePsk`, unzeroized `FrameDecoder` slice, & `Clone`/`PartialEq` on secret IPC types | CWE-226 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CRYPTO-15** | `hopak-quinn`, `hopak-proto`, `hopak-policy` | Non-canonical DER lengths, 3-way cert serial mismatch, policy `check()` port-53 gap, `BytesSlabPool` & `MacCidGenerator` | CWE-436 | [Vol 01](./01-cryptography-trust-and-quic.md) |
| **CORE-12** | `bin/hopak` (`bugreport.rs`) | `bugreport` redaction misses `hpkadm1.`, `hopak-mldsa87-seed-v1:`, URL-embedded IPs, & multi-word quoted secrets | CWE-532 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **CORE-13** | `hopak-coord`, `systemd/*` | Pre-roster `[::]:8765` listener retention, local socket timeouts/`0666` spam, SQLite `0600`, & `ProtectProc=invisible` | CWE-732 | [Vol 02](./02-control-plane-core-and-daemons.md) |
| **KERN-01** | `hopak-kernel` | Defense-in-depth stack-spill zeroization during `WireguardAttribute::PrivateKey` netlink encoding | CWE-226 | [Vol 03](./03-linux-host-web-and-updater.md) |
| **IOS-02** | `ios/*`, `hopak-ffi` | `spoke-engine` config `String` zeroization, App Group file protection class, & `cbindgen --verify` gate | CWE-226 | [Vol 04](./04-ios-ffi-deploy-and-supply-chain.md) |

---

## 6. Prioritized Remediation Roadmap

### Phase P0 — Immediate Stop-Ship Fixes (Days 1–5)
1. **Lock down CI & Appliance Git Integrity (`CI-01`, `CI-02`, `CI-03`, `DEPLOY-01`, `DEPLOY-02`):**
   - Move `${{ inputs.tag || github.ref_name }}` into `env:` with strict regex validation, pin `actions/checkout` `ref:` and 40-char Action SHAs, add `.github/workflows/ci.yml` running `gate.sh --workspace --msrv --miri` + `ios/spoke-engine` `cargo-deny` (`ENGINE-03`), fix `edge_nflog.rs:321` Miri `proptest` config, fix `.gitignore` so all 7 `deploy/ubuntu-appliance/` security files are tracked, and set `lan/nftables.conf` `chain forward` to `policy drop` + LAN-bound Docker ports.
2. **Eliminate `hopak-web` Root Exposure, RBAC Escalation, & Vault OOM (`WEB-01`, `WEB-02`, `WEB-03`):**
   - Bind `hopak-web` to `127.0.0.1` / mesh IP by default under an unprivileged `hopak-web` user, scope `AuthorityVault` to the unlocking session/cert with a 2-permit Argon2id semaphore + backoff, enforce `target_perms.is_subset_of(auth.permissions)` across all user/cert mutations, and require `X-Hopak-Request` + `Sec-Fetch-Site` checks on mTLS `POST`s.
3. **Fix PQC QUIC Authentication & Nonce Safety (`CRYPTO-01`, `CRYPTO-02`, `CRYPTO-03`, `CRYPTO-04`):**
   - Decouple `ML-DSA-87` key material from `X25519`-exposed `WgSecretKey`, enforce inbound outer-slot == inner-cert `peer_key` channel binding + `NodeRecord.quic_spki_commit` (removing `BindOnFirstSession` TOFU), replace static-key `AES-256-GMAC` with `HMAC-SHA256-128` + per-carrier/epoch replay windows, disable `rustls` TLS 1.3 session resumption/tickets, and close revoked connections on `update_crls`.
4. **Repair Home Edge Shield Silent Cleartext Leak (`CORE-01`, `HOST-02`, `HOST-03`):**
   - Wire `observe_hopak_exits` and `probe_external_exit_healthy` in `bin/hopakd`, deserialize `"ext_exits"` and `"doh_v4"` in `EdgeSettings::from_json`, permit `lan -> hpk0` exit traffic in `inet hopak`, masquerade `mark 0x57` router DNS packets, fix `wan_bogon_v6` (`fe80::/10` NDP/DHCPv6), and add IPv6 Edge Shield DNS/DoT/DoH/quarantine rules.

### Phase P1 — Pre-Production Security Blockers (Weeks 1–2)
5. **Harden Edge DNS, `ThreatMonitor`, & `member_exits` (`CORE-02`, `CORE-03`, `CORE-05`, `HOST-01`):**
   - Connect upstream Edge DNS sockets + randomize/verify 16-bit TXIDs + verify `QDCOUNT`/`QNAME`/`QTYPE`, fix `trie.rs` non-LDH fail-open + `ancount > 64` + `HTTPS`/`SVCB` inspection, cap `ThreatMonitor.clients` at 512 + drop unconfirmed UDP quarantine & `NatDownstream` port-445 IP blackholing, and include `member_exits` in `@exit_blocked_v4` connected-subnet protection.
6. **Close Trust, Path, Coordinator, & Mobile FFI Gaps (`CRYPTO-05`, `CORE-04`, `CORE-06`, `CORE-07`, `WEB-04`, `WEB-05`, `UPD-01`, `ENGINE-01`, `ENGINE-02`, `IOS-01`):**
   - Reconcile/rank-bound CRLs in `TrustState` (fixing `save`/`restore`), sanitise `DynPath::respond`/`finish_commit` candidates + fix `pin.until` wedge, harden SQLite backup `DBCONFIG_DEFENSIVE` + anchor/serial checks + `fchown`, batch/rate-limit `hopak-coord` `NodeRecord` writes, fix `hopak-web` login rate limiter + 7-day CRL background refresh, add `hopak-update` high-water mark + signed `issued_at`, walk IPv6 extension headers + drop fragments in `hopak-engine`, add `catch_unwind` to `ios/spoke-engine`, and encrypt `hpkadm1.` bundles + fix `AdminClient.swift` path encoding & TLS 1.3 floor.

### Phase P2 — Defense-in-Depth & Hardening (Weeks 3–4)
7. **Complete Residual Protocol, Resource, & Operational Hardening (`CRYPTO-06`..`CRYPTO-15`, `CORE-08`..`CORE-13`, `WEB-06`, `HOST-04`, `KERN-01`, `UPD-02`..`UPD-04`, `DEPLOY-03`, `CI-04`, `ENGINE-04`, `IOS-02`):**
   - Full-payload outer MAC + `GroCoalescer` checksum verification, `Bound.unions` cache cap, 360-day key-age succession checks, contested-roster fail-closed policy + gossip propagation, `BanOrigin::Manual` preservation, `flock` + CSPRNG staging paths in `hopak-update`, atomic `O_NOFOLLOW` `0600` secret writes across CLI helpers, out-of-band enrolment fingerprint input in Web/iOS UIs, pinned APT GPG fingerprint in `hopak-appliance`, and `bugreport.rs` URL/secret redaction enhancements.
