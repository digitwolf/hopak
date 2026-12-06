# 04 — Userspace Engine, Mobile FFI/iOS, Appliance Deployment, & CI Supply Chain

**Audited Subsystems:**
- **Ring 2 Userspace Engine:** `crates/hopak-engine`
- **Ring 3 Mobile FFI & iOS App:** `crates/hopak-ffi`, `ios/spoke-engine`, `ios/rust-probe`, `ios/Sources/Hopak/**`
- **Appliance & Tooling:** `deploy/ubuntu-appliance/**`, `.gitignore`, `tools/**`, `interim-star/**`
- **CI/CD & Release Supply Chain:** `.github/workflows/{release.yml,pages.yml}`, `deny.toml`

---

## 1. Subsystem Security Summary

The userspace data-plane, FFI boundary, and build manifests include notable strengths:
- **`hopak-ffi` passes Miri (`-Zmiri-tree-borrows -Zmiri-strict-provenance`) cleanly (9/9 steps):** Every `extern "C"` entrypoint in `crates/hopak-ffi` wraps execution in `std::panic::catch_unwind` (`ffi_boundary`), validates pointer alignment/nullability before slice construction, and keeps handle ownership behind opaque `Box::into_raw` / `Box::from_raw` types.
- **iOS Keychain data protection (`ios/Sources/Hopak/Model/AdminIdentity.swift`):** Stores admin mTLS identities with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (preventing iCloud backup export and locked-device extraction) and enforces SPKI SHA-256 pinning against the Hub Admin CA inside `URLSessionDelegate`.
- **Userspace inbound filter parity (`crates/hopak-engine/src/filter.rs`):** Enforces cryptokey source validation, reserved-port drops (`53`, `8765`, `8766`, `8767`), stateful flow table eviction caps, and compiled policy rules in pure `#![forbid(unsafe_code)]` Rust.

At the same time, **24 security findings (`3 Critical, 10 High, 8 Medium, 3 Low`)** were identified across the CI release pipeline, `.gitignore`/appliance firewall configuration, userspace IPv6/fragment packet filtering, standalone iOS Cargo dependency hygiene, and iOS admin client ergonomics.

---

## 2. Detailed Findings & Proposed Solutions

---

### A. CI/CD & Software Supply Chain (`.github/workflows/`, `tools/`)

#### [CI-01] CRITICAL — GitHub Actions Script Injection in Secret-Bearing Release Jobs (`HOPAK_RELEASE_MLDSA87_SEED` & `APT_GPG_PRIVATE_KEY`)

- **Severity:** Critical | **CWE:** CWE-78 (OS Command Injection in CI Workflow)
- **Locations:**
  - `.github/workflows/release.yml:47, 71, 227, 266, 296, 411`

##### Root Cause & Impact
`.github/workflows/release.yml` interpolates `${{ inputs.tag || github.ref_name }}` directly into `run:` shell scripts across `build-linux`, `sign-and-release`, and `publish-apt-repo`—jobs that hold the root post-quantum auto-updater signing key (`HOPAK_RELEASE_MLDSA87_SEED`) and APT repository signing key (`APT_GPG_PRIVATE_KEY`) in secrets. In GitHub Actions, `${{ ... }}` expressions are expanded as raw text *before* `bash` parses the script; any collaborator or compromised automation token able to trigger `workflow_dispatch` (or push a crafted ref) can execute arbitrary commands inside the runner environment and access the release signing secrets. Additionally, `sign-and-release` (`line 221`) invokes `actions/checkout` without `ref: ${{ needs.build-linux.outputs.tag }}`, checking out the default branch's `Cargo.toml` and scripts on `workflow_dispatch` runs instead of the tagged commit.

##### Proposed Solution
1. Never interpolate `${{ ... }}` directly inside `run:` blocks; bind untrusted values through `env:` (`TAG_RAW: ${{ inputs.tag || github.ref_name }}`) and validate strictly before any secret-bearing step:
   ```yaml
   env:
     TAG_RAW: ${{ inputs.tag || github.ref_name }}
   run: |
     if [[ ! "${TAG_RAW}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
       echo "::error::Invalid release tag format" >&2
       exit 1
     fi
   ```
2. Pass `ref: ${{ inputs.tag || github.ref_name }}` to every `actions/checkout` step, isolate `HOPAK_RELEASE_MLDSA87_SEED` and `APT_GPG_PRIVATE_KEY` behind a protected GitHub Environment (`release-signing`) with required human reviewers, and generate SLSA build provenance attestations.

---

#### [CI-02] HIGH — No Automated CI Workflow Running `gate.sh` on Pull Requests, `master`, or Release Builds

- **Severity:** High | **CWE:** CWE-693 (Protection Mechanism Failure — Unenforced Verification Gate)
- **Locations:**
  - `.github/workflows/` (only `release.yml` and `pages.yml` exist; no `ci.yml`)
  - `.github/workflows/release.yml:1-430` (builds & signs release artifacts without running tests, Clippy, `cargo-deny`, MSRV, or Miri)

##### Root Cause & Impact
Although `.claude/skills/rust-dev/scripts/gate.sh` defines an 11-step workspace gate, no GitHub Actions workflow executes it on PRs, pushes to `master`, or prior to signing releases in `release.yml`. Indeed, running `gate.sh --workspace --msrv --miri` during this review immediately surfaced both a broken Miri test in `hopak-host` (`edge_nflog.rs:321-348` missing `ProptestConfig { failure_persistence: None, .. }`) and `cargo-deny` advisories in `ios/spoke-engine` (`ENGINE-05`).

##### Proposed Solution
Add `.github/workflows/ci.yml` running `.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv --miri` (plus `cargo deny --config deny.toml --manifest-path ios/spoke-engine/Cargo.toml check`) on every `pull_request` and `push` to `master`, and make `sign-and-release` in `release.yml` depend (`needs: [verify, build-linux]`) on a passing `verify` job at the exact commit SHA. Also add `![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]` to `crates/hopak-host/src/edge_nflog.rs:321` so `gate.sh --miri` passes cleanly.

---

#### [CI-03] HIGH — Mutable Action Tags (`@v4`, `@stable`) Across Secret-Bearing Workflows & Unvalidated `relpath` Copy in `pages.yml`

- **Severity:** High | **CWE:** CWE-829 (Inclusion of Functionality from Untrusted Control Sphere) / CWE-22
- **Locations:**
  - `.github/workflows/release.yml:41, 49, 150, 221, 250, 290, 353, 399`
  - `.github/workflows/pages.yml:29, 34, 60, 74, 80, 86`

##### Root Cause & Impact
Both workflows reference third-party and official actions via mutable tags (`dtolnay/rust-toolchain@stable`, `softprops/action-gh-release@v2`, `actions/checkout@v4`) rather than immutable 40-character commit SHAs; a tag compromise (as in the March 2025 `tj-actions/changed-files` incident) inside `sign-and-release` exposes root signing secrets. In `pages.yml:60`, `pool-manifest.tsv` from the `apt-repo` orphan branch is parsed and copied into `_site/apt/${relpath}` without verifying `InRelease`'s GPG signature or constraining `relpath` against `..` path traversal.

##### Proposed Solution
Pin every `uses:` action in `.github/workflows/*.yml` to a full 40-char commit SHA (maintained via Dependabot), verify `_apt_meta/dists/stable/InRelease` with `gpgv` against the committed public APT keyring in `pages.yml`, and assert `[[ "${relpath}" =~ ^pool/main/h/hopak/[A-Za-z0-9._+-]+\.deb$ ]]` before copying.

---

#### [CI-04] MEDIUM — Tooling Hardening Gaps (`build-apt-repo.sh`, `namecom-ddns.py`, `dashboard.py`, `interim-star/*.sh`)

- **Severity:** Medium | **CWE:** CWE-20 / CWE-350 / CWE-94
- **Locations:**
  - `tools/build-apt-repo.sh:120, 186-238`
  - `tools/ddns/namecom-ddns.py:64-70, 117-127, 157, 226, 229`
  - `tools/dashboard.py:691-698, 749-762`, `tools/review_dashboard.py:192-246, 1150`
  - `interim-star/add-peer.sh:20`, `interim-star/setup-wg.sh:172`

##### Root Cause & Proposed Solution
1. **`interim-star` (`add-peer.sh:20`, `setup-wg.sh:172`) [High operational risk if run]:** `add-peer.sh` validates `$NAME` (`line 11`) cleanly, **but does not validate `$ENDPOINT` (`line 20`, `${2:-}`)** before interpolating `Endpoint = ${ENDPOINT}` into a generated `wg-quick` client config (newlines in `$ENDPOINT` can inject `PostUp = ...` directives executed as root by `wg-quick up`), and `setup-wg.sh:172` queries plain HTTP `curl -4 -s https://ifconfig.me` without response validation before embedding into configs. Validate `$ENDPOINT` against `^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}$` and validate public IP output strictly.
2. **`tools/dashboard.py --serve` (`lines 749-762`) & `review_dashboard.py`:** `dashboard.py --serve` binds `127.0.0.1:8787` without checking the HTTP `Host` header (exposing local mesh topology JSON via DNS rebinding from any browser tab), loads unpinned CDN scripts without Subresource Integrity (`SRI`), and renders `marked.parse(...)` into `innerHTML` without `DOMPurify`. Reject requests whose `Host` header is not `127.0.0.1:8787` / `localhost:8787` and vendor or SRI-pin JS assets.
3. **`tools/ddns/namecom-ddns.py` & `tools/build-apt-repo.sh`:** Validate `domain`/`host` labels and `int(records[0]["id"])` before URL path construction, disable HTTP redirects in `urllib.request` so Basic Auth credentials never follow redirects, open DDNS config with `O_RDONLY | O_NOFOLLOW` + `os.fstat`, and validate `--repo-url` / guard `rm -rf "${OUTPUT_DIR:?}"` in `build-apt-repo.sh`.

---

### B. Ubuntu Router Appliance (`deploy/ubuntu-appliance/`, `.gitignore`)

#### [DEPLOY-01] CRITICAL — Root `.gitignore` Wildcards (`*.conf`, `*.deb`, `*.iso`) Silently Exclude Appliance Firewalls, SSH/Sysctl Hardening, & Dockerfiles from Git

- **Severity:** Critical | **CWE:** CWE-540 / CWE-1188 (Security-Critical Configuration Omitted from Version Control)
- **Locations:**
  - `.gitignore:30` (`*.conf`), `.gitignore:63-64` (`*.deb`, `*.iso`)
  - `deploy/ubuntu-appliance/` (`Dockerfile.deb`, `Dockerfile.iso`, `lan/nftables.conf`, `lan/99-hopak-router.conf`, `lan/dnsmasq-hopak-lan.conf`, `hardening/90-hopak-hardening.conf`, `hardening/90-hopak-appliance.conf`)

##### Root Cause & Impact
`git check-ignore -v` confirms that root `.gitignore` patterns (`*.conf`, `*.deb`, `*.iso`, originally added to ignore `interim-star` WireGuard configs and build outputs) **silently match and exclude 7 core files under `deploy/ubuntu-appliance/`**, including the appliance's base `nftables.conf` WAN/LAN firewall, SSH `90-hopak-hardening.conf`, sysctl `90-hopak-appliance.conf`, and `Dockerfile.deb` / `Dockerfile.iso`. Any fresh clone or CI runner executing `build-iso.sh` fails or builds an ISO missing its firewall and SSH/kernel hardening configs, and local edits to these security baselines are invisible to `git status` and code review.

##### Proposed Solution
Scope `.gitignore` patterns narrowly (`/interim-star/*.conf`, `/target/`, `/*.deb`, `/*.iso`, `/deploy/ubuntu-appliance/out/`) or add explicit `!deploy/ubuntu-appliance/**` negations, and track all 7 appliance configuration/build files in Git.

---

#### [DEPLOY-02] CRITICAL — Docker `0.0.0.0:8096` `PREROUTING` DNAT & `policy accept` Forward Chain Expose LAN Media Services to Global IPv6 WAN Traffic

- **Severity:** Critical | **CWE:** CWE-284 (Improper Access Control — Firewall Bypass via Netfilter `PREROUTING` DNAT)
- **Locations:**
  - `deploy/ubuntu-appliance/lan/nftables.conf:49-65`
  - `deploy/ubuntu-appliance/media/docker-compose.yml:14-18`

##### Root Cause & Impact
`deploy/ubuntu-appliance/media/docker-compose.yml` publishes Jellyfin (`0.0.0.0:8096:8096`, `7359/udp`, `1900/udp` SSDP). On Linux, Docker's `DOCKER` NAT chain rewrites published container ports in `PREROUTING` (`dstnat`), routing packets through Netfilter's **`forward` hook** rather than `input`. Meanwhile, `deploy/ubuntu-appliance/lan/nftables.conf:49-65` sets `chain forward { type filter hook forward priority filter; policy accept; }` with an early `ct state established,related accept` and drops only unsolicited IPv4 (`iifname $WAN_IF meta nfproto ipv4 drop` or relies on NAT), **leaving forwarded IPv6 Global Unicast Traffic (`GUA`) open by default (`policy accept`)** and allowing `DOCKER-USER` / `forward` traffic from `WAN_IF` to reach container ports!

##### Proposed Solution
1. Bind LAN-only containers in `docker-compose.yml` explicitly to the LAN bridge IP (`192.168.50.1:8096:8096`) or use `DOCKER-USER` drop rules (`iifname $WAN_IF drop`).
2. Change `deploy/ubuntu-appliance/lan/nftables.conf` `chain forward` to **`policy drop;`**, explicitly permitting only `iifname $LAN_IF oifname $WAN_IF accept` and `ct state { established, related } accept` across both IPv4 and IPv6.

---

#### [DEPLOY-03] HIGH — Unpinned TOFU APT Keyring Bootstrap & Shell/`sed`/`source` Injection in Appliance Setup Scripts

- **Severity:** High | **CWE:** CWE-494 (Download of Code Without Integrity Check) / CWE-78
- **Locations:**
  - `deploy/ubuntu-appliance/files/hopak-appliance:30, 88-90, 176-226`
  - `deploy/ubuntu-appliance/autoinstall/render-autoinstall.py:54, 77`

##### Root Cause & Impact
1. **Unpinned TOFU GPG download (`hopak-appliance:176-226`):** `hopak-appliance setup-apt` downloads `hopak-archive-keyring.gpg` over HTTPS and installs it into `/usr/share/keyrings/hopak-archive-keyring.gpg` **without verifying its OpenPGP fingerprint** against a hardcoded constant, trusting GitHub Pages/CDN on first use for root `.deb` installation.
2. **Shell `source` & `sed` injection (`hopak-appliance:30, 88-90`, `render-autoinstall.py:54, 77`):** `hopak-appliance` executes `. /etc/hopak/appliance.env` as `root` (executing arbitrary shell syntax in values) and runs unescaped `sed -i "s|^KEY=.*|KEY=${val}|"` (`|` or `&` corrupts `appliance.env`), while `render-autoinstall.py` interpolates `--ssh-pubkey` and `--hostname` into Cloud-Init YAML via raw string replacement instead of structured YAML serialization.

##### Proposed Solution
Embed the expected 40-hex-character OpenPGP primary fingerprint in `hopak-appliance` (and ship `/usr/share/keyrings/hopak-archive-keyring.gpg` directly inside the appliance ISO), verify `gpg --with-colons --show-keys` before installing the keyring, parse `/etc/hopak/appliance.env` as strict `KEY=VALUE` lines without `source`, write updates via Python/awk atomic replacement instead of `sed`, and validate + JSON/YAML-escape all inputs in `render-autoinstall.py`.

---

### C. Userspace Engine (`hopak-engine`) & Mobile FFI / iOS (`hopak-ffi`, `ios/`)

#### [ENGINE-01] HIGH — IPv6 Extension-Header Outbound Infra-Port Filter Bypass & Non-Initial IPv4 Fragment Handling in `hopak-engine`

- **Severity:** High | **CWE:** CWE-436 / CWE-284 (Packet Filter Evasion via IPv6 Extension Headers & IPv4 Fragmentation)
- **Locations:**
  - `crates/hopak-engine/src/packet.rs:51-118` (`Packet::parse`)
  - `crates/hopak-engine/src/filter.rs:348-395` (`Filter::allow_outbound`, `allow_inbound`)

##### Root Cause & Impact
1. **IPv6 extension-header outbound bypass (`packet.rs:99-110`, `filter.rs:379-385`):** `Packet::parse` reads `next_header = bytes[6]` directly without walking IPv6 extension headers (`Hop-by-Hop 0`, `Destination Options 60`, `Fragment 44`). For inbound packets, unknown `proto` values fail closed; **however, `Filter::allow_outbound` (`filter.rs:379-385`) operates as a blacklist** blocking local unprivileged apps from reaching mesh infrastructure ports (`udp/8766` in-band gossip, `tcp/8765` control, `tcp/8767` sync) and exits with `true` for any non-TCP/UDP `proto`! An unprivileged process on a host using `hopak-engine` (or a compromised spoke container) can prepend an 8-byte IPv6 Destination Options header (`NextHeader = 60 -> TCP`), causing `Packet::parse` to report `Protocol::Other(60)` and **bypassing `allow_outbound`'s control/sync/in-band port protection completely**, while the receiving Linux node's kernel reassembles/parses past header `60` and delivers the packet to `hopak-coord` (`8765`) or `hopakd` (`8766`/`8767`)!
2. **IPv4 initial fragment (`MF=1, frag_offset=0`) port inspection & outbound source/gateway policy gap (`packet.rs:60-78`, `filter.rs:348-395`):** `Packet::parse` rejects `frag_offset != 0` (`line 64`), **but accepts initial fragments (`MF = 1, frag_offset = 0`, `bytes[6] & 0x20 != 0`)**—even though non-initial fragments will be dropped, or worse, tiny `8`-byte initial TCP fragments split TCP flags across fragments (`RFC 1858` / `RFC 3128`). Furthermore, `allow_outbound` neither enforces `src_ip == own_app_ip` (anti-spoofing on userspace TUN reads) nor enforces `GatewayToSpoke` policy rules when `hopak-engine` acts as a gateway.

##### Proposed Solution
1. Reject **all** fragmented packets (`(bytes[6] & 0x3F) != 0 || bytes[7] != 0` on IPv4—i.e., both `MF != 0` and `frag_offset != 0`—and IPv6 `Fragment` header `44`) in `Packet::parse`, since Hopak enforces `MTU 1280` + Path MTU / TCP MSS clamping inside the mesh.
2. Walk bounded IPv6 extension headers (`0`, `60`, up to `MAX_EXT_HEADERS = 4`) in `Packet::parse` and **drop unrecognized `Protocol::Other(_)` in both `allow_inbound` and `allow_outbound`** (allowing only `TCP`, `UDP`, `ICMP`, `ICMPv6`).
3. Enforce `pkt.src() == own_v4 || pkt.src() == own_v6` and `GatewayToSpoke` compiled rules inside `Filter::allow_outbound`.

---

#### [ENGINE-02] HIGH — Missing `std::panic::catch_unwind` Across `extern "C"` Entrypoints in `ios/spoke-engine` & `ios/rust-probe`

- **Severity:** High | **CWE:** CWE-248 (Uncaught Exception Crossing C FFI Boundary — Undefined Behavior in Rust)
- **Locations:**
  - `ios/spoke-engine/src/ffi.rs:75-315` (`hpk_spoke_start`, `hpk_spoke_push_inbound`, `hpk_spoke_pop_outbound`, `hpk_spoke_stop`, etc.)
  - `ios/rust-probe/src/lib.rs:14-42`

##### Root Cause & Impact
While `crates/hopak-ffi` wraps every `extern "C"` function in `ffi_boundary` (`catch_unwind`), **`ios/spoke-engine/src/ffi.rs` has zero `catch_unwind` guards** on any of its `extern "C"` functions! Although `ios/spoke-engine/Cargo.toml` sets `panic = "abort"` in `[profile.release]`, debug/test builds (`cargo test` / Xcode Debug configuration) compile with `panic = "unwind"`, where any panic inside `gotatun`, `quinn`, or `tokio` unwinding across a non-`-unwind` `extern "C"` ABI boundary is immediate **Rust Undefined Behavior** (and in Release aborts the entire iOS `PacketTunnelExtension` without returning an error code to Swift).

##### Proposed Solution
Wrap every `extern "C"` entrypoint in `ios/spoke-engine/src/ffi.rs` and `ios/rust-probe/src/lib.rs` in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ...))`, translating caught panics into a dedicated negative error status (`HPK_SPOKE_ERR_INTERNAL`) without unwinding across C ABI frames.

---

#### [ENGINE-03] HIGH — Standalone `ios/spoke-engine` Excluded from `cargo-deny` Gate: Unpatched `RUSTSEC-2026-0620`, Yanked Crate, Wildcard Deps, & Triple Crypto Stack

- **Severity:** High | **CWE:** CWE-1395 (Dependency on Vulnerable Third-Party Component)
- **Locations:**
  - `ios/spoke-engine/Cargo.toml:23-57`, `ios/spoke-engine/Cargo.lock`
  - `.claude/skills/rust-dev/scripts/gate.sh:118-136`

##### Root Cause & Impact
Because `ios/spoke-engine` declares an isolated `[workspace]` table (`Cargo.toml:90`), `gate.sh`'s root `cargo deny check` never inspects `ios/spoke-engine/Cargo.lock`! Running `cargo deny --config deny.toml --manifest-path ios/spoke-engine/Cargo.toml check` fails with:
1. **Security Advisory `RUSTSEC-2026-0620`** in `ios/spoke-engine/Cargo.lock` (unpatched transitive dependency version compared to the workspace root lockfile).
2. **Yanked crate `pin-project-lite 0.2.18`** locked in `ios/spoke-engine/Cargo.lock`.
3. **Three simultaneous cryptographic backends linked into the 50 MiB iOS `NEPacketTunnelProvider` extension** (`ring` via `gotatun`, `aws-lc-rs` via `hopak-quinn`, and RustCrypto `chacha20poly1305`/`ed25519-dalek`/`argon2` via `hopak-trust`), inflating binary footprint and attack surface inside a tight 50 MiB Jetsam limit.

##### Proposed Solution
Add `cargo deny --config "$ROOT/deny.toml" --manifest-path "$ROOT/ios/spoke-engine/Cargo.toml" check` directly to `.claude/skills/rust-dev/scripts/gate.sh`, update `ios/spoke-engine/Cargo.lock` to resolve `RUSTSEC-2026-0620` and yanked `pin-project-lite 0.2.18`, and pin workspace path dependencies with explicit versions.

---

#### [ENGINE-04] MEDIUM — Production `hopak-ffi` Accepts JSON `wall_time_s` & Deterministic `seed_hex` Overrides (`start_json`)

- **Severity:** Medium | **CWE:** CWE-489 (Active Debug/Test Code in Production Binary)
- **Locations:**
  - `crates/hopak-ffi/src/config.rs:42-65` (`StartConfig`: `wall_time_s`, `seed_hex`)
  - `crates/hopak-ffi/src/engine.rs:88-115`

##### Root Cause & Impact
`hopak-ffi`'s `StartConfig` JSON schema exposes `wall_time_s: Option<u64>` (which freezes or rewinds `TrustState` freshness, spoke `not_after` expiry, and `360`-day key-lifecycle enforcement!) and `seed_hex: Option<String>` (which replaces OS CSPRNG entropy in `PathManager` with deterministic PRNG output) in release builds rather than gating them behind `#[cfg(any(test, feature = "sim-hooks"))]`.

##### Proposed Solution
Gate `wall_time_s` and `seed_hex` overrides behind a non-default Cargo feature (`#[cfg(feature = "deterministic-test-hooks")]`, forbidden in `ios/build-ios.sh`), or reject non-`None` values in release builds.

---

#### [IOS-01] HIGH — iOS Admin Bundle (`hpkadm1.`) Private Key Pasteboard Exposure, URL Path-Segment Injection (`urlPathAllowed`), & Missing TLS 1.3 Floor

- **Severity:** High | **CWE:** CWE-200 (UIPasteboard / Universal Clipboard Secret Leak) / CWE-20 / CWE-326
- **Locations:**
  - `ios/Sources/Hopak/Views/AdminSubViews.swift:120-165, 346-355`
  - `ios/Sources/Hopak/Model/AdminClient.swift:88-125, 395, 519`
  - `ios/Sources/Hopak/Model/AdminIdentity.swift:45-110`

##### Root Cause & Impact
1. **`UIPasteboard.general` / Universal Clipboard exposure of unencrypted ECDSA P-256 admin private keys:** Portable `hpkadm1.<base64url>` bundles contain the **raw unencrypted PKCS#8 admin mTLS private key** (`AdminBundlePayload.key_pkcs8_b64`). Importing/copying via `UIPasteboard.general` syncs across nearby Apple devices via Universal Clipboard (`localOnly: false` by default), exposes the admin credential to foreground pasteboard reads, and never clears the clipboard after import.
2. **URL path-segment injection (`AdminClient.swift:395, 519`):** `addingPercentEncoding(withAllowedCharacters: .urlPathAllowed)` leaves `/` unencoded! Passing an ID or node name containing `/` (`../...`) traverses across REST API routes on `hopak-web`.
3. **Missing TLS 1.3 minimum protocol floor (`AdminClient.swift:88-125`) & rubber-stamped enrolment UI (`AdminSubViews.swift:346-355`):** `URLSessionConfiguration` does not set `tlsMinimumSupportedProtocolVersion = .TLSv13` (and `hopak-web/src/tls.rs:97` accepts TLS 1.2!), allowing downgrade to TLS 1.2; and `AdminSubViews.swift:346-355` auto-submits `red.fingerprint` fetched from the coordinator on a single "Approve" tap without requiring out-of-band fingerprint verification (`DESIGN.md` §3.4).

##### Proposed Solution
1. Encrypt `hpkadm1.` private keys under a short-lived one-time pairing PIN (`Argon2id` + `XChaCha20-Poly1305` or HPKE/PBES2), clear `UIPasteboard.general` immediately upon import (`UIPasteboard.general.setItems([], options: [.localOnly: true])`), and prefer camera QR scanning over clipboard import.
2. Define a strict `CharacterSet.urlPathSegmentAllowed` (`CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))`) in `AdminClient.swift` and validate IDs against `^[A-Za-z0-9._-]+$`.
3. Set `config.tlsMinimumSupportedProtocolVersion = .TLSv13` in `AdminClient.swift` (and `.with_protocol_versions(&[&rustls::version::TLS13])` in `crates/hopak-web/src/tls.rs:97`), and require the operator to enter/match at least the final 2 fingerprint words out-of-band before calling `/enrolments/{invite}/approve`.

---

#### [IOS-02] LOW — Residual Mobile & FFI Hardening Items (`spoke-engine` Key Material in Config Text, App Group File Permissions, & Header Generation)

- **Severity:** Low | **CWE:** CWE-226 / CWE-732
- **Locations:**
  - `ios/spoke-engine/src/config.rs:30-95`, `ios/Sources/Hopak/Tunnel/TunnelManager.swift`
  - `crates/hopak-ffi/cbindgen.toml`

##### Root Cause & Proposed Solution
1. `wg-quick` profile `String`s passed from Swift into `hpk_spoke_start` hold base64 `PrivateKey` / `PresharedKey` in non-zeroized Swift `String` / Rust `&str` buffers; accept `Zeroizing` byte buffers or wipe mutable C buffers immediately inside `hpk_spoke_start`.
2. Ensure files written inside the shared iOS App Group container (`status.json`, logs) carry `FileProtectionType.completeUntilFirstUserAuthentication` (never writing secret profiles into the shared App Group directory—keep tunnel profiles strictly in Keychain `protocolConfiguration.providerConfiguration` references).
3. Add a `cbindgen --verify` check in `gate.sh` so `hopak-ffi` C headers consumed by Swift cannot drift from `crates/hopak-ffi/src/lib.rs`.
