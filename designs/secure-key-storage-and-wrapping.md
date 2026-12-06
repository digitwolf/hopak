# Hopak Hardware-Bound Hybrid Key Storage & Sub-Hour Memory Protection (`hpkwrap` v2)

Date: 2026-12-06
Status: Proposed — Ready for Neon Swarm Implementation
Scope: Cross-platform non-exportable key wrapping at rest and in memory (`<= 1 hour` residence ceiling) across Linux (`hopakd`, `hopak`, `hopak-web`, `hopak-mcp`, `hopak-update`, `hopak-plugin-pkcs11`), Apple iOS & macOS (`Hopak`, `HopakTunnel`, `spoke-engine`, macOS `SystemExtension`), Android (`VpnService`), and Windows (`Service` + CNG), spanning Ring 0 (`hopak-proto`, `hopak-trust`), Ring 1 (`hopak-core`), Ring 2 (`hopak-arena`, `hopak-keystore`, `hopak-quinn`, `hopak-engine`), and Ring 3 (`hopak-ffi`, `hopak-web`, `hopak-mcp`, `hopak-sim`, `hopakd`, `hopak`, `hopak-plugin-pkcs11`, `ios/`).

> [!NOTE]
> All IP addresses, subnets, and hostnames in this specification use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), RFC 6598 (`100.80.7.0/24`), RFC 4193 (`fd5e:1c2b:3a49::/48`), and RFC 2606 (`hub.example.net`). No personal data, real hostnames, or device identifiers appear in this document.

---

## 0. Executive Summary & Non-Negotiable Requirements

Hopak currently protects secret material in Rust memory with `zeroize` (`ZeroizeOnDrop` + redacted `Debug` fingerprints) and protects `authority.key` and backups on disk with `hpkseal` v1 (`Argon2id` + `XChaCha20-Poly1305`). However, a ground-truth codebase audit reveals two structural security gaps across devices:

1. **Unwrapped, exportable keys on disk:** On Linux, `identity.key`, `mesh.key`, `next_mesh.key`, `gateway.key`, `quic.key`, `spokes/<id>.psk`, `ext-exits/<name>.key`, `ca.seed` (`quic-ca`), `admin-ca.key`, and SQLite `web.db` (`server_key_pkcs8`) are stored as **raw plaintext bytes/DER (`0600`)**. Even `authority.key` (`hpkseal` v1) is not bound to device hardware and can be copied off-device for offline guessing or used immediately if the passphrase is compromised. On iOS, `AdminIdentityStore` imports raw unencrypted `SecKey` payloads from `hpkadm1.` bundles, and `SecureEnclaveSeal` v1 uses classical-only `P-256` ECIES without post-quantum protection.
2. **Unwrapped long-lived (`> 1 hour`) keys in memory:** Daemons and mobile extensions currently hold `NodeKeys` (`identity`, `mesh`, `gateway`), `QuicIdentitySeed` + expanded `ML-DSA-87` PKCS#8 keys (`rustls`), spoke `Psk` maps, `Prepared` PSKs (up to 24h), `Enrolment` `InviteKeys` (up to 25h), `hopak-web` `server_key_pkcs8` + active `AuthorityVault` keys, `hopak-mcp` bearer tokens, `PeerStealthKeys`, QUIC 1-RTT traffic secrets, and `gotatun` `StaticSecret`s **unwrapped in process RAM indefinitely (days to months)**.

### Mandatory Security Requirements

| ID | Requirement | Architectural Enforcement |
|---|---|---|
| **REQ-1 (Disk)** | **All keys stored on disk MUST be wrapped and non-exportable from the device.** | Every secret persisted to disk or Keychain/SQLite is stored exclusively as a hardware-bound **`hpkwrap` v2 (`HPKWRAP\x02`)** envelope (or generated inside non-exportable silicon with `sensitiveDataOrigin` / `kSecAttrTokenIDSecureEnclave` / `NCRYPT_ALLOW_EXPORT_FLAG = 0`). Unwrapping requires an active cryptographic operation inside the physical device's non-exportable hardware security module; off-device copies are mathematically undecryptable. |
| **REQ-2 (Memory)** | **All keys in memory that are long-lived (`> 1 hour`) MUST be stored wrapped and non-exportable.** | Long-lived runtime structs (`Agent`, `MeshEngine`, `QuinnBackend`, `WebStore`, `AuthorityVault`, `SpokeEngine`, `HttpMcpState`) hold **zero unwrapped private keys**. Keys either execute directly inside hardware (`0 ms` RAM plaintext) or reside as `WrappedKey<K>` blobs unwrapped into `memfd_secret`/`mlock` `ZeroizeOnDrop` buffers for **`< 1 ms` per cryptographic operation**. Continuous transport session keys (QUIC 1-RTT, `PeerStealthKeys`, `gotatun` Noise state, burst hardware leases) enforce hard cryptographic rotation and zeroization every **`15–45 minutes` (`< 3,600 s`)**. |
| **REQ-3 (Crypto)** | **Use NIST `P-521`, `AES-256`, and Post-Quantum Cryptography (`ML-KEM-1024`, `ML-DSA-87`) per latest standards; never use weak wrapping keys.** | Primary wrapping suite (`Suite::Cnsa2HybridP521`) combines **Hardware Non-Exportable PRF/KEM** $\parallel$ **FIPS 203 `ML-KEM-1024`** $\parallel$ **SP 800-56A `ECDH P-521`** via a **NIST SP 800-227 IND-CCA2 injective tuple-framed `HKDF-SHA512` combiner** (`64 B` salt), wrapping keys with **SP 800-38F `AES-256-KWP`** inside **RFC 8452 `AES-256-GCM-SIV`** (nonce-misuse-resistant!). Weak algorithms (`AES-128` KEK, `RSA-2048`, `P-192`/`P-224`, `ML-KEM-512`, `SHA-1`, `3DES`) are **hard-banned at compile time**. `hopak-web` PKI upgrades from `ECDSA P-256` to **`ECDSA P-521 + SHA-512`**. |
| **REQ-4 (Hardware Exceptions)** | **If hardware lacks `P-521` or native PQC, use the strongest cryptography the hardware supports without weakening the outer hybrid envelope.** | Dynamic hardware capability probing selects the strongest hardware primitive (`ML-KEM-1024` $\to$ `P-521` $\to$ `P-384` $\to$ `P-256` + hardware `AES-256` / `HMAC-SHA512`), **always composed with software `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM-SIV`** whose private halves are themselves sealed inside the hardware root, plus `keystore.manifest` anti-downgrade pinning. |
| **REQ-5 (Zero Performance Loss)** | **Zero throughput, RTT, or handshake regression on hot paths: wherever a long-lived key participates in active communication, derive or sign a short-lived (`<= 45m < 1h`) unencrypted hot key in locked RAM off-thread.** | **Cold-Root / Hot-Short-Lived Delegate (`CR-HSL`, §4):** Hardware unwraps NEVER run on packet threads, `rustls::Signer::sign()`, or `Agent::step` (`2 ms` ticks). A background `KeystoreWorker` unwraps cold roots (`< 1 ms`) at `t = 30m` (make-before-break) to sign/derive genuine short-lived (`TTL <= 45m`) hot keys in a startup-locked `64 KiB` `MemProtectedArena`, preserving **100% of Spike S7's `2.84 Gbps` (`277.6 kpps`), `8 µs` p50 RTT, and `~1 ms` handshakes**. |
| **REQ-6 (Custom Key Storage & HSMs)** | **First-class support for custom key storage backends and enterprise/cloud/hardware HSM integrations without degrading security or hot-path speed.** | **Three-Tier Pluggable HSM Architecture (§3.5, §5.4):** (1) Safe Rust `CustomKeyProvider` trait + dual-custody `CompositeProvider<LocalHw, ExternalHsm>`, (2) Out-of-process sandboxed `hopak.keystore.plugin.v1` RPC over `AF_UNIX` (`SO_PEERCRED`) / `stdio` isolating C PKCS#11 `.so` drivers (`bin/hopak-plugin-pkcs11` for Luna, nShield, YubiHSM2, Nitrokey) & Cloud KMS/Vault/KMIP plugins, and (3) C ABI `CryptoTokenKit`/SmartCard callbacks — all paired with `CR-HSL` (`renew_at = 25m`, `hard_ttl = 45m`) so even `200 ms` network HSMs add **`0.00 ns` packet latency** and survive `20-minute` HSM failovers hitlessly. |

### Zero Unapproved External Dependencies

A critical advantage for Hopak's supply-chain and licence gate (`Cargo.toml`, `deny.toml`, `DESIGN.md` §12.3):
- **`aws-lc-rs = "1.18"` (already in `[workspace.dependencies]`, Ring 2+)** natively provides FIPS-grade `kem::ML_KEM_1024`, `pqdsa` / `signature::ML_DSA_87`, `agreement::ECDH_P521` (`P-384`, `P-256`), `signature::ECDSA_P521_SHA512_ASN1_SIGNING`, `cipher::AES_256` / `key_wrap::AES_256` (SP 800-38F), `aead::AES_256_GCM_SIV` (RFC 8452) & `AES_256_GCM` (SP 800-38D), `hkdf::HKDF_SHA512`, `hmac::HMAC_SHA512`, and `constant_time::verify_slices_are_equal` (`CRYPTO_memcmp`).
- **Linux TPM 2.0 (`/dev/tpmrm0`)** is driven by a **~650-line `#![forbid(unsafe_code)]` pure-Rust TCG TPM 2.0 binary command marshaler** inside `crates/hopak-keystore` (zero `tss-esapi` / `libtss2` C library linkage, zero `bindgen`, full `x86_64`/`aarch64` cross-compilation, fuzz-tested).
- **Apple iOS & macOS** use native system frameworks (`CryptoKit` + `Security.framework`) bridged over `hopak-ffi` C callbacks (zero third-party Swift packages).

---

## 1. Ground-Truth Key Inventory (`K1`–`K13`) & Threat Model

### 1.1 Complete Audit of Keys Across All Hopak Subsystems

Every Neon implementation agent MUST account for all 13 secret classes currently present or planned in the repository:

| ID | Key / Secret | Current Algorithm | Current Disk Storage | Current RAM Lifetime | Target Disk Storage (`REQ-1`) | Target Memory Model (`REQ-2`, `<= 1h`) |
|---|---|---|---|---|---|---|
| **K1** | **Authority Key** (`authority.key`: Rank-0 Offline / Rank-1 Working) | Ed25519 (32B seed); v2 adds dual `ML-DSA-87` | `/var/lib/hopak-admin/authority.key` (`hpkseal` v1 passphrase only — **exportable off-device**) | `hopak admin`: `< 1s`<br>`AuthorityVault` (`hopak-web`/`mcp`): 15m idle, **unbounded (`> 1h`) if active!** | **Rank-1:** `hpkseal` v2 (`Argon2id` + `AES-256`) nested inside device-bound `hpkwrap` v2 (TPM/SE + passphrase).<br>**Rank-0:** Dedicated hardware token (PKCS#11/SE) or air-gapped recovery kit. | **Class A:** `AuthorityVault` holds `WrappedKey<AuthoritySecretKey>`; unwraps per Roster sign (`< 1 ms` in `MemProtectedArena`); hard max session age **`45 min`** (`2,700 s`) even under continuous activity. |
| **K2** | **Node Identity Key** (`identity.key`) | Ed25519 (32B seed) | Linux: `/var/lib/hopak/identity.key` (**raw 32B plaintext!**)<br>iOS: Keychain / JSON hex | **Unwrapped 24/7** in `Agent.keys.identity` and `MeshEngine` | `hpkwrap` v2 (`HPKWRAP\x02`) bound to device TPM 2.0 / SE / StrongBox / CNG | **Class A:** Stored as `WrappedKey<IdentitySecretKey>`; unwrapped `< 1 ms` only when signing `NodeRecord` (7d), `FreshnessStmt` (1h), or `Hello` (on reconnect). |
| **K3** | **Mesh Tunnel Key** (`mesh.key`, `next_mesh.key`) | X25519 (32B scalar) | Linux: `/var/lib/hopak/{mesh,next_mesh}.key` (**raw 32B plaintext!**)<br>iOS: Keychain | **Unwrapped 24/7** in `Agent.keys.mesh`, `Agent.next_mesh_key`, `PeerMuxState`, `gotatun` | `hpkwrap` v2 (`KeyRole::MeshWg` / `KeyRole::NextMeshWg`) | **Cold Root + Hot Ephemeral (`CR-HSL`):**<br>• Kernel WG: unwrapped `< 1 ms` on `DeviceSync` diff only.<br>• `hopak-quinn`: steady-state uses `15m` TLS-exporter `AES-256-GCM-SIV` stealth keys (`0` static bytes in RAM!); cold Initial uses `60s` window.<br>• Userspace WG (`gotatun`): `45m` make-before-break signed ephemeral `SubkeyLease` (`renew_at = 30m`). |
| **K4** | **Gateway Key** (`gateway.key` on `hpk-gw0`) | X25519 (32B scalar) | Linux: `/var/lib/hopak/gateway.key` (**raw 32B plaintext!**) | **Unwrapped 24/7** in `Agent.keys.gateway` | `hpkwrap` v2 (`KeyRole::GatewayWg`) | **Class B:** Unwrapped `< 1 ms` off-reactor during `hpk-gw0` netlink `configure`, then wiped from `hopakd` RAM. |
| **K5** | **QUIC PQC Identity** (`quic.key` / `QuicIdentitySeed`) | 32B seed $\to$ `ML-DSA-87` (`PqdsaKeyPair`) | Linux: `/var/lib/hopak/quic.key` (**raw 32B plaintext!**)<br>iOS: Keychain | **Unwrapped 24/7** in `Agent.quic_seed`, `QuinnBackend`, and 4,896B `PrivateKeyDer` in `rustls` | Hardware-resident `SecureEnclave.MLDSA87` (Apple OS 26+ A19/M5+) or `hpkwrap` v2 (`KeyRole::QuicMlDsaSeed`) | **Cold Root + Hot Delegated Cert (`CR-HSL`):** `quic.key` unwraps `< 1 ms` off-reactor every `30m` to sign a **`45-min` ephemeral `ML-DSA-87` operational leaf cert** (`PqdsaKeyPair` in `MemProtectedArena`, `~110 µs` on-CPU sign, `0` reactor I/O!). |
| **K6** | **Spoke PSKs & Prepared PSKs** (`spokes/<id>.psk`, `Prepared`) | 32B symmetric PSK | Linux: `/var/lib/hopak/spokes/<id>.psk` (**raw 32B plaintext!**) | **Unwrapped 24/7** in `Agent.psks` and up to **24h** in `Agent.prepared` | `hpkwrap` v2 (`KeyRole::SpokePsk`, `node_id` bound in AAD) | **Class B:** `Agent.psks` and `Agent.prepared` hold `(PskCommit, WrappedKey<Psk>)`; unwrapped `< 1 ms` off-reactor only when emitting `PeerOp::Upsert`. |
| **K7** | **External Exit VPN Key** (`ext-exits/<name>.key` on `hpk-ext0`) | X25519 (32B) + optional 32B PSK | Linux: `/var/lib/hopak/ext-exits/<name>.key` (**plaintext!**) | `< 1s` in `bring_up_external_exit` (kernel `hpk-ext0` holds active state) | `hpkwrap` v2 (`KeyRole::ExternalExitWg`, profile name bound in AAD) | **Class B:** Already `< 1s` in userspace; decode inside `MemProtectedArena`. |
| **K8** | **Offline QUIC Owner CA** (`ca.seed` in `hopak admin quic-ca`) | 32B seed $\to$ `ML-DSA-87` Root CA | Operator path (`write_atomic_0600` **raw 32B plaintext!**) | `< 1s` in `hopak admin quic-ca` | Dual-wrapped: `hpkseal` v2 (`Argon2id` 2 GiB + `AES-256`) inside `hpkwrap` v2 (TPM/SE/PKCS#11) | **Class A:** `< 1s` CLI lifetime inside `MemProtectedArena`. |
| **K9** | **Web Admin CA & HTTPS Server Key** (`admin-ca.key`, `server_key_pkcs8`) | Currently `ECDSA P-256` PKCS#8 DER | `/var/lib/hopak-web/admin-ca.key` (**raw DER!**) & `web.db` `server_key_pkcs8` (**raw SQLite BLOB!**) | `server_key_pkcs8` **unwrapped 24/7** in `rustls::ServerConfig`; `AdminCa` loaded per cert op | Upgrade `AdminCa` to **`ECDSA P-521 + SHA-512`** inside TPM 2.0 / `hpkwrap` v2; **delete `server_key` from disk & `web.db` completely!** | **Cold CA + Hot Ephemeral Server Key (`CR-HSL`):** Background worker signs a **diskless `45-min` ephemeral `ECDSA P-521` server cert** at `t = 30m`; HTTPS handshakes run in `< 1 ms` with `0` TPM I/O! |
| **K10** | **MCP HTTP Bearer & Web Sessions** (`--http-token-file`, `SessionManager`) | 32B bearer token / session cookies | `--http-token-file` (**plaintext!**) | `HttpMcpState.bearer_token` **unwrapped 24/7**; sessions live up to `8h` | Wrap `--http-token-file` in `hpkwrap` v2 (`hopak mcp token init`); session cookies hashed | **Cold Secret + Hot Ephemeral MAC (`CR-HSL`):** Per-request auth checks `HMAC-SHA512(eph_pepper, token)` in `~180 ns` against precomputed `expected_mac`; `eph_pepper` rotates off-thread every `30m` (`TTL = 45m`). |
| **K11** | **iOS/macOS Spoke Profile & Admin mTLS** (`ProfileStore`, `AdminIdentityStore`) | Spoke: X25519 + PSK<br>Admin: `ECDSA P-256` | `ProfileStore`: `HPKSE1` (`P-256` ECIES, no PQC)<br>`AdminIdentity`: imported software `SecKey` | Spoke: unwrapped in `gotatun`/`QuinnBackend` `> 1h`<br>Admin: `SecKeyRef` | `ProfileStore`: `SecureEnclaveSeal` v2 (`SecureEnclave.MLKEM1024` or SE `P-256` + `ML-KEM-1024` + `P-521` + `AES-256`)<br>`AdminIdentity`: **On-device SE/Keychain CSR (`hpkadm2.`)** (`P-521` or SE `P-256` non-exportable!) | **Admin:** Non-exportable `SecKeyRef` (`0 ms` RAM).<br>**Spoke:** `QuinnBackend` (`45m` delegated leaf + `15m` QUIC rekey) or `gotatun` (`45m` signed `SubkeyLease` / `sleep` purge). |
| **K12** | **Enrolment `InviteKeys` & Backups** (`InviteSeed`, `hpkbkup`) | 32B seed $\to$ Ed25519 + X25519 | Join token never written to disk; backups use `hpkseal` v1 | `Enrolment` holds `InviteKeys` **unwrapped up to 25 hours** waiting for owner confirm! | Backups upgrade to `hpkseal` v2 (`Argon2id` + `HKDF-SHA512` + `AES-256-KWP/GCM-SIV`) + optional PQ/P-521 recovery pubkey | **Class B:** Wrap `InviteKeys` into `WrappedKey<InviteSeed>` immediately on `hopak join`; unwrap `< 1 ms` per enrolment reconnect attempt during the 25h window. |
| **K13** | **Release Manifest Signing Seed** (`ReleaseSigningSeed`) | 32B seed $\to$ `ML-DSA-87` | Armored plaintext (`hopak-mldsa87-seed-v1:`) | `< 1s` in `hopak update sign` | `hpkseal` v2 + `hpkwrap` v2 (or hardware PKCS#11 / Apple SE `MLDSA87` signer) | **Class A:** `< 1s` inside `MemProtectedArena`. |

### 1.2 Threat Model & Real-World Security Traps

| Trap ID | Threat / Engineering Trap | Naive Failure Mode | How This Architecture Solves It |
|---|---|---|---|
| **TRAP-1** | **Offline disk image, VM snapshot, or `cp /var/lib/hopak/*.key` exfiltration** | Root compromise or stolen SSD copies key files to an attacker's workstation and impersonates the node/gateway indefinitely. | Every disk file is an `hpkwrap` v2 ciphertext whose KEK requires `TPM2_ECDH_ZGen` + `TPM2_HMAC` (or SE/StrongBox/CNG) inside the original silicon (`fixedTPM \| fixedParent`). Off-device decryption is impossible. |
| **TRAP-2** | **Long-lived process memory disclosure** (heap corruption in C deps, `/proc/<pid>/mem`, cold-boot RAM remanence, forgotten VM memory dump) | Keys loaded at boot sit in ordinary heap allocations for 90+ days. | **Zero unwrapped long-lived keys in heap.** All long-lived secrets live as `WrappedKey<K>` ciphertexts; `< 1 ms` unwraps occur inside `MemProtectedArena` (`memfd_secret` unmapped from kernel direct map + `mlock` + `MADV_DONTDUMP` + `ZeroizeOnDrop`), and active transport keys rotate `< 45 min`. |
| **TRAP-3** | **In-memory software KEK illusion** ("keys in RAM are AES-wrapped, with the AES KEK sitting in a `static OnceLock<[u8; 32]>` for 30 days") | Attacker dumping process RAM reads both the wrapped key and the static software KEK right beside it — **violating `REQ-2` ("nonexportable")**! | **Forbidden.** In `DirectHardware` mode (default), *no software KEK exists in RAM at all* — every unwrap invokes the non-exportable hardware module. Even in `BoundedHardwareLease` burst mode, the lease key lives in `memfd_secret` pages and **hard-expires + wipes in `15 min` (`< 1h`)**, requiring fresh hardware authorization. |
| **TRAP-4** | **Hardware lacks `P-521` or `ML-KEM-1024`** (e.g., Apple SE A12–A18 only supports `P-256`; Android StrongBox only supports `P-256` + `AES-256`; older TPM 2.0 only supports `P-384`/`P-256`) | Developer either drops PQC/`P-521` completely (violating `REQ-3`) OR moves everything to pure software (violating `REQ-1`/`REQ-2` non-exportability!). | **Layered Hardware-Rooted Hybrid Combiner (§2.2):** Hardware contributes its strongest non-exportable asymmetric + symmetric secret ($K_{\text{HW}}$), which wraps a device-local non-exportable **`ML-KEM-1024` + `ECDH P-521`** keypair, and *all three* ($\text{Tuple}_3(K_{\text{HW}}, K_{\text{PQ}}, Z_{\text{P521}})$) feed `HKDF-SHA512` $\to$ `AES-256-KWP` + `AES-256-GCM-SIV`! |
| **TRAP-5** | **Discrete SPI/LPC TPM 2.0 physical bus sniffing** (~$50 logic analyzer on router motherboard pins) | Plaintext `TPM2_Unseal` or unencrypted `TPM2_ECDH_ZGen` transmits the recovered secret in cleartext across the motherboard SPI bus! | `Tpm2Provider` establishes a **salted, parameter-encrypted HMAC session** (`TPM2_StartAuthSession` with `TPM2_SE_HMAC`, `AES-256-CFB` symmetric parameter encryption, salted to the TPM's `Storage Primary Key`!). All sensitive inputs/outputs on the SPI bus are encrypted end-to-end between `hopak-keystore` and the TPM die. |
| **TRAP-6** | **Linux `systemd` sandbox blocks `/dev/tpmrm0` & `memfd_secret`** (`bin/hopakd/systemd/hopakd.service`) | `hopakd.service` sets `PrivateDevices=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE` (dropping `CAP_DAC_OVERRIDE`!), and `SystemCallFilter=@system-service`. On distros where `/dev/tpmrm0` is `tss:tss 0660`, `uid 0` without `CAP_DAC_OVERRIDE` gets `EACCES`! | Explicitly configure `BindPaths=-/dev/tpmrm0`, `DeviceAllow=/dev/tpmrm0 rw`, `SupplementaryGroups=hopak-coord tss`, and `SystemCallFilter=@system-service memfd_secret` in systemd units (§3.2.4), with graceful `mlock` fallback if `secretmem` is kernel-disabled. |
| **TRAP-7** | **Cross-role key-file swapping attack** (`mv gateway.key mesh.key`) | Attacker with disk write swaps two valid hardware-wrapped files to trick `hopakd` into using the static gateway key on `hpk0` orspoke A's PSK for spoke B. | `hpkwrap` v2 binds `KeyRole`, `mesh_id` (if anchored), `node_id` (for `SpokePsk`), and profile label into **both** the `HKDF-SHA512` transcript and `AES-256-GCM-SIV` AAD. Swapping two files fails authentication deterministically. |
| **TRAP-8** | **Silent hardware-to-software downgrade** | Attacker masks `/dev/tpmrm0` or alters config to force software fallback. | `keystore.manifest` records the initialized `HwSecurityTier` authenticated by the hardware HMAC/signature; `hopakd` refuses to downgrade an initialized hardware store (`KeystoreError::HardwareDowngradeRefused`). |
| **TRAP-9** | **Hot-path stalls from synchronous hardware unwraps or `mmap`/`mlock` syscalls** (`hopakd` runs a single `new_current_thread` Tokio reactor at `277.6 kpps` / `8 µs` RTT!) | Calling `/dev/tpmrm0` (`15–45 ms` SPI latency) or Secure Enclave IPC (`2–4 ms`) inside `rustls::Signer::sign()` or `PeerMuxSocket` freezes the single Tokio thread, dropping `~8,300` packets per handshake and spiking p99 RTT `3,000×`; per-op `mmap`/`munmap` causes TLB shootdowns. | **Strict Cold-Root / Hot-Short-Lived Delegate split (§4):** Cold wrapped keys NEVER touch the reactor or packet threads; a background `KeystoreWorker` pre-mints `45-min` short-lived keys at `t = 30m` inside a startup-allocated `64 KiB` `MemProtectedArena` (`0` runtime `mmap` syscalls, `0.00 ns` packet overhead). |
| **TRAP-10** | **"Security-theater" static buffer copying** (re-unwrapping the *exact same* static `X25519` or `ML-DSA` bytes into a new struct every 45m while keeping the same secret value live continuously) | The identical unencrypted static secret stays continuously present in RAM across hours, violating the spirit of `REQ-2`. | Every hot-path key in RAM is a **genuinely distinct, cryptographically independent short-lived key (`TTL <= 45m`)** either derived via ephemeral `ML-KEM-1024` / `X25519` ratchets or freshly generated from CSPRNG and **signed** by the cold hardware-wrapped long-lived key! |
| **TRAP-11** | **In-process `dlopen` of vendor C/C++ PKCS#11 `.so` HSM modules inside `hopakd`** (`libCryptoki2_64.so`, `libykcs11.so`, etc.) | Closed-source PKCS#11 modules link system `libcrypto.so` (colliding with `aws-lc-sys` symbols and segfaulting!), spawn rogue threads, violate `hopakd.service`'s `SystemCallFilter` / `RestrictAddressFamilies`, or abort the root daemon on HSM fault. | **Out-of-Process Sandboxed Plugin Isolation (§3.5.2):** Vendor PKCS#11 `.so` libraries and cloud KMS SDKs run inside an isolated, unprivileged helper process (`hopak-plugin-pkcs11` or custom plugin) over a bounded `AF_UNIX` (`SO_PEERCRED`) / `stdio` RPC socket — zero C `.so` code ever enters `hopakd`! |
| **TRAP-12** | **Network HSM / Cloud KMS latency (`10–250 ms`) & transient HSM cluster failovers** | Synchronous HSM calls stall tunnels, or a 3-minute network HSM failover drops active VPN traffic. | **`CR-HSL` + `20-Minute` Make-Before-Break Renewal Buffer (§3.5.4):** Custom HSMs run exclusively on `KeystoreWorker`, starting renewal at **`t = 25 min`** with exponential retry (`5s..60s`) before the `45-min` (`< 1h`) hard expiry — absorbing up to `20 minutes` of HSM outage with `0` dropped packets while still hard-expiring within `< 1h` on revocation! |

---

## 2. Cryptographic Research & `hpkwrap` v2 / `hpkseal` v2 Specification

### 2.1 Approved Cryptographic Suite & Hard Algorithm Ban List

Aligned with **NIST FIPS 203** (`ML-KEM`), **NIST FIPS 204** (`ML-DSA`), **NIST SP 800-227** (*Recommendations for Key-Encapsulation Mechanisms*), **NIST SP 800-56A Rev. 3** / **SP 800-56C Rev. 2**, **NIST SP 800-38F** (`AES-KWP`), **RFC 8452** (`AES-GCM-SIV`), **NIST SP 800-38D** (`TLS_AES_256_GCM_SHA384`), and **NSA CNSA 2.0** (NIST Security Category 5):

| Function | Primary Choice (`Suite::Cnsa2HybridP521`) | Hardware-Constrained Fallback Ladder (`REQ-4`) | **Hard-Banned Weak Primitives (`REQ-3`)** |
|---|---|---|---|
| **Post-Quantum KEM** | **`ML-KEM-1024`** (`ek`: 1,568 B, `ct`: 1,568 B, `ss`: 32 B; >256-bit PQ security) | Hardware `SecureEnclave.MLKEM1024` / PKCS#11 `CKM_ML_KEM` $\to$ Hardware `ML-KEM-768` *plus* outer `ML-KEM-1024` $\to$ Hardware-sealed `aws-lc-rs` `ML-KEM-1024` | `ML-KEM-512` (Category 1), Round-3 unstandardized Kyber, plain classical-only wrapping |
| **Classical Asymmetric KEM / ECDH** | **NIST `P-521` (`secp521r1`)** (`pk`: 133 B uncompressed SEC1, `Z`: 66 B; ~260-bit classical security) | Hardware `P-521` $\to$ Hardware `P-384` *plus* outer `P-521` $\to$ Hardware `P-256` (Apple SE / StrongBox) *plus* outer `P-521` $\to$ Hardware `RSA-4096-OAEP-SHA512` *plus* outer `P-521` | `P-192`, `P-224`, `RSA-1024`/`RSA-2048`/`RSA-3072`, PKCS#1 v1.5 encryption, static-static ECDH without ephemeral randomness |
| **Symmetric Key Wrapping (KEK)** | **`AES-256-KWP`** (SP 800-38F / RFC 5649) **nested inside `AES-256-GCM-SIV`** (RFC 8452 nonce-misuse-resistant AEAD, 96-bit nonce, 128-bit POLYVAL-AES tag) | **None (`AES-256` mandatory everywhere).** If a legacy TPM 2.0 rev 1.16 parent uses `AES-128-CFB` internally, mix 512-bit `TPM2_HMAC(SHA-512)` (`sensitiveDataOrigin`) so KEK entropy stays $\ge 256$ bits. | `AES-128` as KEK, `AES-192`, `3DES`, `AES-ECB`, `AES-CBC` without MAC, brittle `AES-GCM` with wall-clock/counter nonces on disk |
| **Combiner & KDF** | **`HKDF-SHA512`** (RFC 5869 / SP 800-56C Rev. 2, `64-byte` CSPRNG salt, `64-byte` PRK) + injective **`SHA-512`** tuple transcript | `HKDF-SHA384` (`48-byte` salt; minimum CNSA 2.0 floor if hardware KDF fixed to SHA-384) | `SHA-1`, `MD5`, unframed concatenation (`K_a \|\| K_b` with variable lengths), or $\text{KDF}(K_1 \parallel K_2)$ without `ek`/`ct`/`AAD` binding |
| **Passphrase KDF (`hpkseal` v2)** | **`Argon2id` v0x13** (`32-byte` salt, header bound in `ad`; `2 GiB, 1 pass, 4 lanes` on >=4 GiB hosts; floor `256 MiB, 3 passes, 4 lanes`) | `64 MiB, 3 passes, 4 lanes` ONLY inside memory-capped embedded environments | `PBKDF2` (< 600k iters), `bcrypt`, fast hashes, `Argon2` defaults (`19 MiB`), `< 16 B` salt |
| **Certificates & Signatures** | **`ML-DSA-87`** (`hopak-quinn`, `hopak-update`) & **`ECDSA P-521 + SHA-512`** (`hopak-web` PKI, iOS `AdminIdentity` v2) | Hardware `ECDSA P-384` $\to$ Hardware `ECDSA P-256` (when iOS/Android hardware enclave signs directly inside SE/StrongBox) | `RSA-2048`, `ECDSA P-256` in software when `P-521` is available, `SHA-1` |

### 2.2 NIST SP 800-227 Hardware-Bound Hybrid KEM Combiner

Naive hybrid constructions such as $K = \text{HKDF}(K_{\text{PQ}} \parallel Z_{\text{EC}})$ fail **IND-CCA2** security if either component KEM has malleable ciphertexts or public-key re-binding properties (NIST SP 800-227 §5; Giacon–Heuer–Poettering; X-Wing). In Hopak, every device initializes a **Device Wrapping Identity (`DWI`)** anchored in its hardware security module:

1. **Hardware Root Secret Contribution ($K_{\text{HW}}$, 32–64 bytes):**
   - **TPM 2.0 (Linux / Windows):** Tuple-framed combination of two non-exportable hardware operations inside the TPM over per-envelope fresh inputs:
     $$K_{\text{HW}} = \text{Tuple}_2\!\Big(Z_{\text{TPM-ECDH}},\; \text{TPM2\_HMAC}_{K_{\text{TPM-HMAC}}}(\text{"hopak/v2/tpm-prf\0"} \parallel \text{salt}_{64} \parallel \text{role\_aad})\Big)$$
     where $Z_{\text{TPM-ECDH}} = \text{TPM2\_ECDH\_ZGen}(sk_{\text{TPM}}, epk_{\text{HW}})$ uses the strongest TPM-supported curve (`P-521` $\to$ `P-384` $\to$ `P-256`), and $K_{\text{TPM-HMAC}}$ is a 64-byte `sensitiveDataOrigin | fixedTPM | fixedParent` `HMAC-SHA512` key inside the TPM.
   - **Apple Secure Enclave (iOS / macOS):**
     - *Tier 1 (OS 26+ w/ `SecureEnclave.MLKEM1024`):* $K_{\text{HW}} = \text{SE\_MLKEM1024\_Decap}(sk_{\text{SE-PQ}}, ct_{\text{SE-PQ}}) \parallel \text{SE\_ECDH\_P256}(sk_{\text{SE-EC}}, epk_{\text{SE-EC}})$.
     - *Tier 2 (SE `P-256` + Keychain Hardware-UID `AES-256`):* $K_{\text{HW}} = \text{SE\_ECDH\_P256}(sk_{\text{SE-EC}}, epk_{\text{SE-EC}}) \parallel S_{\text{KC-UID}}$, where $S_{\text{KC-UID}}$ is a 64-byte CSPRNG secret stored in `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` Keychain (encrypted by the SEP's fused silicon `AES-256` UID key) and itself ECIES-wrapped under a second SE `P-256` tag.
   - **Android (StrongBox + TEE Dual Hardware Root):**
     $$K_{\text{HW}} = \text{StrongBox\_AES256\_GCM\_Unwrap}(ct_{\text{SB}}) \parallel \text{StrongBox\_ECDH\_P256}(epk_{\text{SB}}) \parallel \text{TEE\_ECDH\_P521}(epk_{\text{TEE}})$$
     Compromising an Android key requires defeating **both** the discrete StrongBox Secure Element **and** the main SoC's TrustZone TEE!
   - **Windows CNG (`MS_PLATFORM_CRYPTO_PROVIDER`):**
     $$K_{\text{HW}} = \text{NCryptSecretAgreement}_{\text{P521/TPM}}(h_{\text{PCP-ECC}}, epk_{\text{HW}}) \parallel \text{NCryptDecrypt}_{\text{PCP}}(h_{\text{PCP-KEM/SYM}}, ct_{\text{HW}})$$

2. **Device-Bound Outer Hybrid KEM (`ML-KEM-1024` + `ECDH P-521`):**
   - Alongside the hardware handle(s), `keystore.manifest` holds a device-generated **`ML-KEM-1024`** keypair $(ek_{\text{PQ}}, dk_{\text{PQ}})$ (verifying $\text{SHA3-256}(ek_{\text{PQ}}) = dk_{\text{PQ}}[3104..3136]$, `CA-05`) and **`ECDH P-521`** keypair $(pk_{\text{P521}}, sk_{\text{P521}})$ whose private keys $(dk_{\text{PQ}}, sk_{\text{P521}})$ are **wrapped solely under $K_{\text{HW}}$ (`AES-256-KWP` + `AES-256-GCM-SIV`)** and never exist unwrapped outside `< 1 ms` `MemProtectedArena` operations (when hardware already runs native `SecureEnclave.MLKEM1024` and hardware `P-521`, the redundant software copy is omitted).
   - Wrapping any Hopak key `M` encapsulates fresh randomness against **all three layers**:
     - $(ct_{\text{PQ}}, K_{\text{PQ}}) \leftarrow \text{ML-KEM-1024.Encaps}(ek_{\text{PQ}})$ (`1,568 B` ciphertext, `32 B` secret)
     - $(epk_{\text{P521}}, Z_{\text{P521}}) \leftarrow \text{ECDH-P521.Encaps}(pk_{\text{P521}})$ (`133 B` SEC1 uncompressed point, `66 B` big-endian `I2OSP` secret, `CA-04`)
     - $(ct_{\text{HW}}, K_{\text{HW}}) \leftarrow \text{HW.Encaps}(\text{salt}_{64}, \text{role\_aad})$

3. **Injective Tuple-Framed `HKDF-SHA512` Derivation & Dual `AES-256-KWP` + `AES-256-GCM-SIV` Seal:**
   Let $\text{Tuple}_k(X_1, \dots, X_k) = \text{u8}(k) \parallel \text{u16\_be}(|X_1|) \parallel X_1 \parallel \dots \parallel \text{u16\_be}(|X_k|) \parallel X_k$ denote the strictly injective, prefix-free tuple encoding (NIST SP 800-227 §5.2; for `CompositeProvider`, $K_{\text{HW}}$ is itself encoded as $\text{Tuple}_2(K_{\text{Local}}, K_{\text{HSM}})$ so variable-length hardware shares can never collide across boundaries):
   $$
   \text{Transcript}_{64} = \text{SHA-512}\Big(
     \text{"hopak/v2/hpkwrap-transcript\0"} \parallel
     \text{Tuple}_6(
       \text{header\_fixed}_{0..124},\;
       ek_{\text{PQ}},\;
       ct_{\text{PQ}},\;
       pk_{\text{P521}},\;
       epk_{\text{P521}},\;
       ct_{\text{HW}}
     )
   \Big)
   $$
   $$
   \text{IKM} = \text{Tuple}_3(K_{\text{HW}},\; K_{\text{PQ}},\; Z_{\text{P521}})
   $$
   $$
   \text{PRK}_{64} = \text{HKDF-Extract}_{\text{SHA-512}}(\text{salt}_{64},\; \text{IKM})
   $$
   $$
   K_{\text{kwp}} = \text{HKDF-Expand}_{\text{SHA-512}}(\text{PRK}_{64},\; \text{"hopak/v2/aes256-kwp\0"} \parallel \text{Transcript}_{64},\; 32)
   $$
   $$
   K_{\text{siv}} = \text{HKDF-Expand}_{\text{SHA-512}}(\text{PRK}_{64},\; \text{"hopak/v2/aes256-gcmsiv\0"} \parallel \text{Transcript}_{64},\; 32)
   $$
   $$
   W = \text{AES-256-KWP}_{K_{\text{kwp}}}(M)
   $$
   $$
   (C, \text{Tag}_{16}) = \text{AES-256-GCM-SIV}_{K_{\text{siv}}}(\text{nonce}_{12},\; \text{AAD} = \text{full\_envelope\_header},\; \text{Plaintext} = W)
   $$

   **Why `AES-256-KWP` Nested Inside `AES-256-GCM-SIV` (`RFC 8452`)?**
   - **Total Nonce-Misuse Immunity (`CA-01`):** Plain `AES-256-GCM` catastrophically leaks its GHASH authentication subkey $H$ ("Forbidden Attack") and plaintext XOR if a VM snapshot rollback, container fork, or degraded early-boot RNG ever repeats a `(key, nonce)` pair. Replacing outer `AES-256-GCM` with **`AES-256-GCM-SIV`** (`aws_lc_rs::aead::AES_256_GCM_SIV`, hardware AES-NI + `PCLMULQDQ` / ARMv8 `PMULL`) + fresh 64-byte `salt_64` + 12-byte `nonce_12` means **even a 100% catastrophic RNG failure leaks zero key material, zero authentication key, and zero XOR of plaintexts**!
   - **Cleanse-Safe `#![forbid(unsafe_code)]` `AES-256-KWP` Inner Wide-Block Layer (`CA-02`, `RE-03`):** `AES-256-KWP` (NIST SP 800-38F / RFC 5649) provides a 6-round nonce-free wide-block cipher with a 64-bit integrity check (`A65959A6 || mlen_be32`). Crucially, `hopak-keystore` implements RFC 5649 in 100% safe Rust over `aws_lc_rs::cipher::{EncryptingKey, DecryptingKey, UnboundCipherKey, AES_256}` (`ecb` mode, whose `SymmetricCipherKey::Drop` explicitly `.zeroize()`s both `enc_key` and `dec_key` `AES_KEY` round schedules and whose `Buffer::Drop` zeroizes `key_bytes`) inside `MemProtectedArena` — avoiding `aws_lc_rs::key_wrap::KeyEncryptionKey`, which in `aws-lc-rs 1.18.2` leaves 240-byte `MaybeUninit<AES_KEY>` round keys unzeroized on the stack!

```mermaid
flowchart LR
    subgraph Encap["3-Source Non-Exportable Hybrid Encapsulation"]
        HW["Hardware Root (TPM 2.0 / Apple SE / StrongBox+TEE / CNG)<br/>P-521->P-384->P-256 + 256/512-bit HW Symmetric"] --> KHW["K_HW (32..128 B)"]
        PQ["FIPS 203 ML-KEM-1024<br/>(ek < 3329 checked)"] --> KPQ["K_PQ (32 B)"]
        EC["NIST ECDH P-521<br/>(133B SEC1, 66B I2OSP Z)"] --> ZEC["Z_P521 (66 B)"]
    end

    KHW --> COMB["NIST SP 800-227 Injective Combiner<br/>HKDF-SHA512(salt_64, Tuple3(IKM), Transcript_64)"]
    KPQ --> COMB
    ZEC --> COMB
    CTX["SHA-512 Tuple6 Transcript<br/>(Header, ek_PQ, ct_PQ, pk_521, epk_521, ct_HW)"] --> COMB

    COMB --> KKWP["K_kwp (256-bit, Arena)"]
    COMB --> KSIV["K_siv (256-bit, Arena)"]

    KEY["Plaintext Key M<br/>(in MemProtectedArena)"] --> KWP["NIST SP 800-38F<br/>Cleanse-Safe AES-256-KWP"]
    KKWP --> KWP
    KWP --> SIV["RFC 8452<br/>AES-256-GCM-SIV (AAD = Header)"]
    KSIV --> SIV
    SIV --> ENV["hpkwrap v2 Envelope<br/>(Disk or WrappedKey<K> in RAM)"]
```

### 2.3 Binary Format of `hpkwrap` v2 (`HPKWRAP\x02`)

All multi-byte integers are big-endian. Bounds are validated *before* any allocation (`MAX_HPKWRAP_BYTES = 16_384` bytes; typical envelope is `~1,952` bytes with `ML-KEM-1024` + `P-521` + `64 B` salt + TPM token).

| Offset | Bytes | Field | Validation / Purpose |
|---|---|---|---|
| `0` | `7` | `magic` | Exact ASCII `"HPKWRAP"` |
| `7` | `1` | `version` | `0x02` (`VERSION = 2`; unknown versions rejected before KDF) |
| `8` | `1` | `suite_id` | `0x01` = `Cnsa2HybridP521` (`ML-KEM-1024` + `P-521` + `HKDF-SHA512` + `AES-256-KWP` + `AES-256-GCM-SIV`) |
| `9` | `1` | `hw_provider` | `0x01`=`Tpm2`, `0x02`=`AppleSecureEnclavePq`, `0x03`=`AppleSecureEnclaveEcc`, `0x04`=`AndroidStrongBoxTee`, `0x05`=`WindowsCngPcp`, `0x06`=`Pkcs11Hsm`, `0x07`=`CustomPlugin`, `0x08`=`CompositeLocalAndHsm`, `0xFE`=`SoftwareDegraded`, `0xFF`=`SimDeterministic` (rejected in release unless `cfg(test)`/`hopak-sim`) |
| `10` | `1` | `hw_curve` | `0x01`=`P521`, `0x02`=`P384`, `0x03`=`P256`, `0x04`=`MlKem1024Native`, `0x05`=`Rsa4096OaepSha512`, `0x00`=`None` |
| `11` | `1` | `key_role` | `1`=`Authority`, `2`=`Identity`, `3`=`MeshWg`, `4`=`NextMeshWg`, `5`=`GatewayWg`, `6`=`QuicMlDsaSeed`, `7`=`SpokePsk`, `8`=`ExternalExitWg`, `9`=`QuicOwnerCa`, `10`=`WebAdminCa`, `11`=`WebServerTls`, `12`=`McpBearer`, `13`=`InviteSeed`, `14`=`ReleaseMlDsaSeed`, `15`=`IosSpokeProfile`, `16`=`MemEphemeralWrap` |
| `12` | `2` | `flags` | Bit `0`: `PASS_SEALED_INNER` (`M` is `HPKSEAL\x02`); Bit `1`: `PCR_BOUND`; Bit `2`: `MEM_ONLY_EPHEMERAL` (refused on disk!); Bit `3`: `HSM_RESIDENT_HANDLE`; Bits `4..15`: must be `0` (reject unknown flags) |
| `14` | `2` | `node_id` | Bound `NodeId` (`0` when unbound / global) |
| `16` | `16` | `mesh_id` | Bound `MeshId` (`[0; 16]` prior to mesh anchor) |
| `32` | `8` | `created_at` | Unix timestamp (seconds) |
| `40` | `4` | `max_mem_ttl_s` | Maximum allowed unwrapped/lease lifetime in RAM; **hard parser rejection if `> 3_600`** (`REQ-2`)! |
| `44` | `16` | `hw_key_id` | First 16 bytes of `SHA-256` of the device's hardware root public identity (`keystore.manifest`) |
| `60` | `64` | `hkdf_salt` | Fresh CSPRNG **512-bit (`64 B`)** salt matching `HKDF-SHA512` digest length (SP 800-56C Rev. 2 §4.1, `CA-03`) |
| `124` | `12` | `siv_nonce` | Fresh CSPRNG **96-bit (`12 B`)** `AES-256-GCM-SIV` nonce (`CA-01`) |
| `136` | `2` | `context_label_len` | `0..=128` (e.g., `provider_uri` or external exit profile name) |
| `138` | `2` | `pq_ct_len` | Exact `1568` for `ML-KEM-1024` (`0` only when `HSM_RESIDENT_HANDLE`) |
| `140` | `2` | `ec_epk_len` | Exact `133` for `P-521` canonical uncompressed SEC1 point (`0x04 \|\| X[66] \|\| Y[66]`) |
| `142` | `2` | `hw_ct_len` | `0..=2048` (hardware-specific token: TPM ephemeral point + HMAC context, SE ECIES header, or StrongBox blob) |
| `144` | `4` | `ciphertext_len` | Byte length of `AES-256-KWP` output `C` (`16..=8_192`, must be a multiple of `8`) |
| `148..H` | var | `var_header` | `context_label` $\parallel$ `ct_PQ` (`1568 B`) $\parallel$ `epk_P521` (`133 B`) $\parallel$ `ct_HW` |
| `H..H+8` | `8` | `header_check` | `SHA-256("hopak/v2/wrap-hdr\0" \|\| bytes[0..H])[..8]` (fast corruption check before hardware/KEM ops) |
| `H+8..` | `n` | `ciphertext` | `AES-256-GCM-SIV` ciphertext of `AES-256-KWP(M)` with `AAD = bytes[0..H+8]` |
| `end-16` | `16` | `siv_tag` | 128-bit `AES-256-GCM-SIV` authentication tag (verified in constant time before KWP unwrap!) |

### 2.4 Upgraded `hpkseal` v2 (`HPKSEAL\x02`) for Passphrase & Recovery Capsules

`crates/hopak-trust/src/seal.rs` retains read support for `hpkseal` v1 (`VERSION = 1`) for backward-compatible migration, while **all new writes emit `VERSION = 2`**:
1. **Passphrase KDF (`CA-10`):** `Argon2id` v0x13 with a **256-bit (`32 B`) CSPRNG salt** (doubled from v1's `16 B` for post-quantum multi-target resistance) and the `HPKSEAL\x02` header passed into **`Argon2id`'s associated-data (`ad`) parameter** (RFC 9106 §3.2) (`RFC9106_FIRST`: `2 GiB, 1 pass, 4 lanes` when available RAM $\ge 4$ GiB; new default floor `256 MiB, 3 passes, 4 lanes`; read floor `64 MiB, 3 passes, 4 lanes`), outputting `64 bytes` $\to$ `HKDF-SHA512`.
2. **Optional Hybrid Recovery Public Key Encapsulation:** When sealing a disaster-recovery backup (`hopak admin backup create --recovery-pubkey <FILE>`), `HPKSEAL\x02` mixes `ML-KEM-1024` + `ECDH P-521` shared secrets encapsulated to the owner's offline recovery public key via the same injective `Tuple_3(argon2_out_64, K_PQ, Z_P521)` combiner!
3. **Nonce-Misuse-Resistant Cipher (`CA-01`, `CA-02`):** Replaces `XChaCha20-Poly1305` with **`AES-256-KWP` nested inside `AES-256-GCM-SIV`** (`12 B` CSPRNG nonce, full header bound as `AAD`).
   - *Ring-0 Note:* Because `hopak-trust` is Ring 0 (`#![forbid(unsafe_code)]`, no `aws-lc-rs`), `hopak-proto` owns the pure `HPKSEAL\x02` framing codec, while `hopak-keystore` (Ring 2, linking `aws-lc-rs` + `argon2`) executes `seal_v2` / `open_v2`!

### 2.5 Cryptographic Best-Practices Audit & Mandatory Primitive Rules (`CA-01`–`CA-14`)

Every Neon implementation agent MUST enforce all 14 cryptographic invariants below; violating any row is a security gate failure:

| Rule ID | Primitive / Area | Subtle Pitfall Audited | Mandatory Implementation Rule |
|---|---|---|---|
| **`CA-01`** | **AEAD IV / Nonce Safety (`hpkwrap` v2 & `hpkseal` v2)** | Plain `AES-256-GCM` leaks GHASH key $H$ ("Forbidden Attack") if a VM snapshot rollback, container fork, or degraded boot RNG ever repeats `(K, IV)`. | Use **`AES-256-GCM-SIV` (`RFC 8452`)** + unique per-envelope `HKDF-SHA512` `K_siv` (`64 B` random salt) + `12 B` CSPRNG `siv_nonce`. Even 100% RNG failure leaks zero key or authentication material. |
| **`CA-02`** | **Stack & Heap Key-Schedule Remanence (`AES-256-KWP`)** | `aws_lc_rs::key_wrap::KeyEncryptionKey` (`1.18.2`) copies `K_kwp` into `Box<[u8]>` on the global heap and leaves 240-byte `MaybeUninit<AES_KEY>` round keys unzeroized on the stack (`key_wrap.rs:330, 375`). | Implement the 45-line RFC 5649 `AES-256-KWP` loop in 100% safe Rust over `aws_lc_rs::cipher::{EncryptingKey, DecryptingKey, UnboundCipherKey, AES_256}` (`ecb` mode, whose `SymmetricCipherKey::Drop` zeroizes `AES_KEY` round schedules, `cipher/key.rs:57-74`) inside `MemProtectedArena` + `#[inline(never)]` `zeroize` stack scrub on `KeystoreWorker`; cross-verify against NIST CAVP `KWP_AE_256` vectors. |
| **`CA-03`** | **KDF Tuple Canonicalization & Salt Sizing (`HKDF-SHA512`)** | Concatenating variable-length shares (`K_Local \|\| K_HSM`) without length prefixes allows boundary-shift collisions; `32 B` salt under-utilizes `HMAC-SHA512`. | Frame all multi-input KDF & Transcript inputs with injective `Tuple_k` (`u8 count \|\| u16_be(len) \|\| bytes`, NIST SP 800-227 §5.2), use `\0`-terminated domain labels, and use a **64-byte (`512-bit`) salt** for `HKDF-SHA512` (SP 800-56C Rev. 2 §4.1). |
| **`CA-04`** | **`ECDH P-521` Point & Shared-Secret Encoding** | ~50% of `P-521` shared secrets have leading `0x00` byte (`521 bits = 66 B`); stripping leading zeros breaks interop, and accepting both compressed (`67 B`) & uncompressed (`133 B`) points creates transcript malleability. | Require **canonical uncompressed SEC1 (`133 B`, `0x04 \|\| X[66] \|\| Y[66]`)** only (`X, Y < 2^{521}-1`, on-curve, $\neq \mathcal{O}$; cofactor $h=1$), serialize `Z_P521` as **fixed `66-byte` big-endian `I2OSP`** across all providers, and reject `[0u8; 66]` in constant time. |
| **`CA-05`** | **FIPS 203 `ML-KEM-1024` Modulus & `aws-lc-rs` `dk` Quirks** | (1) Unchecked `ek` coefficients $\ge 3329$ violate FIPS 203 §7.2; (2) `ML-KEM.Decaps` implicitly returns pseudorandom $K_{\text{bar}}$ on bad `ct` (must never branch!); (3) `aws_lc_rs::kem::DecapsulationKey::new` cannot re-derive `EncapsulationKey`. | Validate `ek` via `EncapsulationKey::new(&ML_KEM_1024, ek)` (enforces `< 3329`), persist `ek_pq` (`1568 B`) in `keystore.manifest` and verify `SHA3-256(ek_pq) == dk_pq[3104..3136]` (FIPS 203 §7.3), and let `AES-256-GCM-SIV` catch implicit-rejection `K_bar` in constant time. |
| **`CA-06`** | **TPM 2.0 `AES-256-CFB` Session IVs & Rogue-TPM MITM** | Static `nonceCaller` or decrypting TPM responses before checking `responseAuth` enables SPI bus chosen-ciphertext attacks; unverified Primary Key allows physical rogue-TPM substitution. | Generate fresh `32 B` CSPRNG `nonceCaller` per TPM command, **verify `responseAuth` HMAC in constant time BEFORE `AES-256-CFB` parameter decryption** (Encrypt-then-MAC), and pin the Storage Primary Key `TPM2B_NAME` in `keystore.manifest`. |
| **`CA-07`** | **QUIC 1-RTT & `AES-256-GCM-SIV` Wear-Out +Exporter Symmetry** | (1) TLS 1.3 `export_keying_material` outputs identical bytes on both peers (using one label for `tx` on both ends causes key+nonce reflection/collision!); (2) RFC 8452 caps one key at $2^{32}$ packets. | Bind ordered public keys (`local_wg_pub < peer_wg_pub` $\to$ `"a2b"` vs `"b2a"`), derive **4 independent 256-bit keys** per carrier (`udp_mac`, `udp_mask`, `tcp_mac`, `tcp_mask`), and trigger rekey at **`min(15 min, 2^28 packets)`** (`16×` safety margin below $2^{32}$) with fresh `EpochSeq`. |
| **`CA-08`** | **`ECDSA P-521 + SHA-512` Nonce Hedging & Minimal DER** | Biased ECDSA nonce $k$ leaks private key in ~200 signatures; TPM 2.0 returns fixed-width `(r, s)` rather than minimal ASN.1 DER `INTEGER`s. | Use AWS-LC's constant-time FIPS 186-5 **hedged** `ECDSA_P521_SHA512_ASN1_SIGNING` in software; for TPM `TPM2_Sign`, reject `r == 0 \|\| s == 0 \|\| r >= n \|\| s >= n` and canonicalize `(r, s)` to strict minimal positive X.690 §8.3 DER `INTEGER`s. |
| **`CA-09`** | **FIPS 204 `ML-DSA-87` Hedging, Domain Prefixes, & Chain Depth** | Reusing raw signing across object types enables cross-protocol replay; an unconstrained delegated TLS leaf could sign a sub-delegated leaf. | Use FIPS 204 **hedged** signing (`32 B` internal randomness), prepend unique versioned `\0`-terminated domain prefixes on all non-X.509 objects, and stamp `BasicConstraints: CA=FALSE` (critical) + `id-hopak-quic-delegated-leaf` EKU (`depth == 1` enforced in `HopakVerifier`). |
| **`CA-10`** | **`Argon2id` Parameter Binding (`HPKSEAL\x02`)** | Unbound KDF cost fields or short salts weaken offline passphrase resistance. | Enforce `32-byte` CSPRNG salt, `lanes == 4`, `memory_kib >= 262_144` (write floor), and pass header bytes into `Argon2id` `ad` + `HKDF` `info` + `AES-256-GCM-SIV` `AAD`. |
| **`CA-11`** | **Compiler-Proof Constant-Time Comparisons (`LLVM LTO`)** | Hand-written Rust loops (`for b { acc \|= b }; acc == 0`) are optimized by LLVM `-O3` / fat-LTO into early-exit branching instructions (`stealth.rs:266`)! | **Ban hand-rolled byte-comparison loops on secret/tag data.** Always call `aws_lc_rs::constant_time::verify_slices_are_equal` (opaque C `CRYPTO_memcmp` barrier) for AEAD tags, HMACs, bearer MACs, TPM `responseAuth`, and all-zero DH secret checks! |
| **`CA-12`** | **Fail-Closed CSPRNG & VM-Fork Safety** | Falling back to an atomic counter (`FALLBACK_EPOCH`) or timestamp on RNG error destroys cryptographic unpredictability. | Any `getrandom` / `aws_lc_rs::rand::fill` failure during key, salt, nonce, or session generation MUST **fail closed (`Err(KeystoreError::RngFailure)`)** — never substitute counters or clocks! Rely on AWS-LC's `RDRAND`/`RNDR` + OS `getrandom` + `MADV_WIPEONFORK` reseeding. |
| **`CA-13`** | **`SubkeyLease` Anti-Replay & Clock-Skew Bounds** | Replaying an older `45m` `SubkeyLease` within its validity window could roll a peer back to a retired ephemeral WireGuard key. | Bind `mesh_id`, `node_id`, strictly monotonic `lease_seq`, `issued_at`, and `not_after` (`not_after - issued_at <= 2700s`, `issued_at <= now + 120s`); reject any `lease_seq <= held_seq`. |
| **`CA-14`** | **`hpkadm2.` CSR Proof-of-Possession & Single-Use Burn** | Submitting an un-signed public key in a CSR allows Unknown Key-Share attacks; reusable pairing tokens allow replay. | Require a valid self-signature (PoP) by the device's non-exportable key over `"hopak/v2/admin-csr-pop\0" \|\| enrollment_id \|\| ca_fp \|\| spki_der`, derive `mac_key` via `HKDF-SHA512(one_time_secret_32)`, and atomically burn `enrollment_id` on first use. |

---

## 3. Hardware Security Architecture & Fallback Matrix Across All Devices

### 3.1 Cross-Platform Capability & Fallback Matrix (`REQ-4`)

At initialization, `hopak-keystore` probes the local platform's hardware security module and selects the **highest available row** for that OS. Once initialized, the chosen row is pinned in `keystore.manifest`.

| Platform | Tier | Hardware Anchor | Hardware Asymmetric | Hardware Symmetric / PRF | Outer Hybrid Layer | Non-Exportability Guarantee |
|---|---|---|---|---|---|---|
| **Linux (Appliance / Bare Metal / VM w/ vTPM)** | **L1 (Preferred)** | TPM 2.0 (`/dev/tpmrm0`) | `TPM2_ECC_NIST_P521` (`ECDH_ZGen` + `ECDSA` for Web PKI) | `AES-256-CFB` Storage Parent + 512-bit `TPM2_HMAC(SHA-512)` + encrypted bus session | Hardware-sealed `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM` | `fixedTPM \| fixedParent \| sensitiveDataOrigin` inside TPM silicon |
| **Linux (Consumer fTPM: Intel PTT / AMD fTPM)** | **L2 (Auto Fallback)** | TPM 2.0 (`/dev/tpmrm0`) when chip omits `P-521` | `TPM2_ECC_NIST_P384` $\to$ `TPM2_ECC_NIST_P256` (`ECDH_ZGen`) | `AES-256-CFB` (or `AES-128-CFB` parent augmented by 512-bit `TPM2_HMAC(SHA-512)`) | Hardware-sealed `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM` | `fixedTPM \| fixedParent \| sensitiveDataOrigin` inside CPU fTPM |
| **Linux (Enterprise / Hardware Token)** | **L3 (Opt-in)** | PKCS#11 v3.2 HSM / YubiKey / SmartCard | `CKM_ML_KEM` (`ML-KEM-1024`) + `CKM_ECDH1_DERIVE` (`P-521` $\to$ `P-384` $\to$ `P-256`) | `CKM_AES_KEY_WRAP_KWP` (`256-bit`) / `CKM_SHA512_HMAC` | Full `Suite::Cnsa2HybridP521` | `CKA_SENSITIVE = true`, `CKA_EXTRACTABLE = false` |
| **Linux (Container / Headless VPS without vTPM)** | **L4 (Degraded Exception)** | Kernel Keyring (`KEY_SPEC_PROCESS_KEYRING`) + `systemd-creds` / `/etc/machine-id` salt | Software `aws-lc-rs` `ECDH P-521` | Software `AES-256-KWP/GCM` | `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM` | Blocked when `hw_policy = "require"`; emits `DegradedKeystore` warning in `status`/`doctor` |
| **Apple iOS 26+ & macOS 26+ (A19 / M5+ SEP)** | **A1 (Preferred)** | Secure Enclave Processor (SEP) + Keychain | Native **`SecureEnclave.MLKEM1024`** + **`SecureEnclave.MLDSA87`** + SE `P-256` | Silicon-fused Keychain `AES-256` UID key | + Enclave-sealed `ECDH P-521` + `AES-256-KWP/GCM` | SEP hardware isolation + `ThisDeviceOnly` Keychain |
| **Apple iOS 17–25 & macOS 14–15 (A12–A18 / M1–M4 SEP)** | **A2 (Auto Fallback)** | Secure Enclave Processor (SEP) + Keychain | Hardware SE **`P-256`** (`kSecAttrTokenIDSecureEnclave`, only curve in A12–A18 SEP) | Silicon-fused Keychain `AES-256` UID key (128-bit quantum security) + 64B PQ salt | + SE-sealed `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM` | SEP hardware isolation + `ThisDeviceOnly` Keychain |
| **Android 12+ (Devices w/ StrongBox SE + TEE)** | **G1 (Preferred)** | **Dual:** StrongBox KeyMint SE **+** SoC TrustZone TEE | StrongBox `ECDH P-256` **+** TEE `ECDH P-521` (`-> P-384 -> P-256`) | StrongBox `AES-256-GCM` (`PURPOSE_ENCRYPT \| DECRYPT`) + `HmacSHA512` | + Dual-HW-sealed `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM` | Non-exportable StrongBox SE **AND** TrustZone TEE required simultaneously |
| **Android 10+ (TEE-only devices)** | **G2 (Auto Fallback)** | KeyMint / Keymaster TEE | TEE `ECDH P-521` $\to$ `P-384` $\to$ `P-256` | TEE `AES-256-GCM` + `HmacSHA512` | + TEE-sealed `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM` | TrustZone hardware-bound Keystore (`exportable = false`) |
| **Windows 11 / Server 2025** | **W1 (Preferred)** | CNG `MS_PLATFORM_CRYPTO_PROVIDER` (TPM 2.0 / Pluton) + VBS | `NCRYPT_ECDH_P521_ALGORITHM` (`-> P384 -> P256`) + `NCRYPT_MLKEM1024` (Win11 25H2+) | TPM 2.0 SRK `AES-256` + VBS LSA isolation (`NCRYPT_USE_VIRTUAL_ISOLATION_FLAG`) | + PCP-sealed `ML-KEM-1024` + `ECDH P-521` + `AES-256-KWP/GCM` | `NCRYPT_ALLOW_EXPORT_FLAG` omitted (`0`); isolated inside TPM 2.0 & Hyper-V VTL1 |

### 3.2 Linux Detailed Design (`Tpm2Provider` over `/dev/tpmrm0`)

#### 3.2.1 Why Direct Pure-Rust `/dev/tpmrm0` Beats `tss-esapi`
Linux `4.12+` exposes the in-kernel TPM 2.0 Resource Manager at `/dev/tpmrm0`. Unlike `/dev/tpm0`, `/dev/tpmrm0` virtualizes transient object handles, flushes sessions automatically on `close(fd)`, and prevents multi-process handle exhaustion. Implementing the 8 required TCG TPM 2.0 Part 3 commands directly in `crates/hopak-keystore/src/tpm2/` (`#![forbid(unsafe_code)]`, synchronous I/O run on `tokio::task::spawn_blocking`):
- Adds **zero** C dependencies (`libtss2-esys` not needed) and **zero** `Cargo.toml` crates.
- Guarantees bounded decoding (`MAX_TPM_FRAME = 4_096` bytes) tested by a dedicated `cargo-fuzz` target (`fuzz_targets/tpm2_resp.rs`).

#### 3.2.2 TPM 2.0 Key Hierarchy & Bus Encryption
1. **Capability Discovery (`TPM2_GetCapability`):**
   - Query `TPM_CAP_ECC_CURVES` (`0x00000008`) and select highest supported curve: `TPM_ECC_NIST_P521` (`0x0005`) $\to$ `TPM_ECC_NIST_P384` (`0x0004`) $\to$ `TPM_ECC_NIST_P256` (`0x0003`).
   - Query `TPM_CAP_ALGS` (`0x00000000`) to verify `TPM_ALG_SHA512` (`0x000D` $\to$ `SHA384` `0x000C`) and `TPM_ALG_AES` key sizes (`256` $\to$ `128` fallback for parent symmetric parameter only).
2. **Storage Primary Key (`SPK` in `TPM_RH_OWNER` `0x40000001`):**
   - Created deterministically via `TPM2_CreatePrimary` with template: `type = TPM_ALG_ECC` (`best_curve`), `nameAlg = SHA-512/384`, `objectAttributes = fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | restricted | decrypt` (`0x00030072`), `symmetric = AES-256-CFB` (if supported, else `AES-128-CFB`), `kdf = TPM_ALG_NULL`.
3. **Encrypted Bus Session (`TPM2_StartAuthSession`, `CA-06`):**
   - Every subsequent command (`Create`, `Load`, `ECDH_ZGen`, `HMAC`, `Sign`) runs under a **salted HMAC session** (`tpmKey = spk_handle` whose `TPM2B_NAME` is verified against `keystore.manifest` to defeat rogue SPI TPM substitution, `sessionType = TPM_SE_HMAC`, `symmetric = AES-256-CFB`, `authHash = SHA-512/384`, fresh `32 B` CSPRNG `nonceCaller` on every command) with session flags `continueSession | decrypt | encrypt` (`0x61`).
   - **Encrypt-then-MAC Verification Order:** `Tpm2Provider` MUST verify `responseAuth` (`HMAC`) via `verify_slices_are_equal` *before* running `AES-256-CFB` response decryption, preventing chosen-ciphertext attacks on the SPI/I2C bus (`TRAP-5`, `CA-06`).
4. **Two Non-Exportable Child Keys Persisted in `<state_dir>/keystore/`:**
   - `tpm-ecdh.{pub,priv}`: `TPM2_Create` (`type = TPM_ALG_ECC`, `curve = best_curve`, `scheme = TPM_ALG_ECDH`, `fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | decrypt`). Used via `TPM2_ECDH_ZGen`.
   - `tpm-hmac.{pub,priv}`: `TPM2_Create` (`type = TPM_ALG_KEYEDHASH`, `scheme = TPM_ALG_HMAC(SHA-512)`, `fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | sign`). Generates a 512-bit hardware secret inside the TPM TRNG that **never leaves the TPM**; evaluated via `TPM2_HMAC` to provide 256-bit post-quantum hardware binding even if `best_curve` is broken by a CRQC!
   - Optional PCR Binding (`pcr_policy = [0, 7]` opt-in in `agent.toml`): Binds unwrap authorization to Secure Boot firmware (`PCR 0`) and Secure Boot DB/PK policy (`PCR 7`), keeping `DESIGN.md` §10.2's unattended-reboot trade-off explicit and operator-controlled.
5. **Hardware-Resident `ECDSA P-521` Keys for `hopak-web` (`AdminCa` & `server_key`):**
   - When `TPM_ECC_NIST_P521` is supported, `hopak-web` creates `web-ca-tpm.{pub,priv}` and `web-tls-tpm.{pub,priv}` (`scheme = TPM_ALG_ECDSA(SHA-512)`, `fixedTPM | fixedParent | sensitiveDataOrigin | sign`) so the Hub Admin CA and HTTPS server private keys **never exist in CPU RAM even during signing** (`TPM2_Sign`)! When the chip supports only `P-384`/`P-256`, `hopak-web` either uses a `P-521` key wrapped in `hpkwrap` v2 (`< 1 ms` unwrap in `WrappedEcdsaSigningKey`) or hardware-resident `P-384` per `web_pki_policy`.

#### 3.2.3 Systemd Hardening Updates (`TRAP-6`)
Update `bin/hopakd/systemd/hopakd.service` and `crates/hopak-web/systemd/hopak-web.service`:
```ini
# In bin/hopakd/systemd/hopakd.service:
SupplementaryGroups=hopak-coord tss
BindPaths=-/dev/net/tun -/dev/tpmrm0
DeviceAllow=/dev/net/tun rw
DeviceAllow=/dev/tpmrm0 rw
LimitMEMLOCK=8M
SystemCallFilter=@system-service memfd_secret
```
*(In `hopak-web.service`, add `SupplementaryGroups=hopak-admin tss`, `PrivateDevices=yes`, `BindPaths=-/dev/tpmrm0`, `DeviceAllow=/dev/tpmrm0 rw`, `LimitMEMLOCK=8M`.)*

### 3.3 Apple iOS & macOS Detailed Design (`SecureEnclaveSeal` v2 + CSR Admin Enrollment)

1. **Upgrading `ios/Sources/HopakTunnel/SecureEnclaveSeal.swift` (`HPKSE1` $\to$ `HPKWRAP\x02`):**
   - Probe `#available(iOS 26.0, macOS 26.0, *)` and `CryptoKit.SecureEnclave.MLKEM1024.isAvailable`:
     - **If available (A19 / M5+ SEP):** Generate a permanent non-exportable `SecureEnclave.MLKEM1024.PrivateKey` (persisted opaque `dataRepresentation` in Keychain `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) **plus** a permanent non-exportable SE `P-256` `SecKey` (`kSecAttrTokenIDSecureEnclave`), and pass `Tuple_2(K_SE_MLKEM1024, Z_SE_P256)` as `K_HW` into `hopak-ffi`'s `hpkwrap` v2 combiner alongside `ECDH P-521` + `AES-256-KWP/GCM-SIV`!
     - **Fallback (iOS 17–25 or A12–A18 / M1–M4 SEP):** Generate a non-exportable SE `P-256` `SecKey` (`kSecAttrTokenIDSecureEnclave`) **plus** a 64-byte CSPRNG `se_pq_salt` sealed in `ThisDeviceOnly` Keychain (hardware-UID `AES-256` protected), passing `Tuple_2(Z_SE_P256, se_pq_salt)` as `K_HW` into `hopak-ffi`'s `ML-KEM-1024 + ECDH P-521 + AES-256-KWP/GCM-SIV` combiner!
   - For M4 mesh member QUIC mTLS (`quic.key`), when `SecureEnclave.MLDSA87.isAvailable` is true, generate the node's `ML-DSA-87` signing key directly inside the Secure Enclave (`0 ms` RAM exposure) and register an FFI `sign_mldsa87` callback!
2. **Eliminating Exportable Admin Private Keys on iOS/macOS (`AdminIdentityStore` v2 / `hpkadm2.`):**
   - Today (`IOS-01`), `hopak web cert issue` mints a raw P-256 private key on the hub and exports it in `hpkadm1.<base64url>` over QR/pasteboard.
   - **New `hpkadm2.` Enrollment Flow (Zero Key Export):**
     1. Hub mints a one-time, short-lived (`15 min`) enrollment token `hpkadm2.<base64url>` containing `{hub_url, enrollment_id, one_time_secret_32, ca_der, ca_spki_sha256}` — **zero private key material**!
     2. iOS/macOS scans `hpkadm2.`, generates a **non-exportable keypair locally on the device** (either `kSecAttrTokenIDSecureEnclave` `P-256` hardware key for hardware-enclave isolation, OR Keychain non-exportable `P-521` when `requireP521` is configured — Apple `URLSession` natively supports both SE `P-256` `SecIdentity` and Keychain `P-521` `SecIdentity`!), signs a Proof-of-Possession (`PoP`) CSR over `"hopak/v2/admin-csr-pop\0" || enrollment_id || ca_fp || spki_der` (`CA-14`), and posts `POST /api/v1/admin/certs/enroll` authenticated with `HMAC-SHA512(HKDF-SHA512(one_time_secret_32, "hopak/v2/enroll-mac"), csr_der)` over TLS 1.3 pinned to `ca_spki_sha256` (atomically burning `enrollment_id` on first use).
     3. Hub `AdminCa` (`ECDSA P-521 + SHA-512`) signs and returns only the public `client_cert_der`. The private key **is born on the iPhone/Mac and never leaves it**!

### 3.4 Android & Windows Designs (Phase 2A Ready)

- **Android (`AndroidKeyMintProvider`):**
  - Query `PackageManager.FEATURE_STRONGBOX_KEYSTORE`. When true, create two hardware-backed keys in Android Keystore (`setIsStrongBoxBacked(true)` for `AES-256-GCM` + `ECDH P-256`, and `setIsStrongBoxBacked(false)` in TrustZone TEE for **`ECDH P-521`** via `ECGenParameterSpec("secp521r1")` with `KeyProperties.PURPOSE_AGREE_KEY`). Both hardware outputs combine with `aws-lc-rs` `ML-KEM-1024` + `ECDH P-521` via JNI into `hopak-keystore`. Neither key sets export permissions; Android KeyMint enforces hardware-bound key blobs encrypted under the SoC/SE hardware root key.
- **Windows (`WindowsCngProvider`):**
  - Open `NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)` (TPM 2.0 / Pluton; fall back to `MS_KEY_STORAGE_PROVIDER` **only** with `NCRYPT_USE_VIRTUAL_ISOLATION_FLAG` VBS/Credential Guard isolation, refusing plain software DPAPI when TPM/VBS is required).
  - Create persistent non-exportable `NCRYPT_ECDH_P521_ALGORITHM` key (`dwExportPolicy = 0`, omitting `NCRYPT_ALLOW_EXPORT_FLAG` and `NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG`) and `NCRYPT_MLKEM1024_ALGORITHM` (on Windows 11 25H2+ / Server 2025+ CNG builds). Combine via `NCryptSecretAgreement` into `hopak-keystore`'s `hpkwrap` v2 combiner.

### 3.5 Pluggable Custom Key Storage & Enterprise HSM Architecture (`REQ-6`)

Enterprise, sovereign, and custom appliance deployments frequently require integrating external or custom Hardware Security Modules — including **PKCS#11 v3.0/v3.2 HSMs** (Thales Luna, Entrust nShield, Utimaco, Securosys, Nitrokey NetHSM/HSM2, YubiHSM 2, YubiKey 5 PIV), **Cloud KMS / Managed HSMs** (AWS KMS / CloudHSM, GCP Cloud KMS, Azure Managed HSM), **HashiCorp Vault / OpenBao Transit & KMIP**, or **mobile/desktop smartcards** (Apple `CryptoTokenKit`, Android USB/NFC PIV).

```mermaid
flowchart LR
    subgraph Hopak["hopakd / hopak / hopak-web (No Foreign C .so Linked!)"]
        KW["Off-Reactor KeystoreWorker"]
        COMB["NIST SP 800-227 Hybrid Combiner<br/>(ML-KEM-1024 + ECDH P-521 + AES-256-KWP/GCM-SIV)"]
        COMP["Optional CompositeProvider<br/>(K_HW = Tuple_2(K_LocalTPM, K_CustomHSM))"]
        KW --> COMP --> COMB
    end

    subgraph Surfaces["Three Custom Integration Surfaces"]
        S1["Surface 1: Rust Trait<br/>impl CustomKeyProvider<br/>(Embedded / Sovereign Rust Builds)"]
        S2["Surface 2: Out-of-Process Plugin RPC<br/>hopak.keystore.plugin.v1<br/>(AF_UNIX SO_PEERCRED or stdio)"]
        S3["Surface 3: C ABI Callbacks<br/>hpk_hw_callbacks v2<br/>(iOS/macOS CryptoTokenKit, Android/Win SmartCard)"]
    end

    subgraph Backends["External HSMs & Custom Key Stores"]
        P11["bin/hopak-plugin-pkcs11<br/>(PKCS#11 v3.2: CKM_ML_KEM, ML_DSA, P-521, AES-256-KWP)"]
        KMS["Custom KMS / Vault / KMIP Plugin<br/>(Any language: Rust, Go, C, Python)"]
        TOK["YubiKey 5 NFC / PIV SmartCard"]
    end

    COMP --> S1 & S2 & S3
    S2 --> P11 & KMS
    S3 --> TOK
```

#### 3.5.1 Three Pluggable Integration Surfaces
1. **Surface 1 — Safe Rust Trait (`CustomKeyProvider` in `crates/hopak-keystore/src/custom.rs`):**
   - Allows Rust embedders or custom workspace binaries to supply any `#![forbid(unsafe_code)]` backend implementing `CustomKeyProvider` (capabilities discovery, root encapsulation/decapsulation, hardware-resident key generation, and hardware-resident signing), injected via generics (`KeystoreBackend<P: CustomKeyProvider>`).
2. **Surface 2 — Out-of-Process Sandboxed Plugin Protocol (`hopak.keystore.plugin.v1`):**
   - **Solves `TRAP-11` cleanly:** Vendor C/C++ PKCS#11 shared libraries (`dlopen`) and network KMS SDKs **never load into `hopakd`'s address space**. Instead, `PluginClientProvider` communicates over either:
     - An `AF_UNIX` stream socket (mode `0600`/`0660`, peer UID/GID verified via `SO_PEERCRED`), or
     - A locked-down `stdio` child process spawned with `LimitCORE=0` and clean environment (`keystore.plugin_exec = "/usr/libexec/hopak/hopak-plugin-pkcs11"`).
   - Wire frames reuse `hopak-proto`'s length-prefixed framing (`u32_be len <= 16_384 B` + Protobuf `PluginRequest` / `PluginResponse`), bounded by a configurable per-call timeout (`default = 5 s`, `max = 30 s`, always on `KeystoreWorker`, never on the Tokio reactor!).
   - **Reference PKCS#11 v3.0/v3.2 Plugin (`bin/hopak-plugin-pkcs11`):** Separate optional binary crate supporting OASIS PKCS#11 v3.2 post-quantum mechanisms (`CKM_ML_KEM` `CKP_ML_KEM_1024`, `CKM_ML_DSA` `CKP_ML_DSA_87`) alongside `CKM_ECDH1_DERIVE` (`P-521` $\to$ `P-384` $\to$ `P-256`), `CKM_ECDSA_SHA512` (`P-521`), `CKM_AES_KEY_WRAP_KWP` (`256-bit`), and `CKM_SHA512_HMAC`, enforcing `CKA_SENSITIVE = CK_TRUE`, `CKA_EXTRACTABLE = CK_FALSE`, `CKA_NEVER_EXTRACTABLE = CK_TRUE`.
   - **Language-Agnostic Custom Plugins:** Any enterprise team can write a 150-line Go, Rust, or C binary bridging `hopak.keystore.plugin.v1` to AWS KMS, GCP Cloud KMS, Azure Managed HSM, HashiCorp Vault Transit, or KMIP 2.1 without recompiling Hopak!
3. **Surface 3 — C ABI Custom Provider (`hpk_hw_callbacks` v2 in `hopak-ffi`):**
   - Extends `hpk_hw_callbacks` (§5.5) with `provider_uri` and generic `hw_sign` (`ML-DSA-87`, `ECDSA-P521`, `Ed25519`), enabling iOS/macOS `CryptoTokenKit` (Lightning/USB-C/NFC YubiKey & PIV smartcards) and Android/Windows smartcard providers.

#### 3.5.2 Two HSM Operational Modes & Dual-Custody `CompositeProvider`
- **Mode H1 — Root Wrapping / HYOK (`encap_root` / `decap_root`):**
  - The custom HSM/KMS executes a non-exportable operation (KEM decapsulation, ECDH `P-521`, `AES-256-KWP` unwrap, or `HMAC-SHA512`) returning $K_{\text{HSM}}$ (`32..96 B`).
  - **Never trust a custom store as sole cipher (`REQ-3`):** `hopak-keystore` first validates `PluginCapabilities` against the hard ban list (rejecting weak HSM keys like `RSA-2048`, `P-192`, `AES-128`, or `SHA-1` with `KeystoreError::WeakHsmAlgorithmRejected`), then feeds $K_{\text{HSM}}$ into Hopak's own **`ML-KEM-1024 + ECDH P-521 + HKDF-SHA512 + AES-256-KWP + AES-256-GCM-SIV`** combiner, binding `provider_uri` (`e.g. "pkcs11:token=HopakHub;object=wrap-root"`) into `HPKWRAP\x02`'s `context_label` AAD and `keystore.manifest`.
  - **Dual-Custody `CompositeProvider<LocalHw, CustomHsm>` (`hw_provider = 0x08`, Recommended for Cloud/Enterprise KMS):** Length-frames $K_{\text{HW}} = \text{Tuple}_2(K_{\text{LocalTPM/SE}}, K_{\text{CustomHSM}})$ (`CA-03`) inside the SP 800-227 combiner! Stealing the physical server from a rack cannot unwrap keys without live HSM/KMS authorization (revokable centrally in seconds), **and** compromising the remote Cloud KMS/Vault server cannot decrypt a single Hopak key without physical access to the host's non-exportable TPM 2.0!
- **Mode H2 — HSM-Resident Non-Exportable Signing (`0 ms` Host RAM Exposure):**
  - High-value signing keys — **`authority.key` (Rank-0 / Rank-1)**, **`OwnerCa` (`quic-ca`)**, **`AdminCa` (`hopak-web`)**, **`ReleaseSigningSeed` (`hopak-update`)**, **`identity.key`**, and **`quic.key`** — can be generated **directly inside the HSM** (`CKA_EXTRACTABLE = false`). On disk, Hopak stores only a tiny `HPKWRAP\x02` handle reference (`flags |= HSM_RESIDENT_HANDLE`, carrying the HSM key URI/ID and public key authenticated by an HSM MAC/signature).
  - For cold operations (`Roster`, `CRL`, `ReleaseManifest`), `hopak admin` / `hopak-web` asks the HSM to sign directly.
  - For hot-path communication (`hopak-quinn` mTLS, `hopak-web` HTTPS, `hopak-engine` WireGuard), `KeystoreWorker` asks the HSM **once every `25–30 minutes` off-reactor** to sign the next **`45-minute` hot operational subkey** (`HotCertResolver` / `SubkeyLease`), keeping **0 bytes of long-lived key in host RAM** and **0.00 ns of HSM latency on the packet/handshake path**!

#### 3.5.3 Network HSM Latency & `20-Minute` Outage Immunity (`TRAP-12`)
When `HwProviderKind` is `Pkcs11Hsm`, `CustomPlugin`, or `CompositeLocalAndHsm`, `KeystoreWorker` shifts the make-before-break renewal trigger from `t = 30 min` to **`t = 25 min`** (`1,500 s`) with jittered exponential retry (`5 s` $\to$ `10 s` $\to$ `30 s` $\to$ `60 s`) up to the **`45-minute` (`2,700 s < 3,600 s`)** hard expiry:
- **Steady state (`10–250 ms` network/USB HSM RTT):** Runs completely off-reactor on `KeystoreWorker`; tunnel throughput stays at `2.84 Gbps` and RTT stays at `8 µs`.
- **Transient HSM HA failover or maintenance (`<= 20 min`):** Current `45-minute` hot certificates and subkeys continue serving traffic with **zero packet drops** until the HSM answers a retry and swaps in the new key.
- **Intentional HSM key revocation / server theft (`> 20 min`):** At `t = 45 minutes` (`< 1 hour`), the hot keys hard-expire and zeroize in `MemProtectedArena`, failing closed automatically as required by `REQ-2`!

#### 3.5.4 Declarative `[keystore]` Configuration (`agent.toml` / `web.toml`)
```toml
[keystore]
# "auto" | "tpm2" | "secure-enclave" | "pkcs11" | "plugin" | "composite-tpm2-plugin"
provider = "composite-tpm2-plugin"
# "require" (default on appliance/mobile/HSM: fail closed) | "auto-warn"
hw_policy = "require"
# Bound into HPKWRAP v2 AAD and pinned in keystore.manifest against downgrade/substitution:
provider_uri = "pkcs11:model=YubiHSM;serial=00012345;object=hopak-wrap-p521"
plugin_socket = "/run/hopak-hsm/pkcs11.sock"
timeout_ms = 5000
```

---

## 4. Zero-Regression Hot-Path Architecture: Cold Root, Hot Short-Lived Delegate (`CR-HSL`) & Sub-Hour Memory Protection

### 4.1 Hard Memory & Performance Invariants (`REQ-2` & `REQ-5`)

> **Invariant M-1 (Sub-Hour Memory Ceiling):** No unwrapped secret key, delegated signing key, or symmetric transport key may exist in process memory for longer than **`MAX_MEM_RESIDENCE = 3,600 seconds` (1 hour)**. Cold keys unwrap for **`< 1 millisecond`** on a background worker thread; hot communication keys live in locked memory for at most **`15–45 minutes` (`900–2,700 s < 3,600 s`)** before cryptographic replacement and deterministic zeroization.
>
> **Invariant P-1 (Zero Hot-Path Regression):** Hardware security operations (`TPM 2.0` `15–45 ms`, Secure Enclave IPC `1.5–4 ms`, `ML-KEM-1024 + P-521` decapsulation, `Argon2id`) and kernel VM syscalls (`mmap`, `munmap`, `mlock`) are **strictly forbidden** on packet paths (`PeerMuxSocket`, `spawn_egress_loop`, `TunReader`, `UdpSlot`), synchronous `rustls::sign::Signer::sign()` callbacks, HTTP request handlers, and `Agent::step` (`2 ms` path-hold ticks). Every hot communication path operates exclusively on **short-lived unencrypted keys in locked RAM that were derived or signed ahead-of-time (`make-before-break`) by the cold long-lived key**.

### 4.2 Isolated Zero-Syscall `64 KiB` `MemProtectedArena` (`crates/hopak-arena`) & Off-Reactor `KeystoreWorker`

1. **Isolated Pure Leaf Crate for `unsafe` Memory Locking (`crates/hopak-arena`, `RE-03`):**
   - Per `/rust-engineering` Phase 3 (`references/unsafe-and-ffi.md` §1), placing `unsafe` page-locking inside `hopak-keystore` (which links `aws-lc-sys` C code) would prevent Miri from running `hopak-keystore` tests (`can't call foreign function: AWS_LC_*`).
   - Instead, **100% of `MemProtectedArena` (`ARENA_SLOTS = 16` × `ARENA_SLOT_BYTES = 4_096` = `64 KiB`) and `ArenaSlot` lives in a dedicated ~200-line, C-free Ring-2 leaf crate `crates/hopak-arena`** (linking only `zeroize` + `rustix`/OS syscalls, so **`crates/hopak-keystore` stays 100% `#![forbid(unsafe_code)]`**!):
     - Calling `mmap` + `mlock` + `munmap` per unwrap would contend on the OS kernel's `mmap_lock` and fire cross-core TLB shootdown IPIs into active `277 kpps` packet threads. `MemProtectedArena::new()` allocates and locks the `64 KiB` region **once at startup** (`#![expect(unsafe_code, reason = "OS secret/locked page mapping and NonNull ArenaSlot provenance")]` confined to private `src/sys.rs` and `src/slot.rs`, one `unsafe` op per block, dispatched via Rust 1.95 `std::cfg_select!`):
       - **Miri (`cfg(miri)`):** Heap-allocated 4 KiB-aligned backing buffer accessed through `NonNull<u8>` raw pointer provenance so Miri Stacked Borrows (`cargo +nightly miri nextest run -p hopak-arena`) and Tree Borrows (`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p hopak-arena`) exercise every pointer offset, slice borrow, `Drop` zeroization, unwind path, and cross-thread `AtomicU16` race with zero foreign-C blockers!
       - **Linux (`>= 5.14`):** `memfd_secret(O_CLOEXEC)` (`SYS_memfd_secret`) + `ftruncate(65536)` + `mmap(MAP_SHARED)` — pages are unmapped from the Linux kernel direct map, non-swappable, and excluded from core dumps.
       - **Linux fallback / Apple iOS & macOS / Android:** `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` + `mlock()` + `madvise(MADV_DONTDUMP | MADV_WIPEONFORK)`. Costs just **`64 KiB` (`0.12%`)** of iOS `NEPacketTunnelProvider`'s `50 MiB` memory limit (`DESIGN.md` §11.2)!
       - **Windows:** `VirtualAlloc` + `VirtualLock` + `RtlSecureZeroMemory`.
     - Runtime slot acquisition is a single lock-free `AtomicU16` bitmap CAS loop (`~5 ns`, zero kernel transitions); `ArenaSlot::drop` runs `zeroize::Zeroize` over the 4 KiB slice *before* `Release`-clearing its bitmap bit.
     - Scoped cold-key access uses a synchronous closure (`with_unwrapped<K, R>(&self, wrapped, now, op: impl FnOnce(&K) -> R)`) so `&K` **cannot escape into a struct or cross an `.await` point**.
2. **Dedicated Off-Reactor `KeystoreWorker` & Structured Shutdown (`RE-08`):**
   - `hopakd` runs a single `new_current_thread` Tokio runtime because cross-thread contention degraded QUIC goodput from `2.58 Gbps` to `2.06 Gbps` (`spikes/s7-quinn-vs-wg/RESULTS.md`), and library crates (`hopak-keystore`) MUST NEVER instantiate a Tokio `Runtime` (`/rust-engineering` §5).
   - Therefore, all hardware keystore I/O (`/dev/tpmrm0`, synchronous `UnixStream` plugin RPC with `SO_RCVTIMEO`/`SO_SNDTIMEO`, Secure Enclave callbacks) executes on a single dedicated OS thread (`std::thread::Builder::new().name("hopak-keystore".into())`) owned by `KeystoreWorker`, fed via bounded `tokio::sync::mpsc::channel(32)` + `oneshot` replies and joined deterministically on `shutdown()`/`Drop` (never detaching threads or `JoinHandle`s). Hot-key swaps use `std::sync::RwLock<Arc<...>>` (`PoisonError::into_inner`, never `tokio::sync::Mutex` across `.await`) at **`t = 30 minutes`** (`t = 25 minutes` for network HSMs) before the `45-minute` hard expiry (`~25 ns`).

### 4.3 Five Short-Lived / Ephemeral Delegation Mechanisms Across All Hot & Warm Paths

```mermaid
sequenceDiagram
    participant Disk as Disk / TPM / SE (Cold Root: WrappedKey<K>)
    participant Worker as Off-Reactor KeystoreWorker (Background Thread)
    participant Arena as 64 KiB MemProtectedArena (Hot Short-Lived Keys, TTL <= 45m)
    participant Hot as Tokio Packet & Handshake Hot Path (2.84 Gbps / 8 us RTT)

    Note over Worker,Arena: Startup & Every t = 30 min (15m Make-Before-Break Before 45m Hard Expiry)
    Worker->>Disk: Unwrap Cold Root (< 1 ms on background thread; 0 ns reactor stall!)
    Worker->>Arena: Generate fresh CSPRNG Ephemeral Key (ML-DSA-87 / P-521 / X25519 / Pepper)
    Worker->>Arena: Sign short-lived delegation (notAfter = now + 45m) with Cold Root & wipe Cold Root
    Worker->>Hot: Atomic pointer swap (RwLock<Arc<...>> / MuxPeer slot, ~25 ns)

    Note over Arena,Hot: Continuous Hot-Path Execution (Zero Hardware I/O, Zero Syscalls, Zero Stalls)
    Hot->>Arena: Read unencrypted pre-expanded Hot Key (AES-NI LessSafeKey / PqdsaKeyPair)
    Hot-->>Hot: 277.6 kpps Data Plane (8 us RTT) + ~0.95 ms PQC Handshakes (100% Baseline Speed!)

    Note over Worker,Arena: Every t = 15 min (In-Band QUIC 1-RTT & Exporter Stealth Ratchet)
    Hot->>Hot: conn.force_key_update() + TLS Exporter Stealth Key Ratchet (0 extra packets, 0 drops)
    Arena->>Arena: Zeroize retired epoch / previous 45m Hot Key slot once grace window drains
```

#### Mechanism E1 — `hopak-quinn` TLS 1.3 Handshakes: `45-Minute` Delegated Operational `ML-DSA-87` Certificates
- **Why Naive Unwrapping Fails Performance:** `rustls::sign::Signer::sign()` is synchronous on the Tokio reactor thread (`crates/hopak-quinn/src/backend/config.rs`). Calling `/dev/tpmrm0` (`15–45 ms`) or `PqdsaKeyPair::from_seed` inside `sign()` would stall all `277 kpps` tunnel flows during every peer reconnect.
- **Cold-to-Hot Delegation Design (`HotCertResolver`):**
  1. Long-lived `quic.key` (`WrappedKey<QuicIdentitySeed>`) stays cold and wrapped. Its public `ML-DSA-87` SPKI (`node_cert_der`) remains the stable identity pinned by `NodeRecord.quic_spki_commit` (`SelfIssued`) or signed by `OwnerCa` (`OwnerCa`).
  2. At startup and every **`30 minutes`** on `KeystoreWorker`, Hopak generates a fresh random **ephemeral `ML-DSA-87` keypair** $(pk_{\text{eph}}, sk_{\text{eph}})$ inside a `MemProtectedArena` slot (`hard_ttl = 45 min`), unwraps `quic.key` for `< 1 ms` off-reactor, and signs a short-lived X.509 v3 operational leaf certificate `eph_leaf_cert_der` (`notAfter - notBefore = 2,700 s`, critical `BasicConstraints: CA=FALSE`, custom `ExtendedKeyUsage = [id-hopak-quic-delegated-leaf]`, and the peer's `urn:hopak:peer:<HEX64>` SAN per `CA-09`).
  3. `HotCertResolver` (`ResolvesServerCert` + `ResolvesClientCert`) serves `CertifiedKey` with chain `vec![eph_leaf_cert_der, node_cert_der]` and pre-parsed in-arena `sk_eph`. During any TLS 1.3 handshake, `Signer::sign()` executes pure in-RAM FIPS 204 hedged `ML-DSA-87` signing in **`~110 µs` with zero I/O, zero allocations of secret keys, and zero reactor blocking**!
  4. **Verifier & Live CRL Compatibility (`crates/hopak-quinn/src/verify.rs`):** `HopakVerifier` already receives `(end_entity, intermediates)`! When `intermediates == [node_cert]` (enforcing `intermediates.len() <= 1` so a delegated leaf can never sub-delegate, `CA-09`):
     - First, `verify_peer_cert(node_cert, now, ...)` validates `node_cert` identically to today (`QuicSpkiCommit` pin in `SelfIssued`, or `webpki` chain + `OwnerCa` DER CRLs in `OwnerCa`).
     - Second, `HopakVerifier` enforces `verify_cert_validity_window(end_entity, now, 3_600)` (**hard-rejecting any delegated cert with lifetime `> 1 hour`!**), requires critical `CA:FALSE` + `id-hopak-quic-delegated-leaf` EKU (`CA-09`), verifies `extract_peer_key(end_entity) == peer_key`, and verifies `end_entity`'s TBS signature under `node_cert`'s `ML-DSA-87` SPKI (`~90 µs`).
     - `ActiveDevice::evict_invalidated_peers` (`CRYPTO-04`) inspects `node_cert`, so live CRL or Roster revocations still terminate active QUIC sessions immediately!

#### Mechanism E2 — `hopak-quinn` `277.6 kpps` Packet Path: `15-Minute` QUIC `KEY_PHASE` + TLS-Exporter `AES-256-GCM-SIV` Stealth Keys
- **Preserving `2.84 Gbps` Hardware Acceleration:** `crates/hopak-quinn/src/mux/stealth.rs` achieves `2,842 Mbps` and `8 µs` RTT using pre-expanded hardware AES-NI / ARMv8 CE **`AES-256-GCM-SIV`** (`LessSafeKey`) + single-block **`AES-256`** (`EncryptingKey`) with CSPRNG 24-bit `EpochSeq`. **Keep `AES-256-GCM-SIV` + `AES-256` unchanged on the packet path** (never regress to software `SHA-256`).
- **Eliminating Long-Lived Static DH Keys in `PeerMuxState`:**
  1. **Steady-State 1-RTT (`99.999%` of packets — `0` static keys in RAM, `CA-07`):** Immediately after a QUIC `ML-KEM-1024` handshake completes, both peers derive **asymmetric directional** ephemeral `PeerStealthKeys` (`AES-256-GCM-SIV` + `AES-256` mask: `local_wg_pub < peer_wg_pub` selects `"a2b"` vs. `"b2a"`, deriving 4 independent 256-bit keys `udp_mac`, `udp_mask`, `tcp_mac`, `tcp_mask` so peers never share identical TX keys/nonces!) from the TLS 1.3 exporter (`conn.export_keying_material(..., b"EXPORTER-hopak-stealth-v2", &epoch_u32_be)`) and **zeroize the peer's static-DH `Initial` stealth cipher from RAM**.
  2. **Hitless `min(15-Minute, 2^28-Packet)` Ratchet & `45-Minute` Session Rotation (`CA-07`):** At **`min(15 minutes, 2^28 packets = 268,435,456 packets)`** (`16×` safety margin below RFC 8452's $2^{32}$ per-key packet ceiling), `QuinnBackend` calls `conn.force_key_update()` (in-band RFC 9001 1-bit `KEY_PHASE` flip: `0` extra packets, `0 µs` stall), re-seeds `EpochSeq` from CSPRNG (failing closed on RNG error per `CA-12`), and advances the exporter stealth `MuxPeer` ring `[current_1rtt, prev_1rtt]`, zeroizing `prev_1rtt` after `30 s` (`PTO` drain). At **`45 minutes` (`2,700 s`)**, `QuinnBackend` initiates a make-before-break background QUIC connection on the same `PeerMuxSocket` before retiring the old connection.
  3. **Non-Blocking `60-Second` Cold-Initial Window (Zero Wall-Clock Dependency):** When a peer has no active 1-RTT session (or crashes/reboots and sends a fresh Long-Header Initial that misses `current_1rtt`, rate-limited to `4 pkt/s` per peer behind `FastDropCache`), `PeerMuxSocket` sends the packet via non-blocking `try_send` (`cap = 32`) to `KeystoreWorker`. Off-reactor, `KeystoreWorker` unwraps `WrappedKey<WgSecretKey>` (`< 1 ms`), installs a **`60-second` (`<< 1h`)** Initial `PeerStealthKeys` lease to complete the `0.94 ms` handshake, and wipes it as soon as 1-RTT exporter keys activate!
  4. **`RotatingCidKey` (`mux/cid.rs`):** Replaces the permanent `[u8; 32]` CID MAC secret with a 2-slot `[current, prev]` `HMAC-SHA256` key rotated from CSPRNG every **`30 minutes`** (`prev` zeroized at `45 minutes`).

#### Mechanism E3 — Kernel & Userspace WireGuard (`hopak-kernel`, `hopak-engine`, `ios/spoke-engine`): `120s` Noise Keys + `45-Minute` Signed `SubkeyLease`
- **Linux Kernel WireGuard (`hopak-kernel`, `3.5–4.0 Gbps`):** `hopakd` is never on the packet path; kernel WireGuard natively rotates ephemeral Noise `ChaCha20-Poly1305` keys every `120 s` (wiping at `180 s << 1h`). `hopakd` keeps `mesh.key`, `gateway.key`, and `spokes/*.psk` cold in `WrappedKey<K>`, unwrapping on `KeystoreWorker` only when `DeviceSync` applies a topology change. When `DESIGN.md` §10.4(b) PQC-PSK mode is active, peers exchange a fresh `ML-KEM-1024` TLS-exporter PSK over `hpk0` sync every **`30 minutes`**.
- **Userspace WireGuard (`gotatun` at `2.95 Gbps` / `6 µs` RTT, `MPL-2.0` Unmodified):**
  - While `gotatun` rotates data-plane `ChaCha20-Poly1305` keys every `120 s`, an unmodified `gotatun::device::Device` holds its configured `x25519::StaticSecret` in RAM while running. Simply copying the *same* `mesh.key` into a new `Device` every 45m would be security theater (`TRAP-10`) and cause a handshake blip.
  - **Signed Ephemeral WireGuard Subkeys (`SubkeyLease`, `CA-09` & `CA-13`):** For Hopak members and Hopak-gateway spokes, `KeystoreWorker` generates a **genuinely new random X25519 subkey** $sk_{\text{wg-eph}}^{(k)}$ at `t = 0` and pre-rotates at `t = 30 min`, unwrapping `WrappedKey<IdentitySecretKey>` for `< 1 ms` off-reactor to sign `SubkeyLease { mesh_id, node_id, lease_seq, eph_wg_pub, issued_at, not_after: now + 45m }` over `"hopak/v2/wg-subkey-lease\0"` (rejecting `lease_seq <= held_seq` or `not_after - issued_at > 2,700 s`). Peers and `hpk-gw0` pre-stage `eph_wg_pub` (reusing `NodeRecord.next_wg_pub`'s make-before-break transition pattern), swap `Device` hitlessly with zero dropped packets, and **zeroize $sk_{\text{wg-eph}}^{(k-1)}$ at `t = 45 min`**!
  - *External Non-Hopak R2 Stock Endpoint Exception (`REQ-4`):* Only when `spoke-engine` connects to a third-party non-Hopak WireGuard server (which speaks no `SubkeyLease` control message and pins one static `WgPublicKey`), `spoke-engine` purges `Device` immediately on `sleep()`/disconnect and performs socket-preserving idle re-provisioning from `SecureEnclaveSeal` v2.

#### Mechanism E4 — `hopak-web` HTTPS & iOS mTLS (`ECDSA P-521`): Diskless `45-Minute` Server Certificates
- `AdminCa` (`ECDSA P-521 + SHA-512`) is stored strictly wrapped/non-exportable in TPM 2.0 / `HPKWRAP\x02` (`admin-ca.key`). **`server_key` is eliminated from disk and SQLite `web.db` completely.**
- At startup and every **`30 minutes`** on `KeystoreWorker`, `hopak-web` generates a fresh in-arena **ephemeral `ECDSA P-521` server keypair** (`TTL = 45 min`), signs a `45-minute` X.509 v3 `ServerCertBundle` using `AdminCa` off-reactor, and swaps `Arc<CertifiedKey>` in `AtomicServerCertResolver` (`ResolvesServerCert`, `~25 ns` write lock). Every HTTPS / iOS mTLS handshake runs at full in-memory speed (`< 1 ms`, **zero TPM latency**), and browsers / iOS `URLSession` verify the standard `AdminCa` chain with zero client changes!
- **`AuthorityVault` (`session.rs`):** Unsealing `authority.key` re-wraps it into a hardware-bound `WrappedKey<AuthoritySecretKey>` (`idle_timeout = 15m`, **hard max age `45m`**), unwrapping on `KeystoreWorker` (`< 1 ms`) only on explicit admin Roster-signing mutations (never on read/status API calls).

#### Mechanism E5 — `Agent::step` (`500 Hz`), Control Plane, & `hopak-mcp` Bearer Auth
- **`Agent::step` (`2 ms` ticks during path hold) & `NetmapBuilder`:** Operate 100% on cached public metadata (`WgPublicKey`, `SigPublicKey`, `QuicSpkiCommit`, `PskCommit`) inside `WrappedKey<K>::public_meta()` — **`0.00 ns` added latency, `0` allocations, `0` unwraps**.
- **`hopak-mcp` HTTP Bearer Auth (`http.rs`):** `KeystoreWorker` unwraps `--http-token-file` (`WrappedKey<McpBearerSecret>`) at `t = 0` and every `30 minutes` to compute `expected_mac = HMAC-SHA512(fresh_pepper_64, secret)` inside a 2-slot `[current, prev]` `BearerVerifier` (`TTL = 45 min`), immediately wiping `secret`. Every HTTP MCP request validates `Authorization: Bearer` via constant-time `HMAC-SHA512` in **`~180 ns` with zero unwraps**.

### 4.4 Quantitative Performance Budget & Baseline Comparison (vs. Spike S7 / S8)

| Critical Path / Metric | Current Measured Baseline (`spikes/s7-quinn-vs-wg`) | Naive Synchronous-Unwrap Keystore (Rejected) | **`CR-HSL` Ephemeral / Short-Lived Keystore (This Design)** | Hard CI / Bench Exit Gate |
|---|---|---|---|---|
| **`hopak-quinn` 1-RTT Goodput** (`1280 B` IPv6, 1 thread) | `2,842.2 Mbps` (`277.6 kpps`) | Stalls `15–45 ms` (`0 Mbps`) whenever any peer handshakes | **`~2,842 Mbps` (`277.6 kpps`) — `0` reactor blocking during handshakes or rotations** | `>= 2,800 Mbps` (`<= 1.5%` noise band) |
| **Tunnel Ping-Pong RTT (`p50` / `p99`)** | `8 µs` / `12 µs` | `8 µs` / `35,000 µs` (`p99` blown `2,900×` by TPM on reactor) | **`8 µs` / `12 µs`** (pre-expanded `AES-256-GCM-SIV` in RAM) | `p50 <= 9 µs`, `p99 <= 14 µs` *under active rotation* |
| **Cold CNSA 2.0 QUIC Handshake (`p50`)** | `936 µs` (`SelfIssued`) / `1,128 µs` (`OwnerCa`) | `20,000–45,000 µs` (TPM I/O + seed expansion per handshake) | **`~1,050–1,200 µs`** (in-arena `45m` `ML-DSA-87` sign `~110 µs` + 1 delegation verify `~90 µs`, `0` TPM I/O) | `p50 <= 1,350 µs` |
| **Userspace `gotatun` Goodput / RTT** | `2,953.5 Mbps` / `6 µs` p50 | Drops active stream on naive 45m restart | **`~2,953 Mbps` / `6 µs` p50** (`0` packet drops across `30m/45m` make-before-break `SubkeyLease`) | `0` dropped packets across rotation |
| **15m QUIC `KEY_PHASE` + Exporter Ratchet** | N/A | Session drop | **`0 µs` data gap, `0` extra wire packets** | `0` dropped or reordered packets |
| **`hopak-web` HTTPS/mTLS Handshake (`P-521`)** | `~600 µs` (`P-256` in RAM) | `20,000–40,000 µs` (TPM per connection) | **`~900 µs`** (diskless `45m` `ECDSA P-521` cert in `MemProtectedArena`, `0` TPM I/O) | `p95 <= 2,000 µs` |
| **`Agent::step` (`500 Hz` / `2 ms` hold tick)** | `< 15 µs`, `0` heap allocs | Blocks if reading wrapped PSK | **`0.00 ns` added, `0` heap allocs, `0` vault calls** | `0` allocations & `0` unwraps in `step` |
| **iOS `NEPacketTunnelProvider` Memory (`64` peers)** | `2.5 MiB` idle + `~440 KiB`/pair (`< 20 MiB` target) | `+4 MiB` if per-peer `mlock` pages allocated | **`+64 KiB` total** (single shared 16-slot `MemProtectedArena`) | Steady `< 20 MiB`, peak `< 30 MiB` |

---

## 5. Four-Ring Rust Architecture, Types, Traits, & C ABI Contracts

### 5.1 Ring Placement & `check-layers.py` Compliance

Hopak's 4-ring architecture (`AGENTS.md`, `.claude/skills/rust-dev/scripts/check-layers.py`) is preserved without a single outward edge or sans-IO violation:

```mermaid
flowchart TD
    subgraph R3["Ring 3: Composition & Binaries"]
        HOPAKD["hopakd (WrappedNodeKeys, PskStore v2, KeystoreWorker)"]
        HOPAK["hopak CLI (authority v2, quic-ca v2, backup v2, keystore cmd)"]
        WEB["hopak-web (P-521 CA, Diskless 45m Server TLS, AuthorityVault 45m)"]
        MCP["hopak-mcp (HMAC BearerVerifier, 30m/45m pepper rotation)"]
        FFI["hopak-ffi + ios/spoke-engine (C ABI Keystore Callbacks)"]
        SIM["hopak-sim (SimKeyVault: 10k-seed TTL & 0-drop rotation check)"]
    end

    subgraph R2["Ring 2: Platform & Crypto Adapters"]
        ARENA["crates/hopak-arena (NEW, C-free Miri leaf)<br/>64 KiB MemProtectedArena + ArenaSlot"]
        KS["crates/hopak-keystore (NEW, #![forbid(unsafe_code)])<br/>SP 800-227 Combiner + KeystoreWorker +<br/>HotCertResolver + TPM2 / CustomHSM / Apple / Win / Android"]
        QUINN["hopak-quinn (45m Delegated ML-DSA-87 Leaf, 15m Exporter Stealth)"]
        ENG["hopak-engine (Generic V: KeyVault, 45m Signed SubkeyLease)"]
        KERN["hopak-kernel (Zeroized Netlink, 120s Kernel Noise)"]
        KS --> ARENA
    end

    subgraph R1["Ring 1: Sans-IO Core (#![forbid(unsafe_code)])"]
        CORE["hopak-core::vault<br/>KeyVault trait (generic V: KeyVault, never dyn!),<br/>KeyResidenceTracker (enforces <= 3600s in pure logic)"]
    end

    subgraph R0["Ring 0: Pure Kernel (#![forbid(unsafe_code)])"]
        TRUST["hopak-trust<br/>WrapTarget trait, WrappedKey<K>, Public-key binding"]
        PROTO["hopak-proto<br/>HPKWRAP v2 & HPKSEAL v2 pure codecs, KeyRole, HwTier"]
    end

    R3 --> R2
    R2 --> R1
    R1 --> R0
    TRUST --> PROTO
```

**Required `check-layers.py` updates (landed atomically with each new package's `Cargo.toml` + `src/`, all setting `[lints] workspace = true`):**
1. Add `"hopak-arena": 2` and `"hopak-keystore": 2` to `RING` (with minimal `src/lib.rs` stubs in `W1` so `gate.sh` stays green between waves).
2. Add `"hopak-arena"` and `"hopak-keystore"` to `APPLE` (`{"hopak-engine", "hopak-ffi", "hopak-quinn", "hopak-arena", "hopak-keystore"}`) so `check-layers.py` statically guarantees neither crate ever links Linux-only crates on Apple targets (`tpm2` and `memfd_secret` are strictly gated behind `#[cfg(target_os = "linux")]`).
3. Add `"hopak-plugin-pkcs11": 3` to `RING` when `W9` creates `bin/hopak-plugin-pkcs11/`.

### 5.2 Ring 0 Contracts (`hopak-proto` & `hopak-trust`)

```rust
// crates/hopak-proto/src/keystore.rs (#![forbid(unsafe_code)], sans-IO)

/// Maximum allowed unwrapped or lease lifetime in memory (REQ-2: strictly 1 hour).
pub const MAX_KEY_MEM_TTL_SECS: u32 = 3_600;
/// Maximum byte length of a serialized `HPKWRAP\x02` envelope.
pub const MAX_HPKWRAP_LEN: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WrapSuite {
    /// ML-KEM-1024 + ECDH P-521 + HKDF-SHA512 + AES-256-KWP + AES-256-GCM-SIV.
    Cnsa2HybridP521 = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HwProviderKind {
    Tpm2 = 1,
    AppleSecureEnclavePq = 2,
    AppleSecureEnclaveEcc = 3,
    AndroidStrongBoxTee = 4,
    WindowsCngPcp = 5,
    Pkcs11Hsm = 6,
    CustomPlugin = 7,
    CompositeLocalAndHsm = 8,
    SoftwareDegraded = 0xFE,
    /// Accepted ONLY when `VaultPolicy { allow_sim_provider: true }` (`SimKeyVault`);
    /// unconditional variant keeps Cargo features strictly additive under `--all-features` (`RE-02`).
    SimDeterministic = 0xFF,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HwCurve {
    None = 0,
    P521 = 1,
    P384 = 2,
    P256 = 3,
    MlKem1024Native = 4,
    Rsa4096OaepSha512 = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyRole {
    Authority = 1,
    Identity = 2,
    MeshWg = 3,
    NextMeshWg = 4,
    GatewayWg = 5,
    QuicMlDsaSeed = 6,
    SpokePsk = 7,
    ExternalExitWg = 8,
    QuicOwnerCa = 9,
    WebAdminCa = 10,
    WebServerTls = 11,
    McpBearer = 12,
    InviteSeed = 13,
    ReleaseMlDsaSeed = 14,
    IosSpokeProfile = 15,
    MemEphemeralWrap = 16,
}
```

```rust
// crates/hopak-trust/src/wrapped.rs (#![forbid(unsafe_code)], sans-IO)

/// Associates a domain secret type with its exact [`KeyRole`] and non-secret public metadata,
/// preventing cross-role unwrap confusion at compile time.
pub trait WrapTarget: Sized {
    const ROLE: KeyRole;
    type PublicMeta: Clone + fmt::Debug + PartialEq + Eq;

    fn public_meta(&self) -> Self::PublicMeta;
    fn fingerprint(&self) -> Fingerprint;
    fn from_unwrapped_bytes(bytes: &[u8]) -> Result<Self, KeyError>;
}

/// An opaque, hardware-bound `HPKWRAP\x02` ciphertext envelope held safely in long-lived memory
/// (`> 1h`) with zero plaintext secret bytes in RAM.
pub struct WrappedKey<K: WrapTarget> {
    meta: K::PublicMeta,
    fingerprint: Fingerprint,
    header: WrapHeader,
    envelope: Box<[u8]>,
}
```

### 5.3 Ring 1 Port (`hopak-core::vault`)

Per `AGENTS.md`, `KeyVault` is a trait in `hopak-core` consumed **exclusively via generics (`V: KeyVault`)**, never `Box<dyn KeyVault>`:

```rust
// crates/hopak-core/src/vault.rs (#![forbid(unsafe_code)], sans-IO)

/// Port implemented by Ring-2 `hopak-keystore` and Ring-3 `hopak-sim::SimKeyVault`.
pub trait KeyVault: Send + Sync {
    /// Hardware capability summary reported to `hopak status` and `hopak doctor`.
    fn capabilities(&self) -> VaultCaps;

    /// Wraps `secret` into a non-exportable `HPKWRAP\x02` envelope bound to `binding`.
    fn wrap<K: WrapTarget>(
        &self,
        secret: &K,
        binding: &WrapBinding,
        now: WallTime,
    ) -> Result<WrappedKey<K>, VaultError>;

    /// Parses and validates an `HPKWRAP\x02` header without unwrapping secret bytes,
    /// checking anti-downgrade tier, `KeyRole`, `MeshId`, `NodeId`, and `max_mem_ttl_s <= 3600`.
    fn inspect_and_load<K: WrapTarget>(
        &self,
        envelope: &[u8],
        expected_binding: &WrapBinding,
        expected_meta: K::PublicMeta,
    ) -> Result<WrappedKey<K>, VaultError>;

    /// Unwraps `wrapped` into protected non-swappable scratch memory for the synchronous
    /// duration of `op` (`< 1 ms`), deterministically wiping the buffer before returning.
    fn with_unwrapped<K: WrapTarget, R>(
        &self,
        wrapped: &WrappedKey<K>,
        now: Mono,
        op: impl FnOnce(&K) -> R,
    ) -> Result<R, VaultError>;

    /// Purges any short-lived hardware burst lease (`<= 15m`) immediately (called on `sleep`,
    /// `stop`, or explicit lock).
    fn purge_ephemeral_leases(&self);
}
```

### 5.4 Ring 2 Custom Key Storage & Plugin Contracts (`crates/hopak-keystore/src/custom.rs`)

```rust
// crates/hopak-keystore/src/custom.rs (#![forbid(unsafe_code)])

/// Implemented by built-in hardware drivers (`Tpm2Provider`, `FfiEnclaveProvider`), custom Rust
/// HSM/KMS integrations, `PluginClientProvider` (`hopak.keystore.plugin.v1`), and
/// `CompositeProvider<Local, External>`. Runs exclusively on `KeystoreWorker` (never on hot paths).
pub trait CustomKeyProvider: Send + Sync + 'static {
    /// Returns validated provider metadata; `hopak-keystore` rejects weak curves/KEMs/ciphers
    /// (`KeystoreError::WeakHsmAlgorithmRejected`) before accepting the provider.
    fn capabilities(&self) -> Result<ProviderCaps, KeystoreError>;

    /// Mode H1 (Wrap/KEM/PRF): Produces `(ct_hw, k_hw_secret)` inside the HSM/hardware root
    /// bound to `salt64` and `aad`. Writes `ct_hw` into `ct_out` (`<= MAX_HW_CT_LEN = 2_048`,
    /// zero heap `Vec` allocation per `RE-05`) returning `ct_len`, and `k_hw_secret` into `secret_out`.
    fn encap_root(
        &self,
        salt64: &[u8; 64],
        aad: &[u8],
        ct_out: &mut [u8],
        secret_out: &mut ArenaSlot,
    ) -> Result<usize, KeystoreError>;

    /// Mode H1: Recovers `k_hw_secret` inside the HSM/hardware root from `ct_hw`, `salt64`, and `aad`.
    fn decap_root(
        &self,
        salt64: &[u8; 64],
        aad: &[u8],
        ct_hw: &[u8],
        secret_out: &mut ArenaSlot,
    ) -> Result<(), KeystoreError>;

    /// Mode H2 (Optional HSM-Resident Non-Exportable Signing): Generates or binds an in-HSM
    /// signing key (`ML-DSA-87`, `ECDSA-P521`, `Ed25519`) that never leaves the HSM even wrapped.
    fn create_or_load_resident_signer(
        &self,
        role: KeyRole,
        alg: ResidentSigAlg,
        key_label: &str,
    ) -> Result<Option<ResidentKeyHandle>, KeystoreError> {
        let _ = (role, alg, key_label);
        Ok(None)
    }

    /// Mode H2: Signs `message` inside the HSM (`0 ms` host RAM secret exposure), returning a
    /// compact immutable `Box<[u8]>` (`RE-05`); used both for cold signatures (`Roster`, `CRL`,
    /// `ReleaseManifest`) and for `25m/45m` background signing of short-lived operational leaf
    /// certificates (`HotCertResolver`) and `SubkeyLease`s!
    fn sign_resident(
        &self,
        handle: &ResidentKeyHandle,
        message: &[u8],
    ) -> Result<Box<[u8]>, KeystoreError> {
        let _ = (handle, message);
        Err(KeystoreError::UnsupportedOperation("resident signing"))
    }
}
```

### 5.5 Ring 3 C ABI Extension (`crates/hopak-ffi/include/hopak_ffi.h` & `ios/spoke-engine/include/spoke_engine.h`)

To bridge `hopak-keystore` on iOS, macOS, Android, and desktop SDKs (including `CryptoTokenKit` smartcards / YubiKey NFC) without linking platform Objective-C/JNI frameworks into Ring-2 Rust, `hopak_ffi.h` and `spoke_engine.h` gain non-exportable hardware/HSM callbacks (`RE-01`, `RE-04`, `RE-10`):
- Every exported Rust symbol uses Edition 2024 `#[unsafe(no_mangle)] pub unsafe extern "C" fn`, single-op `unsafe` blocks with `// SAFETY:` proofs, complete `# Safety` rustdoc sections, and `catch_unwind` guards (`guard_code`, matching `crates/hopak-ffi/src/ffi.rs`).
- **Safe-Wrapper Callback Soundness (`RE-10`):** During `create`, Rust validates non-NULL function pointers, copies `provider_uri` (`<= 128 B` via `borrow_bounded_str`) into an owned `Box<str>` so caller strings never dangle, passes `ArenaSlot` buffers to callbacks, and **strictly checks `32 <= *ss_len_inout <= ss_cap` and `*ct_len_inout <= ct_cap` via `.get(..len)`** before touching output bytes (so a buggy C/Swift callback returning an oversized length returns `KeystoreError::InvalidCallbackOutput` instead of triggering UB!). `ctx` must remain valid and thread-safe (`Send + Sync`) until `destroy` joins `KeystoreWorker` and returns.

```c
/* Hardware / Custom HSM callbacks supplied by Swift (SecureEnclave / CryptoTokenKit), Kotlin
 * (StrongBox+TEE / SmartCard), or C/C++ HSM hosts. Raw private keys NEVER cross this boundary. */
typedef struct hpk_hw_callbacks {
    uint8_t     provider_kind; /* HwProviderKind (2=AppleSE_PQ, 3=AppleSE_ECC, 6=Pkcs11, 7=Custom) */
    uint8_t     hw_curve;      /* HwCurve (4=MlKem1024Native, 1=P521, 2=P384, 3=P256, 5=Rsa4096) */
    const char *provider_uri;  /* UTF-8 URI (<= 128B) copied on create & bound into HPKWRAP v2 AAD */
    void       *ctx;           /* Thread-safe host context valid until hpk_member_destroy returns */
    int32_t (*hw_encap)(void *ctx, const uint8_t *salt64, const uint8_t *aad, size_t aad_len,
                        uint8_t *ct_out, size_t *ct_len_inout,
                        uint8_t *ss_out, size_t *ss_len_inout);
    int32_t (*hw_decap)(void *ctx, const uint8_t *salt64, const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len,
                        uint8_t *ss_out, size_t *ss_len_inout);
    /* Optional Mode H2 resident HSM/Enclave signing (`alg`: 1=Ed25519, 2=ECDSA-P521, 3=ML-DSA-87). */
    int32_t (*hw_sign_resident)(void *ctx, uint8_t alg, const char *key_label,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t *sig_out, size_t *sig_len_inout);
} hpk_hw_callbacks;
```

### 5.6 `/rust-engineering` Audit & Mandatory Idiom Guardrails (`RE-01`–`RE-12`)

Every crate, module, and test introduced by this design MUST satisfy the repository's `/rust-engineering` standards (`.agents/skills/rust-engineering/SKILL.md` + `references/*.md`) reconciled with Hopak's `Cargo.toml` lint wall:

| Guardrail ID | Area | Mandatory Engineering Rule |
|---|---|---|
| **`RE-01`** | **Exact Header & Manifest Paths** | Export C ABI additions in `crates/hopak-ffi/include/hopak_ffi.h` and `ios/spoke-engine/include/spoke_engine.h` (never invent duplicate headers). Add `[lints] workspace = true` to every new `Cargo.toml` (`hopak-arena`, `hopak-keystore`, `hopak-plugin-pkcs11`). |
| **`RE-02`** | **Additive Cargo Features Only** | Never gate wire enum variants or weaken production validation behind Cargo features (`verify-rust.sh` runs `--all-features`). Gate `SimDeterministic` acceptance via runtime `VaultPolicy { allow_sim_provider: bool }` (`false` everywhere outside `SimKeyVault`). |
| **`RE-03`** | **Pure-Leaf `unsafe` Containment** | Keep `#![forbid(unsafe_code)]` on `hopak-proto`, `hopak-trust`, `hopak-core`, and **`hopak-keystore`**. Confine `unsafe` page-locking and `ArenaSlot` pointer provenance to C-free `crates/hopak-arena` (`#![expect(unsafe_code, reason = "...")]`, 1 unsafe op/block, `// SAFETY:` + `# Safety`), verified under Miri Stacked & Tree Borrows. |
| **`RE-04`** | **Edition 2024 vs. MSRV `1.95` Boundary** | Use Edition 2024 & `<= 1.95` idioms (`#[unsafe(no_mangle)]`, `unsafe extern`, `+ use<..>`, `let` chains, `if let` match guards, `std::cfg_select!`, `OnceLock`/`LazyLock`). **Do NOT use `1.96–1.100.1`-only stdlib APIs** (`DropGuard`, `Vec::into_parts`, `Layout::for_value_raw`, `<int>::format_into`, `assert_matches!`) so `gate.sh --msrv` (`1.95`) compiles cleanly. |
| **`RE-05`** | **Anti-Clone Ownership Ladder** | Zero reflexive `.clone()` (`redundant_clone = "deny"`, `clone_on_ref_ptr = "deny"`). Accept `&str`, `&[u8]`, `&Path` in APIs (`WrapBinding<'a>`), write into `&mut [u8]` / `ArenaSlot` or return `Box<[u8]>`/`Box<str>` instead of `Vec<u8>`/`String`, and split struct fields before reaching for `Arc<Mutex<T>>`. |
| **`RE-06`** | **Compact `thiserror` v2 vs. `anyhow`** | Libraries use `thiserror` v2 (`Error + Display + Debug`), **never `anyhow`**, never `.map_err(\|_\| ...)` (`map_err_ignore`), and keep `size_of::<VaultError>() <= 64` & `size_of::<KeystoreError>() <= 64` (boxing rare verbose payloads to pass `result_large_err` and `large_enum_variant = "deny"`). Binaries use `anyhow` with lazy `.with_context(\|\| ...)`. |
| **`RE-07`** | **Safe `tracing` & Bounded Metrics** | Zero `println!` outside `hopak` CLI stdout (`disallowed-macros`). Use `#[instrument(skip_all, fields(role = ?role, provider = ?provider))]` emitting $\ge 1$ event per span, log errors **once** at the boundary, never hold `Entered`/`EnteredSpan` across `.await`, and restrict metric labels to bounded enums (`role`, `provider_kind`, `outcome` — never `node_id`, `provider_uri`, or fingerprints). |
| **`RE-08`** | **Tokio Cancel Safety & Sync Default** | Libraries never call `Runtime::new()`. `KeystoreWorker` uses synchronous `UnixStream` + `SO_RCVTIMEO`/`SO_SNDTIMEO` (avoiding cancel-unsafe `AsyncReadExt::read_exact` in `tokio::select!`), `std::sync::RwLock` (`PoisonError::into_inner`), `CancellationToken`, and deterministic `JoinHandle::join` on shutdown. Every `tokio::select!` carries a `// CANCELLATION SAFETY:` proof. |
| **`RE-09`** | **Vertical Slices, Naming, & Constants** | Keep modules `150–400` lines with `//!` purpose/invariant headers, single canonical import paths (no `prelude` or `pub use *`), concrete nouns (ban `Manager`/`Service`/`Helper`/`Factory`), and comments on every magic constant stating *why* it was chosen and *what breaks if changed*. |
| **`RE-10`** | **Dual-Pass FFI Soundness** | Audit every C callback & entrypoint for Safe-Wrapper UB (adversarial `*len_inout > cap`, NULL pointers, aliasing, concurrent calls, unwind paths) and `# Safety` completeness before Miri sign-off. |
| **`RE-11`** | **Workspace Zero-Panic Reconciliation** | Because Hopak's `Cargo.toml` enforces `panic = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `panic = "abort"`, return `Result` via `.get(...)`, `split_at_checked(...)`, and checked arithmetic in all non-test code. For Clippy Issue #13981 in `crates/*/tests/` helpers, use a narrow file-level `#![expect(..., reason = "integration test helper")]`. |
| **`RE-12`** | **Spec-First Executable Verification** | Author types, `//!` docs, and failing `tests/` specs first (read-only during implementation); query `rust-analyzer` LSP/MCP before grepping; run `verify-rust.sh <crate> [--mutants] [--miri] [--deny]` (`nextest` + mandatory `cargo test --doc` + `cargo-mutants`) alongside `gate.sh --msrv`, `proptest` `ReferenceVaultModel` state-machine tests, and `#[kani::proof]` harnesses on `HPKWRAP\x02` & `ArenaSlot`. |

---

## 6. Seamless Migration, Disaster Recovery, & Operational Tooling

### 6.1 Crash-Consistent In-Place Migration (`v1` $\to$ `v2`)

Upgrading an existing Linux hub, gateway, or iPhone MUST NOT break live meshes or orphan keys:
1. **Detection on Startup:** When `StateDir::load`, `PskStore::load`, `AdminDir::open_key`, `WebStore::load_pki`, or iOS `ProfileStore.load` reads a key file:
   - If bytes begin with `HPKWRAP\x02`: validate header against `keystore.manifest` and load as `WrappedKey<K>` (`0` plaintext bytes in RAM).
   - If bytes match legacy format (`32`-byte raw key, raw PKCS#8 DER, `hpkseal` v1, or `HPKSE1\0\0`):
     1. Read legacy secret directly into a `MemProtectedArena` slot.
     2. Wrap into `HPKWRAP\x02` under the initialized hardware `KeystoreBackend`.
     3. **Round-trip self-test:** Immediately run `vault.with_unwrapped` on the new `HPKWRAP\x02` bytes and verify the derived public key (`WgPublicKey` / `SigPublicKey` / `PskCommit` / X.509 SPKI) equals the legacy key's public identity!
     4. Write the `HPKWRAP\x02` envelope crash-consistently (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`, `fsync`, atomic `rename`, parent dir `fsync`).
     5. For `web.db`, execute `UPDATE pki_state SET ca_key_pkcs8 = X'', server_key_pkcs8 = X'' WHERE id = 1; VACUUM;` so SQLite pages retain zero legacy private key bytes!
2. **Idempotency:** A power cut at any instruction leaves either the valid legacy file (migrated on next start) or the verified `HPKWRAP\x02` file.

### 6.2 Disaster Recovery Without Violating Non-Exportability

- **Rank-0 Offline Authority + Rank-1 Hardware-Bound Working Authority (Recommended Default):**
  - `hopak admin init` generates **Rank-1** (`authority.key`) directly wrapped in `HPKWRAP\x02` + `HPKSEAL\x02` (bound to hub TPM 2.0 + owner passphrase) and guides the owner to mint an offline **Rank-0 Recovery Key** (`hopak admin authority init-recovery`, sealed on a YubiKey/SmartCard or offline paper/USB `HPKSEAL\x02` capsule). If the hub's TPM dies, Rank-0 signs a successor roster promoting a fresh TPM-bound Rank-1 key on the replacement hub — **no key is ever exported from any device**.
- **Explicit Escrow Capsule for Single-Node Home Setups (`--recovery-pubkey`):**
  - `hopak admin recovery keygen --out recovery.pub` mints an offline `ML-KEM-1024 + ECDH P-521` keypair (private half kept offline by the owner). `hopak admin backup create --recovery-pubkey recovery.pub` encrypts critical recovery state to that hybrid public key + backup passphrase (`HPKSEAL\x02`), never exporting the live TPM's wrapping keys.

### 6.3 CLI & Observability Additions (`hopak keystore` & `hopak doctor`)

- `hopak keystore status [--json]`: Displays active `HwProviderKind`, negotiated `HwCurve` (`P-521` / `P-384` / `P-256`), `ML-KEM-1024` mode (native vs. hardware-sealed), `memfd_secret` vs. `mlock` status, anti-downgrade pin state, and active lease/session rotation ages (`all < 3600s`).
- `hopak doctor`: Checks `/dev/tpmrm0` permissions, `tss` group membership, `TPM_ECC_NIST_P521` hardware support, `LimitMEMLOCK`, and warns loudly if running in `SoftwareDegraded` mode on a bare-metal host.

---

## 7. Neon Agent Swarm Implementation Plan

> [!IMPORTANT]
> **Mandatory Rule for Every Neon Coordinator & Worker (`/rust-engineering` + `rust-dev`):**
> Before writing or editing a single line of Rust, `Cargo.toml`, `clippy.toml`, or C FFI code, **every agent MUST read and obey `.agents/skills/rust-engineering/SKILL.md` (plus the relevant `references/*.md` files) AND `.claude/skills/rust-dev/SKILL.md`** (`AGENTS.md`, §5.6 `RE-01`–`RE-12`).
> - **LSP/MCP & Spec-First:** Query `rust-analyzer` (hover, definition, references, diagnostics) before grepping; write public types, `//!` module invariant headers, and failing behavioral `tests/` specs first (`150–400` lines/module).
> - **Zero panics in production:** No `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, or `slice[i]` in non-test code (`panic = "abort"`); compact `thiserror` v2 (`<= 64 B`) in libraries, `anyhow` + lazy `.with_context(|| ...)` in binaries.
> - **No bare `#[allow(...)]`:** Set `[lints] workspace = true` in every new `Cargo.toml` and use narrow `#[expect(lint, reason = "...")]`.
> - **No reflexive `.clone()`** and **zero unapproved crates in `Cargo.toml`**.
> - **Dual Verification Gate (Edition 2024, MSRV `1.95`):** Every worker runs `./.agents/skills/rust-engineering/scripts/verify-rust.sh <crate>` (`fmt` + `clippy --all-targets --all-features -D warnings` + `nextest` + `cargo test --doc`) AND `.claude/skills/rust-dev/scripts/gate.sh <crates> --msrv`; the Coordinator runs full workspace gates, `cargo-mutants`, and Miri (`hopak-arena`, `hopak-ffi`) before sign-off.

### 7.1 Wave Execution Graph & Parallelism

```mermaid
flowchart LR
    subgraph W1["Wave 1: Core Contracts & Leaf Adapters (Parallel after T0)"]
        T0["W1: Ring 0 & 1 Contracts<br/>(hopak-proto + plugin.proto, hopak-trust, hopak-core, check-layers.py)"]
        T0 --> T2["W2: hopak-arena & hopak-keystore Core<br/>(64 KiB Miri Arena, SP 800-227 Combiner, KeystoreWorker, HotCertResolver)"]
        T0 --> T3["W3: Linux TPM 2.0 Adapter<br/>(Pure-Rust /dev/tpmrm0 + AES-256-CFB Bus Encryption)"]
        T0 --> T9["W9: Custom Keystore & HSM Plugins<br/>(CustomKeyProvider, CompositeProvider, AF_UNIX Plugin RPC, PKCS#11 Helper)"]
    end

    subgraph W2["Wave 2: Subsystems & Platform Enclaves (4x Parallel)"]
        T2 & T3 & T9 --> T4["W4: hopak-quinn & hopak-engine<br/>(45m Delegated ML-DSA-87, 15m Exporter Stealth, 45m SubkeyLease)"]
        T2 & T3 & T9 --> T5["W5: hopakd & hopak CLI<br/>(WrappedNodeKeys, PskStore v2, [keystore] config, authority/backup/quic-ca v2)"]
        T2 & T3 & T9 --> T6["W6: hopak-web & hopak-mcp<br/>(ECDSA P-521 CA, Diskless 45m Server TLS, AuthorityVault 45m, Bearer HMAC)"]
        T2 & T9 --> T7["W7: hopak-ffi & iOS/macOS<br/>(C ABI Callbacks v2, SecureEnclaveSeal v2 + CryptoTokenKit, hpkadm2 CSR)"]
    end

    subgraph W3["Wave 3: Verification, Fuzzing, Perf, & Docs"]
        T4 & T5 & T6 & T7 --> T8["W8: Sim, Fuzz, Mutants, Spike-S7 Perf, & DESIGN.md<br/>(10k-seed SimKeyVault, 3 Fuzz + Kani, Mutants, Miri, 2.84 Gbps Gate)"]
    end
```

### 7.2 Disjoint Worker Roster, File Ownership Matrix, & Acceptance Criteria

To prevent merge conflicts in the shared tree (`CLAUDE.md`), **each Neon worker owns a strictly disjoint file set**:

| Worker | Role & Model | Exclusive File Ownership | Deliverables & Exit Gate |
|---|---|---|---|
| **`W1-ring01-contracts`** | Ring 0/1 Type & Port Architect | `crates/hopak-proto/proto/hopak/v1/keystore_plugin.proto`, `crates/hopak-proto/src/{keystore.rs,lib.rs}`, `crates/hopak-trust/src/{wrapped.rs,keys.rs,lib.rs,error.rs}`, `crates/hopak-core/src/{vault.rs,lib.rs}`, `.claude/skills/rust-dev/scripts/check-layers.py`, `Cargo.toml` (workspace member stubs for `hopak-arena` & `hopak-keystore` with `[lints] workspace = true`) | Implement `HPKWRAP\x02` & `HPKSEAL\x02` bounded codecs (`MAX_KEY_MEM_TTL_SECS <= 3600`, additive `VaultPolicy` for `SimDeterministic`), `hopak.keystore.plugin.v1` Protobuf RPC messages (`<= 16 KiB`), `WrapTarget` + `WrappedKey<K>`, generic `KeyVault` port + `KeyResidenceTracker` in `hopak-core`, and `check-layers.py` ring/`APPLE` entries. **Gate:** `verify-rust.sh` + `gate.sh hopak-proto hopak-trust hopak-core --msrv` + `proptest` `ReferenceVaultModel` state-machine tests. |
| **`W2-keystore-crypto`** | Ring 2 Arena Leaf, Hybrid Combiner, & Worker Engineer | `crates/hopak-arena/{Cargo.toml,src/lib.rs,src/sys.rs,src/slot.rs,tests/arena_concurrency.rs}`, `crates/hopak-keystore/{Cargo.toml,src/lib.rs,src/combiner.rs,src/envelope.rs,src/seal_v2.rs,src/worker.rs,src/hot_cert.rs,src/manifest.rs,src/software_degraded.rs,tests/combiner_vectors.rs}` | Implement C-free Miri-verified `crates/hopak-arena` (`64 KiB` `MemProtectedArena` + `ArenaSlot`, `AtomicU16` bitmap, `0` runtime `mmap`/`mlock` syscalls, `RE-03`) and `#![forbid(unsafe_code)]` `crates/hopak-keystore`: NIST SP 800-227 injective `Tuple_k` `HKDF-SHA512` combiner (`64 B` salt, `ML-KEM-1024` w/ `H(ek)` check + `ECDH P-521` `66 B` `I2OSP` + `K_HW`), safe round-key-zeroizing `AES-256-KWP` (`CA-02`) + `AES-256-GCM-SIV` (`CA-01`), `HPKSEAL\x02` (`CA-10`), `KeystoreWorker` (structured shutdown, `RE-08`), `keystore.manifest`, and `HotCertResolver` (`30m`/`45m` `ML-DSA-87` & `ECDSA P-521`, `CA-09`). **Gate:** `verify-rust.sh hopak-arena --miri` + `verify-rust.sh hopak-keystore` + `gate.sh --miri hopak-arena hopak-keystore --msrv`. |
| **`W3-linux-tpm2`** | Linux TPM 2.0 & Hardware Backend Engineer | `crates/hopak-keystore/src/tpm2/{mod.rs,codec.rs,commands.rs,session.rs,provider.rs}`, `crates/hopak-keystore/src/{windows.rs,android.rs}`, `crates/hopak-keystore/tests/tpm2_mock_and_live.rs` | Implement `#![forbid(unsafe_code)]` `/dev/tpmrm0` client: `GetCapability` (`P-521` $\to$ `P-384` $\to$ `P-256`), `CreatePrimary` (`AES-256-CFB`), salted encrypted `StartAuthSession` (`decrypt \| encrypt` bus protection), `Create`/`Load`, `ECDH_ZGen`, `HMAC(SHA-512)`, `Sign(ECDSA-P521)`, optional PCR `0,7` policy, plus platform callback stubs for Windows CNG (`cfg(windows)`) & Android KeyMint (`cfg(target_os = "android")`). Include deterministic in-memory mock TPM 2.0 responder (with configurable `35 ms` simulated SPI latency to prove `0 ns` reactor stall!) + live `/dev/tpmrm0` test. **Gate:** `gate.sh hopak-keystore --msrv`. |
| **`W4-quinn-engine`** | Zero-Regression Hot-Path Transport & Engine Engineer | `crates/hopak-quinn/src/{backend/config.rs,backend/mod.rs,backend/dataplane.rs,certs.rs,verify.rs,mux/stealth.rs,mux/state.rs,mux/cid.rs}`, `crates/hopak-engine/src/{engine.rs,enrol.rs,quinn.rs}` | Wire `HotCertResolver` (`45m` delegated `ML-DSA-87` leaf + `[eph_leaf, node_cert]` verification in `HopakVerifier` with `<= 3600s` cap and live CRL eviction); keep hardware-accelerated `AES-256-GCM-SIV` in `stealth.rs` while promoting 1-RTT sessions to `15m`-ratcheted TLS-exporter stealth keys (zeroizing static DH in steady state, routing cold Initials to `KeystoreWorker` for a `60s` handshake window) + `30m/45m` `RotatingCidKey` + `45m` make-before-break QUIC session rotation; add `45m` make-before-break signed `SubkeyLease` rotation in `hopak-engine` (`gotatun` unmodified). **Gate:** `gate.sh hopak-quinn hopak-engine --msrv` + Spike S7 benchmark (`>= 2,800 Mbps`, `p99 <= 14 µs`) + paused-time 24h zero-drop rotation test. |
| **`W5-linux-daemons`** | Linux Agent, CLI, Migration, & Systemd Engineer | `bin/hopakd/src/{agent.rs,state.rs,psk.rs,prepare.rs,join.rs,edge/config.rs,edge/ext_wg.rs}`, `bin/hopakd/systemd/hopakd.service`, `bin/hopak/src/{authority.rs,backup.rs,quic_ca.rs,update.rs,keystore_cmd.rs,args.rs,doctor.rs}` | Migrate `hopakd` to `WrappedNodeKeys`, wrapped `PskStore` (`(PskCommit, WrappedKey<Psk>)`), wrapped `next_mesh.key`, `Prepared`, `InviteKeys`, and `ext-exits` driven off-reactor via `KeystoreWorker` (`0` vault calls or allocations inside `Agent::step`!); implement atomic `v1 -> v2` crash-consistent migration on startup; wrap `authority.key` & `ca.seed` in `HPKWRAP\x02(HPKSEAL\x02)`; add `hopak keystore status` & `doctor` checks; update `hopakd.service` (`tpmrm0`, `tss`, `memfd_secret`, `LimitMEMLOCK=8M`). **Gate:** `gate.sh hopakd hopak --msrv` + crash-migration & downgrade-refusal tests. |
| **`W6-web-mcp`** | Web PKI (`P-521`), Diskless Server TLS, & MCP Engineer | `crates/hopak-web/src/{pki.rs,store.rs,tls.rs,session.rs,api.rs}`, `crates/hopak-web/systemd/hopak-web.service`, `crates/hopak-mcp/src/{http.rs,server.rs}` | Upgrade `hopak-web` `AdminCa` to **`ECDSA P-521 + SHA-512`** (retaining `P-256` client cert verification in `WEBPKI_ECDSA_ALGS`); replace disk `server_key` with **diskless `45m` ephemeral `ECDSA P-521` `ServerCertBundle`** pre-minted at `t = 30m` via `KeystoreWorker` (`< 1 ms` HTTPS handshakes, `0` TPM I/O on connections) and scrub `web.db` `server_key_pkcs8`; add `POST /api/v1/admin/certs/enroll` (`hpkadm2.` CSR flow); upgrade `AuthorityVault` (`15m` idle / `45m` hard max age); convert `hopak-mcp` `bearer_token` to `30m/45m` 2-slot `HMAC-SHA512` `BearerVerifier` (`~180 ns`/req). **Gate:** `gate.sh hopak-web hopak-mcp --msrv`. |
| **`W7-apple-ffi-ios`** | Apple Secure Enclave, Swift CSR, & FFI Engineer | `crates/hopak-ffi/{Cargo.toml,src/lib.rs,src/ffi.rs,src/config.rs,src/keystore_ffi.rs,include/hopak_ffi.h}`, `ios/spoke-engine/{Cargo.toml,src/ffi.rs,src/engine.rs,include/spoke_engine.h}`, `ios/Sources/HopakTunnel/{SecureEnclaveSeal.swift,ProfileStore.swift,PacketTunnelProvider.swift}`, `ios/Sources/Hopak/Model/{AdminIdentity.swift,AdminClient.swift}` | Add `hpk_hw_callbacks` to `hopak_ffi.h` & `spoke_engine.h` (`#[unsafe(no_mangle)]`, owned `Box<str>` `provider_uri`, strict `*len_inout <= cap` `.get(..len)` bounds, `catch_unwind` on every `extern "C"` entrypoint resolving `ENGINE-02`, `RE-01`/`RE-04`/`RE-10`); upgrade `SecureEnclaveSeal.swift` to v2 (`SecureEnclave.MLKEM1024` + `MLDSA87` on OS 26+ with SE `P-256` + Keychain UID fallback, `CryptoTokenKit` hook, and `HPKSE1` v1 migration); wire `SubkeyLease` (`45m` make-before-break) + `sleep()` purge in `spoke-engine` within the single `64 KiB` arena; implement `hpkadm2.` PoP CSR enrollment (`CA-14`). **Gate:** `verify-rust.sh hopak-ffi --miri --deny` + `gate.sh --miri hopak-ffi --msrv` + `cargo test --manifest-path ios/spoke-engine/Cargo.toml` + `cargo deny --config deny.toml --manifest-path ios/spoke-engine/Cargo.toml check`. |
| **`W8-sim-fuzz-audit`** | Simulator, Fuzzing, Mutants, Perf, & Spec Closer | `crates/hopak-sim/src/{vault.rs,world.rs,check.rs}`, `crates/hopak-keystore/fuzz/`, `crates/hopak-proto/fuzz/fuzz_targets/{hpkwrap.rs,keystore_plugin.rs}`, `spikes/s7-quinn-vs-wg/src/main.rs`, `DESIGN.md`, `ISSUES.md` | Implement `SimKeyVault` in `hopak-sim` asserting across 10,000 seeds that **no unwrapped key or session secret ever exceeds `3,600 s`** with `0` dropped packets across `15m`/`25m`/`45m` rotations and simulated `15-minute` network-HSM outages; add 3 `cargo-fuzz` targets (`hpkwrap`, `tpm2_resp`, `keystore_plugin`, $\ge 60\text{s}$ each) + `#[kani::proof]` harnesses on `HPKWRAP\x02` header & `ArenaSlot`; run diff-scoped `cargo-mutants` (`--cap-lints=true`) on `hopak-proto`, `hopak-arena`, `hopak-keystore`; extend `spikes/s7-quinn-vs-wg` under `200 ms` HSM latency; update `DESIGN.md` §3, §10, §11, §13, §18. **Gate:** `gate.sh --workspace --msrv` + Miri + `cargo-mutants` + Spike S7 perf gate. |
| **`W9-custom-hsm-plugin`** | Custom Key Storage, Composite Custody, & PKCS#11 Engineer | `crates/hopak-keystore/src/{custom.rs,composite.rs,plugin_client.rs}`, `crates/hopak-keystore/tests/custom_hsm_and_failover.rs`, `bin/hopak-plugin-pkcs11/{Cargo.toml,src/main.rs,src/pkcs11_v32.rs,systemd/hopak-plugin-pkcs11.service}` | Implement `#![forbid(unsafe_code)]` `CustomKeyProvider` (`&mut [u8]`/`Box<[u8]>` zero-`Vec` API, `RE-05`), dual-custody `CompositeProvider<LocalHw, CustomHsm>` (`Tuple_2`, `CA-03`), synchronous timeout-bounded `PluginClientProvider` (`AF_UNIX` `SO_PEERCRED` + `stdio` subprocess on `KeystoreWorker` avoiding async `select!` half-frame cancellation, `RE-08`, with `25m..45m` exponential retry & weak-algorithm rejection), and isolated `bin/hopak-plugin-pkcs11` (`CKM_ML_KEM`, `CKM_ML_DSA`, `P-521`, `AES-256-KWP`, `CKA_EXTRACTABLE=false`, `[lints] workspace = true`). **Gate:** `verify-rust.sh hopak-keystore` + `verify-rust.sh hopak-plugin-pkcs11 --deny` + `gate.sh hopak-keystore hopak-plugin-pkcs11 --msrv` + 20-min HSM outage survival & `45m` hard-cutoff tests. |

### 7.3 Mandatory Verification Checklist Before Swarm Sign-Off

1. **Disk Non-Exportability Proof (`REQ-1`):**
   - Integration test copies `/var/lib/hopak/*`, `/var/lib/hopak-admin/*`, and `/var/lib/hopak-web/*` from TPM instance `A` to a second TPM instance `B` (distinct Owner Primary seed): **100% of key loads fail cryptographically (`VaultError::UnwrapFailed`)**, and `grep` / entropy scan across `web.db` + WAL confirms zero raw PKCS#8 or 32-byte key sequences on disk.
2. **Sub-Hour Genuine Ephemeral Residence Proof (`REQ-2` & `TRAP-10`):**
   - `KeyResidenceTracker` instrumentation records `(created_at, zeroized_at, key_fingerprint)` for every `MemProtectedArena` slot, delegated `ML-DSA-87` / `ECDSA P-521` cert, QUIC 1-RTT key, exporter `PeerStealthKeys` epoch, `SubkeyLease` X25519 key, `AuthorityVault` entry, and `BearerVerifier` pepper across a simulated **24-hour (`86,400 s`)** `start_paused = true` soak run: assert `max_observed_lifetime <= 2_700 s` (`45 min < 1h`) for hot delegated keys, `<= 5 ms` for cold roots on `KeystoreWorker`, **and assert consecutive epochs never reuse the same secret key fingerprint (no static buffer-copy theater)**.
3. **Zero Performance Regression Proof (`REQ-5`, vs. Spike S7 Baseline):**
   - Run `cargo run --manifest-path spikes/s7-quinn-vs-wg/Cargo.toml --release` with a mock `35 ms` SPI-TPM delay injected on `KeystoreWorker` while triggering concurrent background `30m` certificate/stealth renewals and side-peer handshakes during the 12,000-packet bulk window and 1,500-round RTT test:
     - **Goodput:** `>= 2,800 Mbps` (`<= 1.5%` delta vs. `2,842 Mbps` baseline).
     - **Latency:** `p50 <= 9 µs`, `p99 <= 14 µs` (proving `0` reactor blocking from the `35 ms` TPM).
     - **Packet loss across `15m`/`30m`/`45m` rotations:** `0` dropped packets.
     - **`Agent::step` counting-allocator test:** `0` heap allocations and `0` `KeyVault` calls per `2 ms` tick; single `MemProtectedArena` footprint `== 64 KiB`.
4. **Cryptographic Best-Practices, Custom HSM Floor, & Downgrade Proof (`REQ-3`, `REQ-4`, `REQ-6`, & `CA-01`–`CA-14`):**
   - NIST ACVP / Wycheproof test vectors pass for `ML-KEM-1024` (including `ek >= 3329` rejection & implicit-rejection constant-time handling, `CA-05`), `ML-DSA-87` (`CA-09`), `ECDH P-521` (including `66-byte` leading-zero `Z` vectors, compressed-point rejection, and Wycheproof invalid-curve vectors, `CA-04`), `ECDSA P-521 + SHA-512` (minimal X.690 DER & Wycheproof vectors, `CA-08`), `HKDF-SHA512` (`64 B` salt & `Tuple_k` boundary-collision negative tests, `CA-03`), cleanse-safe `AES-256-KWP` (RFC 5649 CAVP `KWP_AE_256` vectors, `CA-02`), and `AES-256-GCM-SIV` (RFC 8452 vectors + identical-nonce safety proof, `CA-01`).
   - Static grep check in CI verifies zero hand-rolled secret comparison loops (`CA-11`: all tag/MAC/zero-secret checks use `aws_lc_rs::constant_time::verify_slices_are_equal`) and zero RNG counter/clock fallbacks (`CA-12`).
   - Custom HSM plugin advertising weak primitives (`RSA-2048`, `P-192`, `AES-128`, `SHA-1`) is rejected at startup (`WeakHsmAlgorithmRejected`); `CompositeProvider` test proves neither the local TPM state alone nor the external HSM socket alone can decrypt a composite `HPKWRAP\x02` key; simulated `18-minute` HSM network outage drops `0` tunnel packets while a `> 20-minute` revocation cuts off access cleanly at `t = 45m (< 1h)`.
   - Mutating `keystore.manifest` (including `spk_name` rogue-TPM check, `CA-06`) or hiding `/dev/tpmrm0` / `plugin_socket` on an initialized state directory fails closed with `KeystoreError::HardwareDowngradeRefused`.
5. **Full `/rust-engineering` & Repository Verification Gate (`RE-01`–`RE-12`):**
   - `./.agents/skills/rust-engineering/scripts/verify-rust.sh <crate> [--deny]` (`cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo nextest run --all-features`, and mandatory `cargo test --doc --all-features`) passes on every touched crate.
   - `.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv` (`1.95`, plus `check-layers.py` and `cargo deny check`) passes 100% (`0` warnings, `0` unquoted `SKIP`s).
   - Miri soundness passes under both Stacked Borrows and Tree Borrows (`cargo +nightly miri nextest run -p hopak-arena -p hopak-ffi` and `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p hopak-arena -p hopak-ffi`), including adversarial FFI callback length-overflow tests (`RE-10`).
   - Diff-scoped mutation testing (`cargo mutants --package hopak-proto --package hopak-arena --package hopak-keystore --in-diff /tmp/pr.diff --test-tool nextest --cap-lints=true`) exits `0` (zero surviving boundary/TTL/tag mutants).
