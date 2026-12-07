# Hopak Android Client Design (Tablet-First Native Shell + Shared Rust Core)

Status: Draft v1 (2026-12-06)
Scope: Native Android client (`android/`) sharing Hopak's Rust core (`hopak-proto`, `hopak-trust`, `hopak-policy`, `hopak-core`), adapters (`hopak-quinn`, `hopak-engine`, `hopak-spoke-engine`), and C ABIs (`hopak-ffi` + `hpk_spoke.h`), targeting large-screen rugged/tablet hardware (`sw600dp` / `800dp x 1280dp`, Android 15 / API 35 `arm64-v8a`) as well as phones (`API 29+`), built and deployed headlessly from Linux.

---

## 1. Goals and Non-Goals

### 1.1 Goals
1. **Strict architectural symmetry with `ios/`:** Reuse the exact Rust crates and hand-written C ABIs (`hpk_spoke_*` for gateway spoke tunnels over WireGuard `GotaTun` and CNSA 2.0 post-quantum QUIC `hopak-quinn`, plus `hpk_member_*` for full mesh membership and join-token validation) with **zero duplicated protocol, cryptographic, or policy state machines in Kotlin**.
2. **Zero new Rust crate dependencies:** Keep the workspace dependency wall untouched (`deny.toml` compliant) by compiling one unified Rust static archive (`libhopak_mobile.a`) and bridging it to Kotlin through a small, audited C11 JNI shim (`hopak_jni.c` -> `libhopak_jni.so`) built by the Android NDK with 16 KiB ELF page alignment (`-Wl,-z,max-page-size=16384` for Android 15+).
3. **Tablet-first native UI (`Jetpack Compose` + Material 3 Adaptive):** Design first for rugged/cockpit tablets (`800dp x 1280dp` portrait / `1280dp x 800dp` landscape, glove-friendly touch targets `>= 48dp`, WCAG AA contrast matching `ios/Sources/Hopak/App/Theme.swift` teal palette `#007A8A` / `#3DD1E0`) using a persistent `NavigationRail` and two-pane layouts on `width >= 600dp`, seamlessly collapsing to a single-pane `NavigationBar` layout on phones.
4. **Loop-free Android `VpnService` lifecycle:** Prevent outer WireGuard/QUIC UDP loopbacks on full-tunnel (`0.0.0.0/0`, `::/0`) internet-exit profiles using kernel route exclusion (`VpnService.Builder.excludeRoute(IpPrefix)` on API 33+, CIDR prefix-complement splitting on API 29–32) while keeping the Hopak app UID **inside** the mesh routing domain so the integrated **Admin mTLS tab** (`https://100.80.x.1:8443`) and **Diagnostics** checks operate directly over the live tunnel.
5. **Hardware-backed secret storage (`G1 StrongBox -> G2 TEE`):** Seal imported spoke profiles, post-quantum `QuicIdentitySeed` material, and `hpkadm1` admin credentials under non-exportable `AndroidKeyStore` `AES-256-GCM` keys, probing `PackageManager.FEATURE_STRONGBOX_KEYSTORE` first and automatically falling back to the SoC hardware TEE (`KeyInfo.isInsideSecurityHardware` / KeyMint / Keymaster 4.0) when discrete StrongBox silicon is absent.
6. **Headless Linux build & deployment:** Build Rust static archives, JNI shared libraries, and signed APKs entirely from Linux CLI (`android/rust-bridge/build-android.sh` and `android/scripts/deploy.sh`) with `rustup`, Android SDK/NDK command-line tools, Gradle, and `android` CLI / `adb` — no Android Studio or macOS required.

### 1.2 Non-Goals
- Modifying Rings 0–1 sans-IO crates (`hopak-proto`, `hopak-trust`, `hopak-policy`, `hopak-core`).
- Requiring Google Play Services (QR scanning uses Apache-2.0 `CameraX` + `ZXing` pure bytecode so rugged, AOSP, and enterprise-managed tablets work offline).
- Hardcoding any device serial number, hostname, or personal IP address in repository files (all documentation/examples use RFC 5737 / RFC 3849 ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, and `100.80.7.0/24`).

---

## 2. System Architecture & iOS Parity

```
+-----------------------------------------------------------------------------------+
|                        Native Android App (org.hopak.app)                         |
|                                                                                   |
|  +--------------------------------------+  +-----------------------------------+  |
|  | Jetpack Compose Adaptive Tablet UI   |  | HopakVpnService : VpnService      |  |
|  | - NavigationRail (sw600dp+) / Bar    |  | - Foreground VPN notification     |  |
|  | - StatusScreen (2-pane hero + live)  |  | - Physical NetworkCallback (DNS   |  |
|  | - AdminScreen (mTLS hpkadm1 client)  |  |   on NET_CAPABILITY_NOT_VPN +     |  |
|  | - DiagnosticsScreen (checks + mem)   |  |   setUnderlyingNetworks + roam)   |  |
|  | - SettingsScreen (PQC QUIC / WG)     |  | - Builder.excludeRoute(remoteIp)  |  |
|  | - ProfileSetupSheet (QR/Paste/File)  |  | - ParcelFileDescriptor (Plain IP) |  |
|  +------------------+-------------------+  +-----------------+-----------------+  |
|                     | StateFlow / Binder                     |                    |
|  +------------------v----------------------------------------v-----------------+  |
|  | KeystoreSeal (StrongBox G1 -> TEE G2 AES-256-GCM) + Zeroized Byte Buffers   |  |
|  +--------------------------------------+--------------------------------------+  |
|                                         | Kotlin external fun (HopakNative)       |
+-----------------------------------------+-----------------------------------------+
                                          | JNI (16 KiB page-aligned ELF)
+-----------------------------------------v-----------------------------------------+
|                 libhopak_jni.so (android/app/src/main/cpp/hopak_jni.c)            |
|   - Bounded UTF-8 borrows, immediate secret buffer zeroing, logcat sink bridge    |
+-----------------------------------------+-----------------------------------------+
                                          | C ABI (hpk_spoke.h + hopak_ffi.h)
+-----------------------------------------v-----------------------------------------+
|          libhopak_mobile.a (android/rust-bridge, aarch64-linux-android)           |
|   +-----------------------------------+   +-----------------------------------+   |
|   | hopak-spoke-engine (rlib)         |   | hopak-ffi -> hopak-engine (rlib)  |   |
|   | - GotaTun WireGuard               |   | - Full MeshEngine                 |   |
|   | - hopak-quinn PQC QUIC (ML-KEM-   |   | - JoinTokenSummary validation     |   |
|   |   1024, ML-DSA-87, AES-GCM-SIV)   |   | - Mobile ShedMemory defense       |   |
|   +-----------------+-----------------+   +-----------------+-----------------+   |
|                     +-------------------+-------------------+                     |
|                                         |                                         |
|                     v-------------------v-------------------v                     |
|          Ring 0/1 Pure Crates: hopak-core, hopak-policy, hopak-trust, hopak-proto |
+-----------------------------------------------------------------------------------+
```

### 2.1 Why a Unified `android/rust-bridge` Static Archive?
On iOS (`ios/Package.swift`), linking two separate Rust `staticlib` targets fails with duplicate symbol errors because both include Rust `std` and `ring`/`aws-lc-sys` primitives. Placing a tiny standalone Cargo composition crate at `android/rust-bridge/` (with an empty `[workspace]` table mirroring `ios/spoke-engine/Cargo.toml`):
1. Links `hopak-spoke-engine` (`path = "../../ios/spoke-engine"`) and `hopak-ffi` (`path = "../../crates/hopak-ffi"`) as Rust `rlib` dependencies in **one** Cargo graph, eliminating duplicate symbols and enabling full release fat LTO (`lto = true`, `codegen-units = 1`, `panic = "abort"`, `opt-level = "s"`).
2. Re-exports both C ABI symbol sets (`hpk_spoke_*` + `hpk_free` and `hpk_member_*`) verified by `llvm-nm` in `build-android.sh`.
3. Adds **zero** external crates to the root workspace or `Cargo.lock`.

---

## 3. FFI & Memory Safety Boundary

### 3.1 C11 JNI Bridge (`hopak_jni.c`)
Rather than pulling the third-party `jni` crate into Rust, `android/app/src/main/cpp/hopak_jni.c` (~240 lines, compiled with `-Wall -Wextra -Werror`) bridges `org.hopak.app.jni.HopakNative` to `hpk_spoke.h` and `hopak_ffi.h`:
- **Secret inputs (`startSpoke`):** Accepts `jbyteArray configUtf8` and optional `jbyteArray optionsUtf8` instead of immutable JVM `String` objects when starting the tunnel. Copies bytes into a stack/heap NUL-terminated buffer, invokes `hpk_spoke_start_with_options`, and scrubs the temporary C buffer via `explicit_bzero` / `memset_s`-equivalent volatile wipe before returning. Kotlin likewise zeroes its `ByteArray` in a `finally` block.
- **Public JSON outputs (`spokeSummary`, `spokeStatus`, `joinTokenSummary`, `memberStatusJson`):** Calls the Rust C ABI, converts the NUL-terminated UTF-8 output to `jstring`, and immediately frees the Rust allocation with `hpk_free` / `hpk_member_free_string`.
- **Log callback (`hpk_log_fn`):** Routes engine log lines (`HPK_LOG_FATAL`..`HPK_LOG_DEBUG`) to `__android_log_write` under tag `"HopakEngine"` and posts `HPK_LOG_FATAL` notifications to an atomic ring/flag polled or callback-dispatched to `HopakVpnService` so fatal TUN failures stop the VPN session cleanly without deadlocking the Rust logger thread.
- **16 KiB Page Size Compliance:** Linked with `-Wl,-z,max-page-size=16384` so `LOAD` segments in `libhopak_jni.so` satisfy Android 15+ (API 35) 16 KiB page-size requirements on ARM64 hardware.

### 3.2 TUN Descriptor Ownership & Framing
- Android's `VpnService.Builder.establish()` returns a `ParcelFileDescriptor` backed by `/dev/tun` configured with `IFF_TUN | IFF_NO_PI` (raw IPv4/IPv6 packets with no 4-byte Darwin `utun` header).
- `hopak_spoke_engine::tun::Framing::native()` evaluates to `Framing::Plain` on `target_os = "android"`, matching Android's TUN framing with zero modification.
- `hpk_spoke_start_with_options` duplicates (`dup`) `vpnInterface.fd`, leaving the original `ParcelFileDescriptor` owned by `HopakVpnService` until `stopTunnel()` closes it after `hpk_spoke_stop()` returns.

---

## 4. Android `VpnService`, Routing, Roaming & Hardware Keystore

### 4.1 Full-Tunnel Loop Prevention Without Breaking In-App Mesh Access
A subtle Android `VpnService` pitfall is calling `Builder.addDisallowedApplication(packageName)` to prevent VPN socket loops. Doing so excludes the entire Hopak app UID from the VPN, which **breaks** the integrated **Admin mTLS client** (`https://100.80.7.1:8443`) and in-app mesh reachability probes because those sockets reside in the same app UID!

Instead, `HopakVpnService` mirrors `ios/Sources/HopakTunnel/SpokeSummary.swift`:
1. **Mesh-only profile (`AllowedIPs` within `100.64.0.0/10` and `fc00::/7`):** Only mesh prefixes are added via `Builder.addRoute(...)`. Traffic to the hub's public/WAN endpoint leaves over the physical network naturally, while Hopak's own sockets to `100.80.x.1` route into `tun0`.
2. **Full-tunnel internet-exit profile (`AllowedIPs` includes `0.0.0.0/0` and `::/0` plus `DNS`):**
   - On **API 33+ (Android 13–15+, including the target Galaxy Tab Active4 Pro on API 35)**, calls `Builder.excludeRoute(IpPrefix(resolvedRemoteInetAddress, hostPrefixLen))` alongside `addRoute("0.0.0.0", 0)` and `addRoute("::", 0)`.
   - On **API 29–32**, computes the exact minimal CIDR subnet complement of `0.0.0.0/0 \ {remoteIp/32}` (32 prefixes) and `::/0 \ {remoteIp/128}` (128 prefixes) and installs them via `addRoute`.
   - Result: Outer encrypted WireGuard / PQC QUIC UDP datagrams to `remoteIp` bypass `tun0` in the kernel FIB, while in-app mTLS requests to `100.80.x.1:8443` traverse the encrypted mesh tunnel.

### 4.2 Physical Network Tracking, Dead-Tunnel-Proof DNS, and Seamless Roaming
- `HopakVpnService` registers a `ConnectivityManager.NetworkCallback` with `NetworkRequest.Builder().addCapability(NET_CAPABILITY_NOT_VPN).addCapability(NET_CAPABILITY_INTERNET)`.
- **Endpoint DNS Resolution:** Resolves `endpointHost` via `underlyingNetwork.getAllByName(host)` (falling back to `InetAddress.getAllByName` when no underlying handle is reported yet). Because `underlyingNetwork` explicitly carries `NET_CAPABILITY_NOT_VPN`, DNS lookups for `home.example.net` always use the physical Wi-Fi/Cellular resolver and never deadlock against an unreachable tunnel DNS server during home-IP rotation.
- **Hitless Roaming (`SwapSocket`):** When the physical network changes (Wi-Fi <-> LTE/5G handoff or link address change), `HopakVpnService`:
  1. Calls `setUnderlyingNetworks(arrayOf(network))` so Android updates metering and transport bars.
  2. Calls `HopakNative.spokeNetChanged()` immediately so `GotaTun` or `QuinnBackend` rebinds its UDP socket (`SWAP_HOLD = 1s` respected) and emits a roaming keepalive within ~250 ms.
  3. Re-resolves DNS endpoints asynchronously; if the hub's resolved IP changed on a full-tunnel session, rebuilds the TUN interface exclusions and updates `HopakNative.spokeSetEndpoint(...)`.
- **Doze / Memory Pressure:** Hooks `ComponentCallbacks2.onTrimMemory` -> `HopakNative.memberShedMemory()` and screen/power idle transitions, plus a Quick Settings tile (`HopakTileService`) and optional Always-On / Boot receiver.

### 4.3 Hardware Keystore Sealing (`KeystoreSeal.kt`)
Matches `designs/secure-key-storage-and-wrapping.md` §3.4 (`AndroidKeyMintProvider` G1/G2 tiers):
1. Checks `context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)`.
2. Generates a non-exportable 256-bit `AES/GCM/NoPadding` master wrapping key (`org.hopak.keystore.master.v1`) with `setIsStrongBoxBacked(true)` when supported (G1), catching `StrongBoxUnavailableException` or missing feature flags to fall back cleanly to the hardware TrustZone TEE (G2 — e.g. Samsung Knox `mdfpp` Keymaster 4.0 on `SM-T638U`).
3. Queries `SecretKeyFactory` -> `KeyInfo.securityLevel` / `isInsideSecurityHardware` to surface the exact hardware backing tier (`StrongBox SE`, `Hardware TEE`, or `Software`) in the **Diagnostics** and **Settings** tabs!
4. Wraps three secret items on disk (`files/sealed/*.bin`) with domain-separated AAD (`"hopak/v1/android-keystore\0" || slotName`):
   - `spoke_profile.bin`: raw `wg-quick` spoke configuration text.
   - `quic_seed.bin`: 32-byte post-quantum `QuicIdentitySeed` for `hopak-quinn` (`ML-DSA-87` / `ML-KEM-1024`).
   - `admin_bundle.bin`: `hpkadm1` ECDSA P-256 client key + DER cert + pinned Hub Admin CA DER.

---

## 5. Tablet-First UX & Adaptive Layout (`SM-T638U`: `800dp x 1280dp`)

### 5.1 Visual Language & Rugged Ergonomics
- **Color Palette (WCAG AA >= 4.5:1, matching `ios/Sources/Hopak/App/Theme.swift`):**
  - Hopak Accent Teal: `#007A8A` (light) / `#3DD1E0` (dark), Prominent Button Fill `#007A8A` (white label contrast `5.06:1`).
  - Connected Hero Positive Green: `#248A3D` (`4.4:1` with white).
  - Transition / Caution Amber-Orange: `#C93400` (`5.3:1` with white).
- **Glove & Cockpit Ergonomics (Galaxy Tab Active4 Pro):**
  - Minimum interactive target size `52dp` height on primary actions (`Connect` / `Disconnect`, `Scan QR`, `Import`, `Unlock Authority`), crisp monospace typography for IPs, CIDRs, public keys, and counters.
  - Supports both **Portrait (`800dp x 1280dp`)** and **Landscape (`1280dp x 800dp`)** without losing state.

### 5.2 Navigation & Two-Pane Tablet Architecture (`width >= 600dp`)
On tablet widths (`>= 600dp`, including both orientations of `SM-T638U`), the root scaffold renders a left **`NavigationRail`** with live tunnel status badge + four destinations matching iOS:

| Destination | Left Pane (`weight = 1f`) | Right Pane (`weight = 1.15f`) |
| :--- | :--- | :--- |
| **1. Status** | **Status Hero Card** (Connected / Connecting / Disconnected glyph, large Connect/Disconnect toggle, active backend badge `WireGuard` vs `QUIC PQC`) + **Hub Reachability Card** (`100.80.x.1`, full-tunnel vs mesh-only routing summary) | **Live Connection & Topology Card** (2s live poll from Rust `hpk_spoke_status`: protocol, `ML-KEM-1024 · ML-DSA-87`, latest handshake age, RX/TX byte counters, resolved endpoint, local UDP port, device mesh addresses & routed prefixes, quick profile actions) |
| **2. Admin** | **mTLS Identity & Hub Overview** (`hpkadm1` onboarding with Scan QR / Paste / File import; when loaded: Cert ID, permissions chips, Authority Signing Key lock/unlock session control, Mesh Overview snapshot) | **Scoped Admin Workspace** (Devices & Spokes, Members & Invites, Access Policy viewer, UDP Port Defense telemetry, Admin Certs — communicating over `HttpsURLConnection` pinned strictly to the bundle's Hub Admin CA DER + client `SSLContext`) |
| **3. Diagnostics** | **Health Checks & Memory Budget** (Last failure banner, VPN Service & Keystore hardware backing checks `[StrongBox / Hardware TEE]`, JVM + Native heap memory gauge) | **Rust Engine Telemetry & Shareable Report** (5s live poll: `state`, compiled backends, PQC parameters, `drops` [`tun_write`, `udp_send`, `udp_recv_invalid`], `errors` [`tun`, `tun_malformed`, `udp`], plus one-tap **Share / Copy Diagnostics Report** with zero secrets) |
| **4. Settings** | **Profile & Endpoint Configuration** (Active Spoke Profile details, live inline Endpoint Override editor with `EndpointInput` validation & mesh-IP loop warning, Connect-on-Boot / Always-On guidance, Replace / Remove profile, plus **Mesh Join Token Inspector** calling `hpk_member_join_token_summary`) | **Tunnel Protocol & Post-Quantum Crypto** (Backend selector `WireGuard (GotaTun)` vs `QUIC (PQC mTLS)`, QUIC port, Cert Mode `Self-Issued` vs `Owner CA`, KEM `ML-KEM-1024` vs `X25519+ML-KEM-768`, Signature `ML-DSA-87` vs `ML-DSA-65`, Congestion `Unconstrained` vs `BBR`, Hardware Keystore & Build metadata) |

---

## 6. Directory Layout & Linux Build Pipeline

```
android/
├── README.md
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
├── gradle/wrapper/
├── scripts/
│   └── deploy.sh                       # Builds Rust + APK, installs & launches on connected adb device
├── rust-bridge/
│   ├── Cargo.toml                      # Standalone [workspace]; links ios/spoke-engine + crates/hopak-ffi
│   ├── clippy.toml                     # Strict no-panic lint config matching ios/spoke-engine
│   ├── rustfmt.toml
│   ├── build-android.sh                # Cross-compiles aarch64-linux-android staticlib + verifies symbols
│   └── src/
│       └── lib.rs                      # Re-exports hpk_spoke_* and hpk_member_* + unit tests
└── app/
    ├── build.gradle.kts
    ├── proguard-rules.pro
    └── src/
        ├── main/
        │   ├── AndroidManifest.xml     # HopakActivity, HopakVpnService, HopakTileService, BootReceiver
        │   ├── cpp/
        │   │   ├── CMakeLists.txt      # Links libhopak_mobile.a -> libhopak_jni.so (16 KiB page aligned)
        │   │   └── hopak_jni.c         # Audited C11 JNI bindings
        │   ├── res/                    # Adaptive launcher icon, strings, themes, XML VPN service metadata
        │   └── kotlin/org/hopak/app/
        │       ├── MainActivity.kt
        │       ├── HopakApplication.kt
        │       ├── jni/HopakNative.kt
        │       ├── crypto/KeystoreSeal.kt
        │       ├── model/
        │       │   ├── SpokeProfile.kt
        │       │   ├── IpText.kt
        │       │   ├── TunnelSettings.kt
        │       │   ├── EngineStatus.kt
        │       │   ├── AdminIdentity.kt
        │       │   ├── AdminClient.kt
        │       │   └── HopakViewModel.kt
        │       ├── vpn/
        │       │   ├── HopakVpnService.kt
        │       │   ├── RouteExcluder.kt
        │       │   ├── HopakTileService.kt
        │       │   └── BootReceiver.kt
        │       └── ui/
        │           ├── theme/Theme.kt
        │           ├── HopakRoot.kt
        │           ├── StatusScreen.kt
        │           ├── AdminScreen.kt
        │           ├── DiagnosticsScreen.kt
        │           ├── SettingsScreen.kt
        │           └── ProfileSetupDialog.kt
        └── test/kotlin/org/hopak/app/  # JVM unit tests (ProfileParser, IpText, RouteExcluder, AdminBundle)
```

### 6.1 Verification Gates
1. **Rust Host Gate (`android/rust-bridge`):**
   - `cargo fmt --manifest-path android/rust-bridge/Cargo.toml -- --check`
   - `cargo clippy --manifest-path android/rust-bridge/Cargo.toml --all-targets -- -D warnings`
   - `cargo test --manifest-path android/rust-bridge/Cargo.toml`
   - `cargo deny --config deny.toml --manifest-path android/rust-bridge/Cargo.toml check`
2. **Rust Cross-Compile & Symbol Gate (`android/rust-bridge/build-android.sh`):**
   - Cross-compiles `aarch64-linux-android` release `staticlib` with NDK LLVM toolchain (`API 29+`).
   - Verifies ELF `EM_AARCH64` objects and exact symbol parity with `hpk_spoke.h` and `hopak_ffi.h`.
3. **Android Build, Unit Test & Device Verification (`android/scripts/deploy.sh`):**
   - Runs `./gradlew testDebugUnitTest assembleDebug` (including CMake `libhopak_jni.so` 16 KiB page-alignment check).
   - Deploys to connected tablet via `android run` / `adb install`, inspects live layout & screen via `android layout` and `android screen capture`, and verifies JNI execution against the Rust core on real `arm64-v8a` silicon.
