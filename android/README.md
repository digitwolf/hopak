# Hopak for Android

Native Android tablet & phone client (`org.hopak.app`) sharing Hopak's Rust core (`hopak-proto`,
`hopak-trust`, `hopak-policy`, `hopak-core`), post-quantum QUIC / WireGuard adapters
(`hopak-quinn`, `hopak-spoke-engine`, `hopak-engine`), and hand-written C ABIs (`hpk_spoke.h` and
`hopak_ffi.h`).

Full design specification: [`../designs/android-tablet-client.md`](../designs/android-tablet-client.md).

## Architecture Summary

- **`rust-bridge/` (`libhopak_mobile.a`):** Standalone Rust composition crate uniting
  `ios/spoke-engine` (`hpk_spoke_*`: userspace `GotaTun` WireGuard + `hopak-quinn` `ML-KEM-1024` /
  `ML-DSA-87` PQC QUIC) and `crates/hopak-ffi` (`hpk_member_*`: `MeshEngine` + join-token summary)
  into a single LTO static archive for `aarch64-linux-android` (`arm64-v8a`, `panic = "abort"`).
- **`app/src/main/cpp/hopak_jni.c` (`libhopak_jni.so`):** Audited C11 JNI bridge built with NDK
  CMake and 16 KiB ELF page alignment (`-Wl,-z,max-page-size=16384` for Android 15+), zeroizing
  secret byte buffers immediately after crossing into Rust.
- **`app/` (Jetpack Compose Material 3 Adaptive UI + `HopakVpnService`):**
  - Persistent `NavigationRail` and two-pane layouts on tablets (`sw600dp` / `800dp x 1280dp`),
    collapsing to `NavigationBar` on phones.
  - `HopakVpnService` using `VpnService.Builder.excludeRoute(IpPrefix)` (API 33+) and CIDR
    prefix-complement splitting (API 29–32) so outer WireGuard/QUIC UDP datagrams never loop into
    `tun0` while in-app **Admin mTLS** (`https://100.80.x.1:8443`) routes through the mesh tunnel.
  - `KeystoreSeal` (`AndroidKeyStore` non-exportable 256-bit `AES-256-GCM`: StrongBox G1 preferred
    with automatic Hardware TrustZone TEE G2 fallback).

## Headless Linux Build & Deploy

```sh
# 1. Cross-compile the Rust ARM64 static archive and verify all 22 C ABI symbols:
./android/rust-bridge/build-android.sh

# 2. Run JVM unit tests, build APK, verify 16 KiB ELF alignment, and deploy to connected tablet:
./android/scripts/deploy.sh

# Build + test only (no connected device needed):
./android/scripts/deploy.sh build
```
