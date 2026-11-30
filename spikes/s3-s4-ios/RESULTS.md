# Spikes S3 and S4: results (2026-11-29, iPhone over USB, app built on Linux)

The code is the iOS skeleton in `ios/`: the app `WGMesh`, the packet-tunnel extension `WGMeshTunnel` and the
probe library `ios/rust-probe` (spike S4). Built and signed with the patched xtool 1.24
(`ios/scripts/deploy.sh`, `ios/xtool.yml`), installed over USB, then started by the owner on the phone:
Save VPN configuration, Start tunnel, Ask extension, Stop tunnel (run 1, 21:02); a second build with the
tokio probe was started and stopped once more (run 2, 21:42). The extension's log came over USB with
`idevicesyslog -m wgmesh`; `results/device-log-2026-11-29.txt` is its `wgmesh` lines with the team ID,
profile ID and device identifiers replaced by placeholders.

## Verdicts against DESIGN.md section 16.1

| Row | Question or pass criterion | Verdict |
|---|---|---|
| S3 | Patched xtool, built from source, installs a packet-tunnel extension with an App Group | **verified**: install passed iOS's verification of both bundles against their profiles |
| S3 | `startTunnel` logs on the phone | **verified**: "startTunnel called" 2.6 s after the app's start command |
| S3 | The appex contains the provider class | **verified**: iOS instantiated `WGMeshTunnel.PacketTunnelProvider` from `NSExtensionPrincipalClass` |
| S3 | Which identifiers exist at run time | **verified**: app `XTL-<id>.org.wgmesh.app`, extension `XTL-<id>.org.wgmesh.app.WGMeshTunnel`, App Group `group.XTL-<id>.org.wgmesh.app`, equal to the form `Identifiers.derivedAppGroup` derives |
| S3 | App and extension both open the group container | **verified**: the extension wrote `s3-tunnel.txt` and read `s3-app.txt`, which the app wrote 16 s earlier |
| S3 | The extension stores and reads back a Keychain item | **verified**, in the access group `<id>.XTL-<id>.org.wgmesh.app.WGMeshTunnel`: the extension's own per-bundle group, as section 11.2 expects (app and extension share no Keychain items) |
| S3 | Extension logs over USB | **verified**: `idevicesyslog -m wgmesh` shows the extension's `os_log` lines live ("[assumption: S3]" in section 11.2 is settled) |
| S3 | Profile lifetime | **verified**: expires 2027-11-30, one year (paid team); the profile grants every Network Extension type, `packet-tunnel-provider` among them |
| S3 | `setTunnelNetworkSettings` with the app addresses, routes, MTU 1280 and split DNS | **verified**: applied in 0.18 s; the system showed the VPN as connected |
| S3 | `sendProviderMessage` / `handleAppMessage` between app and extension | **verified**: the extension received the app's 6-byte message while connected |
| S4 | A Rust static library with `ring` cross-compiles on Linux and links into the extension | **verified** (`ios/rust-probe/build-ios.sh`, hand-made XCFramework as a `.binaryTarget`) |
| S4 | A Rust call returns a correct AEAD test vector on the device | **verified**: `wgm_probe_aead() = 0`, RFC 8439 section 2.8.2 sealed and opened by ring's ChaCha20-Poly1305 |
| S4 | Idle footprint with a tokio runtime under 15 MiB | **verified**: 2.4 MiB with the runtime running (tokio multi-thread, two workers, one idle timer task; `wgm_probe_runtime_start`), +0.0 MiB over the footprint just before it; 2.5 MiB after the Keychain, App Group and settings steps |
| S4 | First into the plain app, then into the extension | **partly**: linked into the extension only; the app does not need the library before M4 |

## Measurements

- Extension memory at start, before and after the tunnel settings: `phys_footprint` 2.5 MiB,
  `os_proc_available_memory()` 47.5 MiB (run 1, no runtime); run 2 with the tokio runtime started: 2.4 MiB
  right after it and 2.5 MiB after the settings (`phys_footprint` counts touched pages, so idle worker stacks
  cost almost nothing). Their sum, 50.0 MiB, is the on-device confirmation of the
  extension limit that section 11.2 cites from Apple DTS as undocumented.
- Times from the system log (run 1): save 21:01:57, start command 21:02:06.67, `startTunnel` 21:02:06.87, settings
  applied 21:02:07.07, app message 21:02:50, stop (reason 1, user) 21:06:16.

## Consequences

- S3 and S4 pass: the iOS client of R1 is buildable and signable from this Linux machine, and Rust with
  ring and tokio runs inside the extension with a large margin under the memory limit. M4 is no longer blocked
  on the toolchain; the custom client's risk moves to S5 (GotaTun under load) and S6 (on-device behaviour).
- The per-bundle Keychain group is confirmed on the device, so the keys stay in the extension and the
  extension runs enrolment, as section 11.2 already says.
- Still open for S6: Keychain reads before first unlock, on-demand restart after a kill or reboot,
  sleep and wake, path changes, and jetsam reports (`idevicecrashreport`).
- The app is now SwiftUI (without the `State` macro, which the iOS 27 SDK on Linux cannot expand); section
  11.2's "UIKit app ... SwiftUI's `State` macro is unavailable" needs a decision-log row. DESIGN.md has
  another session's uncommitted edits, so the row is not written yet.
