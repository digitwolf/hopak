# Client platforms and OS integration with a Rust core

Research date: 2026-11-26. Assumed deployment: self-hosted, a handful of devices behind consumer NAT, one always-on Linux box, optional VPS, later multi-tenant. Findings that depend on this are marked "(small-team)".

Tags: `[verified: URL]` = primary source fetched today; `[memory]` = training knowledge, not re-checked; `[unverified]` = the fact-check pass tried and could not confirm it. A fact-check pass on 2026-11-26 re-fetched the load-bearing sources; its changes are listed in the log at the end. Crate versions, dates and licences marked "(crates.io, today)" or listed in crate tables come from `https://crates.io/api/v1/crates/<name>`, fetched today.

## 0. Headline findings

1. The production Rust cores checked on iOS (Firezone connlib, Mullvad GotaTun) run a **userspace** WireGuard data plane and read the **utun file descriptor directly**; libtelio offers userspace NepTUN next to kernel adapters.
2. Mullvad replaced wireguard-go with GotaTun on Android (2025.10, stable 2025-11-24) and on iOS (2026.7). The iOS switch is only days old: the 2026.7 changelog entry is undated (2026.6 is dated 2026-10-29), its last build tag `ios/2026.7-build4` sits on a commit of 2026-11-18, and the App Store today shows 2026.8 (released 2026-11-24) with the release note "Fixes for IPv6 handling in GotaTun" [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/ios/CHANGELOG.md] [verified: https://itunes.apple.com/lookup?id=1488466513]. Firezone deprecated its boringtun fork in favour of its own sans-IO `sanstun` [verified: https://github.com/firezone/sanstun/blob/main/README.md]. `boringtun` published nothing between 2023-07 and 2026-01. The WireGuard-crate choice is not settled.
3. iOS packet-tunnel memory is 50 MiB as measured by Apple DTS, undocumented and subject to change.
4. App Store guideline 5.4 allows VPN apps **on the App Store** only from **organization** accounts: the largest non-technical constraint for a one-person project. It restricts publishing, not building: the Network Extensions capability is available to every paid Apple Developer Program membership, individual included (not to free accounts) [verified: https://developer.apple.com/help/account/reference/supported-capabilities-ios].
5. rust-netlink is mid-transition to 1.0; UniFFI and hickory are pre-1.0 with breaking minors. Budget for churn.

## 1. Linux

**Daemon model.** `tailscaled.service` is `Type=notify`, runs as root, uses `RuntimeDirectory=tailscale` (socket `/run/tailscale/tailscaled.sock`), `StateDirectory=tailscale` mode 0700, `ExecStopPost=tailscaled --cleanup`, and has no sandboxing directives at all [verified: https://github.com/tailscale/tailscale/blob/main/cmd/tailscaled/tailscaled.service]. GotaTun's CLI drops privileges after start, needs `CAP_NET_ADMIN`, and documents that fwmark can no longer be set once privileges are dropped [verified: https://github.com/mullvad/gotatun/blob/main/README.md]. Minimum capabilities: `CAP_NET_ADMIN` (TUN, netlink) [memory]; `SO_MARK` needs `CAP_NET_ADMIN` or, since Linux 5.17, `CAP_NET_RAW` [verified: https://man7.org/linux/man-pages/man7/socket.7.html]; plus `CAP_NET_BIND_SERVICE` if a stub resolver binds port 53 [memory]. Sandboxing is hard because the agent writes sysctls, talks to D-Bus, may rewrite `/etc/resolv.conf` and may exec `nft`.

**Kernel versus userspace WireGuard.**

| Option | Crates (version, last publish, licence) | Notes |
|---|---|---|
| Kernel via generic netlink | `netlink-packet-wireguard` 0.5.1 (2026-11-04, MIT); `wireguard-uapi` 3.0.1 (2025-05-10, MIT); `defguard_wireguard_rs` 0.12.6 (2026-11-17, Apache-2.0); `wireguard-control` 2.0.0 (LGPL-2.1+) | Fastest. Kernel owns the UDP socket, so userspace cannot simply `recv` STUN/disco/relay frames on that port. It is not impossible, only awkward: NetBird's `sharedsock` opens raw sockets (`SOCK_RAW`, `IPPROTO_UDP`) with a BPF filter that passes only STUN packets, "meant to be used when sharing a port with some other process", Linux only [verified: https://github.com/netbirdio/netbird/blob/main/sharedsock/sock_linux.go]; libtelio's STUN provider has `WgStun` and `PlaintextStun` paths next to its native adapters [verified: https://github.com/NordSecurity/libtelio/blob/main/crates/telio-traversal/src/endpoint_providers/stun.rs]. Cost: raw-socket privilege and a second, Linux-only code path. |
| Userspace on TUN | `gotatun` 0.10.3 (2026-11-09, MPL-2.0); `boringtun` 0.7.1 (2026-05-01, BSD-3); `sanstun` 0.1.0 (2026-10-30, BSD-3-Clause as published; git `main` is an unreleased 0.2.0 under Apache-2.0, see section 6); NepTUN v3.0.7 (git only, BSD-3; libtelio pins tag v3.0.6) | Full control of the socket; same code as mobile. TUN device crates: `tun` 0.8.15 (2026-11-18, **WTFPL**; GotaTun's `tun` feature depends on it) and `tun-rs` 2.8.18 (2026-11-04, Apache-2.0; Windows, Linux, macOS, BSD, iOS, Android; TSO/GSO on Linux) [verified: https://github.com/mullvad/gotatun/blob/main/gotatun/Cargo.toml] [verified: https://github.com/tun-rs/tun-rs/blob/main/README.md]. |

Mullvad keeps both (`talpid-wireguard/src/wireguard_kernel`, `gotatun`, `wireguard_nt`) [verified: https://github.com/mullvad/mullvadvpn-app/tree/main/talpid-wireguard/src]. libtelio's `AdapterType` is `NepTUN | LinuxNativeWg | WindowsNativeWg | Custom(Arc<dyn Adapter>)` [verified: https://github.com/NordSecurity/libtelio/blob/main/crates/telio-wg/src/adapter.rs]. Firezone is userspace only [verified: https://github.com/firezone/firezone/blob/main/rust/Cargo.toml]. Tailscale uses userspace wireguard-go on Linux: its `go.mod` requires the `github.com/tailscale/wireguard-go` fork and no kernel-WireGuard control library [verified: https://github.com/tailscale/tailscale/blob/main/go.mod]. The `boringtun` README still opens with a warning that the project "is currently undergoing a restructuring" and that users should not rely on the master branch, only on the crates.io releases [verified: https://github.com/cloudflare/boringtun/blob/master/README.md].

**Routing-loop avoidance conventions.**

| Project | fwmark | Table | Rules |
|---|---|---|---|
| wg-quick | = table number, default 51820 (incremented if occupied) | same | `ip rule add not fwmark T table T`; `ip rule add table main suppress_prefixlength 0`; sets `net.ipv4.conf.all.src_valid_mark=1`; nft table `wg-quick-<if>` saves the mark into conntrack [verified: https://git.zx2c4.com/wireguard-tools/plain/src/wg-quick/linux.bash] |
| Tailscale | bypass `0x80000`, subnet-route `0x40000`, mask `0xff0000` | 52 | base 5200: +10 mark→main, +30 mark→default, +50 mark→unreachable, +70 all→table 52. Base moves to 1300 when mwan3 is detected [verified: https://github.com/tailscale/tailscale/blob/main/wgengine/router/osrouter/router_linux.go] [verified: https://github.com/tailscale/tailscale/blob/main/tsconst/linuxfw.go] |
| Firezone | `FIREZONE_MARK` | `0x2021fd00/01/02` | priorities 100/200/300 through `rtnetlink::RuleAddRequest` [verified: https://github.com/firezone/firezone/blob/main/rust/libs/bin-shared/src/tun_device_manager/linux.rs] |

Tailscale's own comment says the four rules exist only because old kernels and busybox lack "not fwmark" [verified: router_linux.go as above]. `rtnetlink` 0.24.0 (2026-11-04, MIT) has `addr`, `link`, `route`, `rule`, `neighbour`, `traffic_control` modules [verified: https://github.com/rust-netlink/rtnetlink/tree/main/src]; `netlink-packet-route` stable is 0.34.0 with 1.0.0-rc2 published 2026-11-15 [verified: https://crates.io/api/v1/crates/netlink-packet-route].

**Firewall.**

| Crate | Version / date / licence | Mechanism |
|---|---|---|
| `nftables` | 0.6.3 / 2025-08-15 / MIT OR Apache-2.0 | nftables JSON API (libnftables-json); needs nftables 0.9.3 or newer at runtime [verified: https://github.com/nftables-rs/nftables-rs/blob/main/README.md]; applied by spawning the `nft` executable from `PATH` (`Command::new`) [verified: https://github.com/nftables-rs/nftables-rs/blob/main/src/helper.rs] |
| `rustables` | 0.9.0 / 2026-09-21 / **GPL-3.0-or-later** | netlink, pure Rust; licence rules it out for a permissive or commercial core |
| `nftnl` | 0.9.4 / 2026-08-11 / MIT OR Apache-2.0 | Mullvad; used for their `inet mullvad` table with fwmark and cgroup2 split tunnelling [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-core/src/firewall/linux.rs]. The crate describes itself as a "Safe abstraction for `libnftnl`" [verified: https://github.com/mullvad/nftnl-rs/blob/main/README.md], and the C library `libnftnl` is **GPL-2.0-or-later** [verified: https://metadata.ftp-master.debian.org/changelogs/main/libn/libnftnl/unstable_copyright], so the crate's MIT/Apache tag does not make the linked result permissive |

Coexistence rule: own one `inet` table, never flush the ruleset. In nftables an `accept` is not final when a later base chain sits on the same hook, while "drops take immediate effect, with no further rules or chains being evaluated" [verified: https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains]. So a `drop` in any other base chain (Docker's FORWARD policy, ufw, firewalld [memory]) still wins, and a subnet router cannot fix forwarding from its own table alone. Tailscale documents that firewalld needs `firewall-cmd --permanent --add-masquerade` [verified: https://tailscale.com/docs/features/subnet-routers.md].

**DNS.** Tailscale selects one of `direct`, `systemd-resolved`, `network-manager`, `debian-resolvconf`, `openresolv`; it pings `org.freedesktop.resolve1` over D-Bus, distrusts a resolv.conf that merely mentions resolved, and special-cases NetworkManager before 1.26.6 [verified: https://github.com/tailscale/tailscale/blob/main/net/dns/manager_linux.go]. Mullvad has `systemd_resolved.rs`, `network_manager.rs`, `resolvconf.rs`, `static_resolv_conf.rs` [verified: https://github.com/mullvad/mullvadvpn-app/tree/main/talpid-dns/src/linux]. Firezone supports only `SystemdResolved` (by shelling out to `resolvectl`), `EtcResolvConf` and `Disabled` [verified: https://github.com/firezone/firezone/blob/main/rust/libs/bin-shared/src/dns_control/linux.rs]. resolved's per-link methods are `SetLinkDNS`, `SetLinkDomains`, `SetLinkDefaultRoute`, `RevertLink` [verified: https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html]; split DNS is a routing-only domain in `SetLinkDomains`: each domain carries a boolean, `false` for a search domain and `true` for use "just as a routing domain" [verified: same page]. `zbus` is 6.5.0 (MIT); Firezone still pins 5.15 [verified: Firezone Cargo.toml as above].

**Network-change detection.** `netwatch` 0.20.2 (n0, MIT/Apache) has `linux.rs`, `bsd.rs`, `windows.rs`, `android.rs` back ends [verified: https://github.com/n0-computer/net-tools/tree/main/netwatch/src/netmon]. Tailscale re-adds its ip rules when it sees them deleted via netlink [verified: router_linux.go as above].

**Forwarding.** Subnet routers need `net.ipv4.ip_forward=1` and `net.ipv6.conf.all.forwarding=1`; Tailscale SNATs by default and recommends `ethtool -K $NETDEV rx-udp-gro-forwarding on rx-gro-list off` [verified: https://tailscale.com/docs/features/subnet-routers.md] [verified: https://tailscale.com/docs/reference/best-practices/performance.md].

**CLI IPC.** Unix socket in the runtime directory; authorize with `SO_PEERCRED` (root or an "operator" uid) [memory].

## 2. iOS

| Topic | Fact |
|---|---|
| Extension type | `NEPacketTunnelProvider` app extension, iOS 9+; per-app mode needs a managed device [verified: https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment.md] |
| Entitlement | `com.apple.developer.networking.networkextension` = `packet-tunnel-provider` [verified: https://developer.apple.com/tutorials/data/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension.json] |
| Memory | Apple DTS measured 50 MiB for packet tunnel on iOS 16.0 and wrote "the limits are unchanged on iOS 26" (Oct 2025); a 2017 community post in the same thread reports 15 MiB on iOS 10; DTS: do not hard-code, may be lower on old devices [verified: https://developer.apple.com/forums/thread/73148?page=2] |
| Review | 5.4: VPN apps "must utilize the NEVPNManager API and may only be offered by developers enrolled as an organization"; no selling or disclosing data; licence info where a territory requires one; non-compliant apps are also "blocked from installing via alternative distribution" [verified: https://developer.apple.com/app-store/review/guidelines/] |
| Who can build | The Network Extensions capability is available to Apple Developer Program (paid; individual or organization) and Enterprise memberships, not to free "Apple Developer" accounts [verified: https://developer.apple.com/help/account/reference/supported-capabilities-ios]. So an individual with a paid membership can sign a packet-tunnel extension for registered devices. Guideline 5.4 is an App Review rule (App Store and, per its last sentence, alternative distribution); development and ad hoc installs do not pass App Review, so it does not reach them (inference from the two sources, not an Apple statement). Device-count and profile-lifetime limits for such installs: [unverified]. TestFlight: internal testers are "up to 100 members of your development team"; external testers need a first build "approved by App Review for TestFlight" [verified: https://developer.apple.com/testflight/]; whether an individual account can use either for a VPN app is [unverified] |

**Packet path.** The documented API is `packetFlow` (`NEPacketTunnelFlow` read/write of packet arrays) [verified: https://developer.apple.com/tutorials/data/documentation/networkextension/nepackettunnelflow.json]. Everyone ships the undocumented alternative: WireGuardKit scans fds 0...1024 with `getpeername` and `CTLIOCGINFO` for `com.apple.net.utun_control`, then calls `wgTurnOn(config, fd)`; it also uses `wgBumpSockets`, `wgDisableSomeRoamingForBrokenMobileSemantics` and `NWPathMonitor` [verified: https://github.com/WireGuard/wireguard-apple/blob/master/Sources/WireGuardKit/WireGuardAdapter.swift]. The mirror's last commit on `master` is 2023-02-15 [verified: https://github.com/WireGuard/wireguard-apple]. Firezone's `tun-apple` crate takes that fd, raises `SO_RCVBUF` to 2 MiB on iOS (8 MiB on macOS) and uses batched `recvmsg_x`/`sendmsg_x` with a per-packet fallback [verified: https://github.com/firezone/firezone/blob/main/rust/libs/connlib/tun-apple/src/lib.rs]. Mullvad `dup()`s the fd, registers it with tokio `AsyncFd` and handles the 4-byte address-family header [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/mullvad-ios/src/tunnel_adapter/tun_device.rs].

**Rust in the extension.**

| Product | How |
|---|---|
| Mullvad | iOS 2026.7 "Replace WireGuardGo with GotaTun" (entry undated; App Store version today is 2026.8, released 2026-11-24, minimum iOS 17.0, release note "Fixes for IPv6 handling in GotaTun" [verified: https://itunes.apple.com/lookup?id=1488466513]); `mullvad-ios` staticlib, UniFFI (workspace pins 0.31.2), smoltcp 0.13, tokio **multi-thread** runtime built with `Builder::new_multi_thread().enable_all()`, so the default one worker per core [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/ios/CHANGELOG.md] [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/mullvad-ios/Cargo.toml] [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/mullvad-ios/src/lib.rs] |
| Firezone | `client-ffi` crate builds `libconnlib` (staticlib + cdylib), UniFFI 0.31; mimalloc is used "everywhere except iOS, where the Network Extension memory cap makes mimalloc's retained pages risky" [verified: https://github.com/firezone/firezone/blob/main/rust/client-ffi/Cargo.toml] |
| NordVPN | libtelio cdylib, UniFFI 0.28.3, NepTUN, tokio `full`; GPL-3.0 [verified: https://github.com/NordSecurity/libtelio/blob/main/Cargo.toml] |
| Cloudflare WARP | boringtun: its README says it "is successfully deployed on millions of iOS and Android consumer devices" and links the 1.1.1.1 apps [verified: https://github.com/cloudflare/boringtun/blob/master/README.md]; since December 2024 MASQUE is being rolled out "as the preferred protocol over WireGuard" [verified: https://blog.cloudflare.com/masque-now-powers-1-1-1-1-and-warp-apps-dex-available-with-remote-captures/] |
| Tailscale | Go; keeps gVisor TCP buffers at defaults on iOS "to not increase pressure towards the NetworkExtension memory limit" [verified: https://github.com/tailscale/tailscale/blob/main/wgengine/netstack/netstack_tcpbuf_ios.go] |

Mullvad reported that wireguard-go caused over 85% of Android crashes and that the crash rate fell from 0.40% to 0.01% with GotaTun [verified: https://mullvad.net/en/blog/announcing-gotatun-the-future-of-wireguard-at-mullvad-vpn].

**Bindings.** (crates.io, today)

| Tool | Version / date | Assessment |
|---|---|---|
| `uniffi` | 0.33.0 / 2026-11-25, MPL-2.0 | Swift and Kotlin from one definition; foreign-implemented traits (`#[uniffi::export(with_foreign)]`); README: production-ready but "a long way from a 1.0" [verified: https://github.com/mozilla/uniffi-rs/blob/main/README.md]. Used by all three cores. |
| `swift-bridge` | 0.1.59 / 2026-01-06 | Swift only; slow cadence. |
| `cbindgen` | 0.29.4 / 2026-06-09 | C header only. |

**On-demand and lifecycle.** `NEOnDemandRule` subclasses match interface type, DNS search domains or DNS servers; first match wins [verified: https://developer.apple.com/tutorials/data/documentation/networkextension/neondemandrule.json]. `includeAllNetworks` always exempts DHCP, captive-portal and some cellular traffic [verified: https://developer.apple.com/tutorials/data/documentation/networkextension/nevpnprotocol/includeallnetworks.json]. `NEDNSSettings.matchDomains` gives split DNS; an empty string makes it the default resolver [verified: https://developer.apple.com/tutorials/data/documentation/networkextension/nednssettings/matchdomains.json]. A forum thread is titled "sleepWithCompletionHandler: and wake methods are called with high frequency" [search-result title only, page blocked to curl: https://developer.apple.com/forums/thread/737280]. I found no Apple-documented keepalive budget; timers do not run while the device sleeps, so `PersistentKeepalive=25` is only honoured while awake [memory].

**Without a Mac.** `xtool` 2.0.0-beta.2 (MIT, 2026-11-25) builds, signs and installs SwiftPM iOS apps on Linux/WSL and documents app extensions with a widget example [verified: https://github.com/xtool-org/xtool] [verified: https://github.com/xtool-org/xtool/blob/main/Documentation/xtool.docc/Appex.md]. Not confirmed: a packet-tunnel extension built this way, or App Store upload from Linux. `apple-codesign` (rcodesign) is 0.29.0, last released 2024-11-29 [verified: https://crates.io/api/v1/crates/apple-codesign]. Plan on a macOS CI runner.

## 3. Android

- `VpnService.Builder.establish()` returns a `ParcelFileDescriptor`; `protect()` keeps "your app's tunnel socket outside of the system VPN"; one VPN per user or profile; `prepare()` consent [verified: https://developer.android.com/develop/connectivity/vpn].
- Always-on VPN from Android 7.0, opt-out metadata `android.net.VpnService.SUPPORTS_ALWAYS_ON` from 8.1, lockdown "Block connections without VPN" [verified: same].
- Per-app: allowed list **or** disallowed list, never both; set before `establish()`; changing it means a new interface [verified: same]. `setMetered` (API 29) defaults to metered for apps targeting Q+ [verified: https://developer.android.com/reference/android/net/VpnService.Builder.md.txt].
- Foreground service required on API 26+; type `systemExempted` is allowed for VPN apps [verified: https://developer.android.com/develop/background-work/services/fgs/service-types.md.txt].
- Doze suspends network, ignores wake locks, defers alarms; `setExactAndAllowWhileIdle` fires at most once per nine minutes per app; VPN is not in the "acceptable exemption" table [verified: https://developer.android.com/training/monitoring-device-state/doze-standby]. The docs do not say whether an active VPN is exempt.
- Firezone's pattern: `connect_android(config, protect_socket: Arc<dyn ProtectSocket>)`; Kotlin implements the trait and a socket factory calls it for every UDP/TCP socket; `set_tun(fd)` hands over the TUN [verified: https://github.com/firezone/firezone/blob/main/rust/client-ffi/src/lib.rs]. Mullvad uses a hand-written `mullvad-jni` crate [verified: https://github.com/mullvad/mullvadvpn-app]. `jni` 0.22.4, `cargo-ndk` 4.1.2 (crates.io, today).
- Google Play has its own VPN rule, with no organization-account condition in the text read today: only apps that "have VPN as their core functionality" (plus listed exceptions) may use `VpnService`; they must document the use in the store listing, complete a declaration form, and "encrypt the data from the device to the VPN tunnel endpoint" [verified: https://support.google.com/googleplay/android-developer/answer/12564964].

## 4. macOS

| Packaging | Since | Distribution | Notes |
|---|---|---|---|
| NE app extension | 10.11 | Mac App Store only | Sandboxed; dies at logout [verified: TN3134 as above] |
| NE system extension | 10.15 | Developer ID direct distribution **or** the Mac App Store: TN3134 says a macOS row without "App Store only" "supports both" [verified: TN3134 as above]; notarization requirement [unverified] | Entitlement value `packet-tunnel-provider-systemextension`; user approval [verified: entitlement doc as above] |
| Root daemon on `utun` | any | pkg/Homebrew | No NE; open-source `tailscaled`, Mullvad daemon, GotaTun CLI (`utun[0-9]+`) |

Tailscale recommends its system-extension build: more features and "not subject to limitations imposed on apps distributed through the App Store" [verified: https://tailscale.com/docs/concepts/macos-variants]. DNS for a daemon: tailscaled writes `/etc/resolver/$SUFFIX` for split DNS and drives `scutil` for global DNS [verified: https://github.com/tailscale/tailscale/blob/main/net/dns/manager_darwin.go]; Mullvad uses `SCDynamicStore` on `State:/Network/Service/.*/DNS` through the `system-configuration` crate (Mullvad's lockfile has 0.7.0; crates.io latest is 0.8.0) [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-dns/src/macos.rs] [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/Cargo.lock]. Firezone's Rust `dns_control` for macOS is "Not implemented" [verified: https://github.com/firezone/firezone/blob/main/rust/libs/bin-shared/src/dns_control/macos.rs]; its Apple client sets DNS through NE settings [memory].

## 5. Windows

| | Wintun | WireGuardNT |
|---|---|---|
| What | L3 TUN driver | In-kernel WireGuard, Windows 10/11, amd64/x86/arm64 |
| Current | 0.14.1; zip unchanged since 2021-10 | SDK `wireguard-nt-1.1.zip` |
| Licence | GPLv2 source; signed DLLs under a more permissive licence and "the only supported way of distributing" | GPLv2 source; prebuilt `wireguard.dll` permissive; do not ship drivers named "WireGuard" |
| Source | [verified: https://www.wintun.net/] | [verified: https://git.zx2c4.com/wireguard-nt/plain/README.md] |

Rust bindings (crates.io, today): `wintun` 0.5.1 (2025-01-29), `wintun-bindings` 0.7.40 (2026-08-17, used by GotaTun), `wireguard-nt` 0.5.0 (2024-08-10, stale), `tun-rs` 2.8.18, `windows` 0.62.2, `windows-service` 0.8.1 (Mullvad), `wfp` 0.3.0 (Mullvad, 2026-11-02), `winreg` 0.56.0. Mullvad loads `wireguard.dll` itself with `LoadLibraryExW` [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-wireguard/src/wireguard_nt/mod.rs]; libtelio uses its own wrapper `wireguard-nt-rust-wrapper` v1.6.0 [verified: https://github.com/NordSecurity/libtelio/blob/main/crates/telio-wg/Cargo.toml]; Firezone uses `wintun` 0.5.1 [verified: https://github.com/firezone/firezone/blob/main/rust/Cargo.lock].

**DNS.** NRPT rules live under `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{GUID}` (values `Name`, `GenericDNSServers`, `ConfigOptions`=0x8, `Version`), or the Group Policy path when GP is in use; at most 50 domains per rule; rules survive a crash and can block reaching the coordinator, so delete them at start-up [verified: https://github.com/tailscale/tailscale/blob/main/net/dns/nrpt_windows.go]. Firezone uses NRPT only, through `winreg`, then `ipconfig /flushdns` [verified: https://github.com/firezone/firezone/blob/main/rust/libs/bin-shared/src/dns_control/windows.rs].

**Firewall.** Mullvad's `talpid-winfw` uses two WFP sublayers (baseline permit/block, then DNS) and swaps to persistent and boot-time filters when shutting down blocked [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-winfw/README.md]. A mesh needs far less: allow inbound on the tunnel adapter [memory]. Service model: SCM service as LocalSystem plus unprivileged UI over a named pipe [memory].

## 6. Sharing one core

| | Firezone connlib | Mullvad | libtelio |
|---|---|---|---|
| Core | `tunnel` event loop = platform TUN + sans-IO state (`tunnel-proto`, `snownet`, `sanstun`) + UDP sockets | `talpid-*` crates + `mullvad-daemon`; iOS has a separate `mullvad-ios` crate | one cdylib, `telio-*` crates |
| Platform seams | `tun` trait with `tun-linux/-apple/-android/-windows`; `socket-factory`; desktop-only `bin-shared` (`dns_control`, `network_changes`, `tun_device_manager`) | `talpid-routing`, `talpid-dns`, `talpid-net`, `talpid-windows`, `talpid-macos`, `talpid-dbus` | `telio-wg` adapter, `telio-sockets` protector per OS, `telio-network-monitors`, `telio-dns`, `telio-firewall` |
| Threads | named threads `fz-eventloop`, `fz-tun-rx/tx`, `fz-udp-v4/v6`, `fz-crypto-{i}`, `fz-portal`, `fz-dns`, each a current-thread runtime, bounded channels | tokio multi-thread (iOS runtime, `talpid-wireguard`) | tokio `full` |
| Sources | [verified: https://github.com/firezone/firezone/blob/main/CLAUDE.md] [verified: https://github.com/firezone/firezone/blob/main/rust/libs/async-runtime/src/lib.rs] | [verified: https://github.com/mullvad/mullvadvpn-app] | [verified: https://github.com/NordSecurity/libtelio/tree/main/crates] |

`sanstun` is "fully sans-IO, including time and RNG seeds", with no internal buffering or locks; cryptokey routing and inner-packet validation are the caller's job, and the README states it "has not received a formal security audit" [verified: https://github.com/firezone/sanstun/blob/main/README.md]. The licence difference is a re-licence, not an error: the published 0.1.0 (tag `v0.1.0`, 2026-10-30) is BSD-3-Clause; about ninety minutes later the commit "license under Apache-2.0 with boringtun's notice (#141)" switched `main` to Apache-2.0 with a `NOTICE.txt` that keeps boringtun's BSD-3 text [verified: https://github.com/firezone/sanstun/commits/main/LICENSE] [verified: https://github.com/firezone/sanstun/blob/main/NOTICE.txt]. `main` is now an unreleased 0.2.0 with breaking API changes (batched encrypt/decrypt), and Firezone itself builds from it: its workspace asks for `sanstun = "0.2.0"` and patches crates.io to `git ... branch = "main"` [verified: https://github.com/firezone/sanstun/blob/main/CHANGELOG.md] [verified: Firezone Cargo.toml as above]. What Firezone ships is therefore not what crates.io offers today.

Other Rust code bases worth reading that the first pass missed (all fetched today):

| Project | Status | Relevance |
|---|---|---|
| `tailscale-rs` (crate `tailscale` 0.7.1, 2026-11-06, BSD-3-Clause) | Official Tailscale library, "work-in-progress", no compatibility guarantees; Linux x86_64/ARM64, macOS ARM64, Windows x86_64; Android and iOS listed as unsupported; no MagicDNS, subnet routers or exit nodes yet [verified: https://github.com/tailscale/tailscale-rs/blob/main/README.md] | Permissively licensed Rust reference for control client, DERP, disco and netcheck (crates `ts_control`, `ts_derp`, `ts_disco_protocol`, `ts_netcheck`). It offers TCP/UDP sockets on a `smoltcp` netstack (tsnet style) and wrote its own `ts_tunnel`, "a partial implementation of the WireGuard specification", instead of using an existing WireGuard crate [verified: https://github.com/tailscale/tailscale-rs/blob/main/ARCHITECTURE.md]. Little OS route/DNS integration to borrow yet. |
| EasyTier v2.7.1 (2026-11-16, LGPL-3.0, about 15k stars) | Rust mesh VPN for Windows, macOS, Linux, FreeBSD, Android [verified: https://github.com/EasyTier/EasyTier/blob/main/README.md] | Has a Tauri plugin `tauri-plugin-vpnservice` (with `android` and `ios` directories) and a "WireGuard portal" for stock clients (section 8). Depends on forks: `tun-easytier` and `boringtun-easytier` 0.6.1 [verified: https://github.com/EasyTier/EasyTier/blob/main/easytier/Cargo.toml]. |
| innernet v2.0.0 (2026-07-02, MIT) | Rust; expects WireGuard "either via kernel support (Linux 5.6 and later or OpenBSD 6.8 and later) or by installing the wireguard-go userspace implementation"; officially tested on Linux and macOS only; home of the `wireguard-control` crate (which is LGPL-2.1-or-later) [verified: https://github.com/tonarino/innernet/blob/main/README.md] | Reference for driving an external WireGuard back end from Rust. |

Licences of the three reference cores differ and decide what may be copied: Firezone's Rust workspace is Apache-2.0, Mullvad's app workspace (`talpid-*`, `mullvad-*`) is **GPL-3.0-or-later**, libtelio is GPL-3.0-only; Mullvad's stand-alone crates (`gotatun` MPL-2.0; `nftnl`, `wfp`, `windows-service`, `system-configuration` MIT OR Apache-2.0) are separate [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/Cargo.toml] [verified: Firezone Cargo.toml as above].

On mobile, routes and DNS are applied by Swift/Kotlin (`setTunnelNetworkSettings`, `VpnService.Builder`); the Rust core only emits desired state. Illustrative seam:

```rust
trait Tun        { fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize>; fn send(&mut self, pkt: &[u8]) -> io::Result<()>; }
trait SocketFactory { fn udp(&self, bind: SocketAddr) -> io::Result<UdpSocket>; } // Android: calls protect()
trait OsConfig   { fn apply(&self, cfg: &Desired) -> Result<()>; }               // addrs, routes, DNS
trait NetMonitor { fn changes(&self) -> impl Stream<Item = LinkChange>; }
trait KeyStore   { fn load(&self) -> Result<Option<Secret>>; fn store(&self, k: &Secret) -> Result<()>; }
```

**Runtime.** Tokio's multi-thread default is one worker per core and up to 512 blocking threads [verified: https://docs.rs/tokio/latest/tokio/runtime/struct.Builder.html]. I found no published memory numbers for either flavour inside an extension. Firezone's choice (named threads, current-thread runtimes, bounded channels, system allocator on iOS) is the conservative one; Mullvad shows multi-thread also fits.

## 7. In-mesh DNS

`hickory-proto`, `hickory-resolver`, `hickory-server`, `hickory-net` are all 0.26.4 (2026-11-24, MIT OR Apache-2.0). Release 0.26.0 (2026-04-16) moved transports into the new `hickory-net`, folded `hickory-client` into it and `hickory-recursor` into `hickory-resolver` (feature `recursor`); 0.27 is expected "quite a bit sooner" [verified: https://github.com/hickory-dns/hickory-dns/releases/tag/v0.26.0]. `hickory-server` supports authoritative, forwarding and stub roles with DoT/DoQ/DoH [verified: https://docs.rs/hickory-server/latest/hickory_server/].

In practice Firezone uses `hickory-resolver` only for upstream lookups and wrote small crates for the packet path (`dns-types`, `l4-udp-dns-server`, `l4-tcp-dns-server`, `dns-over-tcp`, `bootstrap-dns-client`, `tunnel-bypass-resolver`) [verified: Firezone Cargo.toml as above]. libtelio pins a fork of hickory-server (`NordSecurity/trust-dns` v3.0.3) [verified: https://github.com/NordSecurity/libtelio/blob/main/crates/telio-dns/Cargo.toml]. Mullvad does use upstream `hickory-server` 0.26.1 (feature `resolver`) for a macOS-only "forwarding DNS resolver" in `talpid-core/src/resolver.rs` (blocked state answers captive-portal names, forwarding state relays to configured servers) [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/Cargo.toml] [verified: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-core/src/resolver.rs], so one of the three cores runs upstream hickory-server in production, on a local socket rather than in the tunnel packet path.

Tailscale's model: names `<machine>.<tailnet>.ts.net`, search domain added automatically [verified: https://tailscale.com/docs/features/magicdns.md]; resolver at 100.100.100.100 (`TailscaleServiceIPString`; IPv6 `fd7a:115c:a1e0::53`) [verified: https://github.com/tailscale/tailscale/blob/main/net/tsaddr/tsaddr.go].

| OS | Pointing the system at the resolver |
|---|---|
| Linux | resolved `SetLinkDNS` + `SetLinkDomains` on the tunnel link; else NetworkManager, resolvconf, or rewrite `/etc/resolv.conf` |
| macOS/iOS (NE) | `NEDNSSettings` with `matchDomains` |
| macOS daemon | `/etc/resolver/<suffix>` or `SCDynamicStore` |
| Android | `addDnsServer` + `addSearchDomain`; the `VpnService.Builder` reference lists no per-domain DNS method, so the resolver must forward everything [verified: https://developer.android.com/reference/android/net/VpnService.Builder.md.txt] |
| Windows | NRPT rule per suffix |

Hard parts: (a) capture the pre-VPN system resolvers before overriding them, as Firezone does [verified: dns_control/linux.rs as above]; (b) the coordinator hostname must resolve without the mesh resolver; (c) answering queries to a sentinel tunnel IP inside the engine avoids binding port 53 and works the same on mobile, but puts a UDP/TCP DNS responder in the packet path.

## 8. Subnet routers, exit nodes, stock-client spokes

Subnet router and exit node are one mechanism: advertise prefixes, coordinator approves, peers add them to AllowedIPs. Linux prerequisites are in section 1; on macOS Tailscale enables forwarding automatically when routes are advertised [verified: https://tailscale.com/docs/features/subnet-routers.md].

Stock-client spoke: Netmaker calls this "Remote Access Gateway/Clients" and offers a downloadable config or QR code [verified: https://docs.netmaker.io/docs/features/remote-access-gateways-and-clients]. EasyTier, a Rust mesh, has the same feature as a "WireGuard portal": a node "can act as a WireGuard server, allowing any device with a WireGuard client (including iOS and Android) to access the EasyTier network", implemented with a boringtun fork behind a `wireguard` cargo feature [verified: https://github.com/EasyTier/EasyTier/blob/main/README.md] [verified: https://github.com/EasyTier/EasyTier/blob/main/easytier/Cargo.toml]. Mechanics [memory]: the gateway terminates plain WireGuard on a fixed, publicly reachable UDP port; the `.conf` carries `PrivateKey`, `Address`, `DNS`, the gateway's `PublicKey`, `Endpoint`, `AllowedIPs` = mesh prefix, `PersistentKeepalive = 25`; mesh nodes route the spoke's /32 via the gateway like a subnet route. Limits: no NAT traversal (needs the VPS or a port forward), no key rotation, ACLs only at the gateway, private key generated server-side unless the user supplies a public key. `qrcode` is 0.15.0 (2026-11-19).

## 9. Private-key storage

| Platform | Mechanism | Crates (crates.io, today) | Caveat |
|---|---|---|---|
| Linux | file in `StateDirectory` 0700; `LoadCredentialEncrypted=` with key from TPM2 and/or `/var/lib/systemd/credential.secret`, exposed in `$CREDENTIALS_DIRECTORY`, non-swappable [verified: https://raw.githubusercontent.com/systemd/systemd/main/docs/CREDENTIALS.md] | `tss-esapi` 7.7.0 (8.0.0-alpha.4) | Credentials are read-only inputs; the agent still has to persist a generated key |
| Apple | Keychain item in an access group shared by app and extension; an app-group name can serve as the keychain access group [verified: https://developer.apple.com/tutorials/data/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps.json] | `security-framework` 3.7.0, `apple-native-keyring-store` 1.0.3 | Secure Enclave "works only with NIST P-256" [verified: https://developer.apple.com/tutorials/data/documentation/security/protecting-keys-with-the-secure-enclave.json], so a Curve25519 key can only be wrapped |
| Android | Keystore-wrapped AES key encrypting the WG key [memory] | `android-native-keyring-store` 1.0.0 | |
| Windows | DPAPI machine scope or TPM [memory] | `windows-dpapi` 0.2.0, `windows-native-keyring-store` 1.1.0 | |
| Any | | `keyring` 4.2.0 is now a thin wrapper; real API is `keyring-core` 1.1.0 plus one store crate per platform [verified: https://github.com/open-source-cooperative/keyring-rs/blob/main/README.md]; `zeroize` 1.9.2, `secrecy` 0.10.3 | Desktop secret services need a user session |

Cautionary data point: Tailscale enabled TPM state encryption by default in 1.90.2, then made it opt-in again on Linux and Windows from 1.92.5; after a TPM reset the state file can no longer be decrypted [verified: https://tailscale.com/docs/features/secure-node-state-storage.md].

## 10. Updates and version skew

- Tailscale uses one monotonically increasing integer, `CurrentCapabilityVersion` (152 today), with a dated changelog comment per bump [verified: https://github.com/tailscale/tailscale/blob/main/tailcfg/tailcfg.go]. Headscale supports the latest 10 minor releases, `MinSupportedCapabilityVersion = 116` [verified: https://github.com/juanfont/headscale/blob/main/hscontrol/capver/capver_generated.go].
- Tailscale auto-update reuses the install mechanism (package manager, store), is optional per device (on by default for new tailnets), and applies even when disconnected [verified: https://tailscale.com/docs/features/client/update.md]. Mullvad has its own `mullvad-update` and `installer-downloader` [verified: https://github.com/mullvad/mullvadvpn-app].
- Crates (crates.io, today): `self_update` 1.3.3, `axoupdater` 0.10.3, `tough` 0.24.0 (TUF).

## 11. Testing

| Harness | Mechanism | Fit |
|---|---|---|
| `patchbay` 0.8.0 (n0, published today) | netns + veth + nftables NAT + `tc`, unprivileged via user namespaces, Rust builder API, router presets (`Home`, `Public`, `Corporate`, ...) [verified: https://github.com/n0-computer/patchbay/blob/main/README.md] | Best match for real-binary NAT tests; young (47 stars) |
| iroh `chuck/netsim` | mininet/OVS, Python, root; last push 2026-03; iroh now has `cfg(skip_patchbay)` [verified: https://github.com/n0-computer/chuck] [verified: https://github.com/n0-computer/iroh/blob/main/Cargo.toml] | Apparently superseded by patchbay |
| Tailscale `natlab/vnet` + `vmtest` | userspace virtual internet on gVisor; NAT types `one2one`, `easy`, `easyaf`, `hard`; QEMU VMs (`vmtest`, incl. `tailmac.go`) [verified: https://github.com/tailscale/tailscale/tree/main/tstest/natlab] | Reference for NAT taxonomy |
| libtelio `nat-lab` | docker-compose + pytest, Windows VM [verified: https://github.com/NordSecurity/libtelio/blob/main/nat-lab/README.md] | |
| Firezone `tests/simulation` + `tests/fuzz` | deterministic in-process simulation of clients, gateways, relays and portal against a model, driven by AFL++ with IJON; corpora committed [verified: https://github.com/firezone/firezone/blob/main/rust/tests/fuzz/README.md] | Needs a sans-IO core |
| `turmoil` 0.7.2 | now a family: `turmoil`, `turmoil-net`, `turmoil-fs` [verified: https://github.com/tokio-rs/turmoil/blob/main/README.md] | Control plane only |

Fuzz/property crates (crates.io, today): `libfuzzer-sys` 0.4.13, `arbitrary` 1.5.0, `proptest` 1.12.0, `bolero` 0.13.7. GotaTun has a third-party audit by Assured, performed 2026-01-19 to 2026-02-15 and dated 2026-02-17: no major vulnerabilities, two low findings, nine notes; the CLI, the DAITA code and external dependencies were out of scope. It covers the code before 0.3.0 (the fix for one finding "was part of the 0.3.0 release", published 2026-02-24); 20 of the 24 versions on crates.io, including the switch from BSD-3-Clause to MPL-2.0 at 0.4.1 (2026-03-11) and everything iOS ships, came after the audit window [verified: https://github.com/mullvad/gotatun/blob/main/audits/2026-02-17-Assured.md] [verified: https://crates.io/api/v1/crates/gotatun]. Packet tunnels need real iOS devices [memory].

## Recommendations for our design

1. **One userspace, sans-IO engine on every platform; kernel WireGuard only as a later Linux/Windows fast path.** The reference cores converged here, it is the only shape that fits an iOS extension, and it enables deterministic simulation. The fast path is not ruled out by NAT traversal: NetBird shares the kernel's port through raw sockets with a BPF STUN filter (section 1), but that is a second, Linux-only code path needing raw-socket privilege, so it stays "later".
2. **Start with Linux daemon + Android + a stock-WireGuard spoke for the iPhone; treat the iOS extension as a second step that does not wait for an organization account** (small-team). *(Rewritten by the fact-check.)* Guideline 5.4 blocks an individual from listing a VPN app on the App Store, but the Network Extensions capability is available to any paid Apple Developer Program membership, so the owner can sign a packet-tunnel extension for the team's own registered devices. The spoke still gives iPhone connectivity on day one via the VPS or home box and stays useful for devices that cannot run our app (EasyTier and Netmaker both ship the same feature). The organization account is needed only for public distribution, which is a multi-tenant-service concern. Unverified: device-count and profile-expiry limits of non-App-Store installs, and TestFlight for individuals.
3. **Evaluate `gotatun` first, `sanstun` second, `boringtun` third, and plan to re-run the comparison before committing.** *(Reasoning corrected by the fact-check.)* GotaTun ships on Android (a year) and iOS (days: 2026.7/2026.8, with an IPv6 fix release already), is MPL-2.0 (file-level copyleft), and publishes often (24 versions in 12 months). Its audit is real but covers pre-0.3.0 code, so "audited" does not describe 0.10.3; its `tun` feature pulls the WTFPL-licensed `tun` crate, avoidable by supplying our own TUN. `sanstun` has the cleaner sans-IO API, but crates.io has only 0.1.0 (BSD-3-Clause) while Firezone runs an unreleased, API-breaking 0.2.0 from git `main` (Apache-2.0), and it has no audit; depending on it today means a git dependency or an API that is already superseded. `boringtun` 0.7.1 is released but its README still warns of restructuring. Hide the choice behind our own trait. `tailscale-rs` wrote its own partial WireGuard (`ts_tunnel`) instead of adopting any of the three, which is a further sign that none is the obvious default.
4. **Platform seams as traits (`Tun`, `SocketFactory`, `OsConfig`, `NetMonitor`, `KeyStore`); on mobile the host language implements them through UniFFI.** Pin the UniFFI version.
5. **Linux: `rtnetlink`; one inverted-fwmark rule plus a dedicated table; our own `inet` nft table via the `nftables` JSON crate; DNS back ends in the order systemd-resolved (zbus), resolv.conf, NetworkManager.** Licence hygiene decides the firewall crate: `rustables` is GPL-3.0-or-later, and `nftnl` (MIT/Apache) links the GPL-2.0-or-later C library `libnftnl`, so for a permissive core the `nftables` JSON crate is the only one of the three that links no GPL code; its price is a runtime dependency on the `nft` binary (0.9.3 or newer) and a process spawn per change. Do not copy code from libtelio (GPL-3.0-only) or from Mullvad's `talpid-*` crates (GPL-3.0-or-later); read them as references only. Firezone (Apache-2.0), Tailscale and `tailscale-rs` (BSD-3-Clause) are the copyable ones.
6. **Named threads with current-thread tokio runtimes and bounded queues; system allocator on iOS.** Treat 50 MiB as a test target, not a constant.
7. **DNS: answer mesh names inside the engine at a sentinel tunnel IP; `hickory-proto` for wire format, `hickory-resolver` for upstream and DoH; keep `hickory-server` out of the packet path.**
8. **Keys: 0600 file under a 0700 state directory by default, platform keystore on mobile, TPM strictly opt-in.** Tailscale's rollback shows the support cost.
9. **One integer capability version from the first release; coordinator enforces a minimum; updates through package managers and stores.**
10. **Tests: sans-IO model simulation plus `proptest` and fuzzing for parsers; `patchbay` for NAT matrices with real binaries.**

## Open questions / risks

- Does Android exempt an active `VpnService` from Doze network suspension? Not stated in the docs read today.
- Apple's fd scan and `recvmsg_x` are undocumented; a future iOS could break them. Keep `packetFlow` as a fallback.
- No primary numbers for tokio memory in an extension; measure on an old device.
- Can `xtool` build and upload a packet-tunnel extension from Linux? Unverified.
- Breaking upgrades expected from `rtnetlink`/`netlink-packet-*` 1.0, UniFFI and hickory.
- Docker/ufw/firewalld forwarding interplay is from memory; needs a patchbay or VM test.
- Stock-client spokes in NetBird and Headscale were not checked; Netmaker and EasyTier were.
- WARP's current iOS data plane (boringtun or MASQUE-only) is not confirmed.
- Kernel WireGuard and NAT traversal can coexist on Linux (NetBird's raw-socket `sharedsock`), but no equivalent was checked for WireGuardNT on Windows; assume the Windows fast path needs a design that never has to read foreign packets on the WireGuard port.
- `sanstun`: when will 0.2.0 (Apache-2.0) reach crates.io, and how stable is its API? Today the only way to get what Firezone runs is a git dependency.
- GotaTun on iOS has days of production exposure and its audit predates 0.3.0; re-check crash and bug reports before committing.
- Individual Apple Developer Program account: device-count limits, provisioning-profile lifetime and TestFlight availability for a packet-tunnel app were not verified.
- `nftnl` versus the `nft` binary: whether dynamic linking of GPL-2.0-or-later `libnftnl` is acceptable depends on the licence we choose for the core; get that decided before picking the firewall back end.

## Fact-check log (2026-11-26)

Method: about 45 claims re-checked, load-bearing ones first, against sources fetched today (crates.io API for every crate named, repository files through the GitHub API and raw files, Apple, Android, Tailscale, systemd and nftables documentation). All crate versions, dates and licences in the tables matched crates.io. The items below are the changes of substance.

Corrections

1. **Kernel WireGuard and NAT traversal** (section 1 table, recommendation 1, open questions). "Unavailable to userspace" was too strong. NetBird's `sharedsock` shares the kernel's UDP port through raw sockets and a BPF STUN filter; libtelio has `WgStun`/`PlaintextStun` providers. The open question now covers only Windows.
2. **`sanstun` licence and release state** (sections 1 and 6, recommendation 3). Not a discrepancy but a re-licence made about ninety minutes after the 0.1.0 tag: crates.io 0.1.0 is BSD-3-Clause, git `main` is Apache-2.0 plus a boringtun notice. Added: `main` is an unreleased, API-breaking 0.2.0; Firezone builds from git `main`, not from crates.io; the README says the crate has no formal audit.
3. **GotaTun "audited, ships on iOS"** (headline 2, sections 2 and 11, recommendation 3). The audit covers code before 0.3.0; 20 of 24 published versions came later. The iOS switch (2026.7) is days old and 2026.8 (2026-11-24) already carries "Fixes for IPv6 handling in GotaTun". Recommendation 3 keeps its order but no longer leans on "audited".
4. **Guideline 5.4 scope** (headline 4, section 2, recommendation 2, rewritten). The quoted text is correct, but it governs App Store listing. The Network Extensions capability is available to paid individual memberships (not to free accounts), so the iOS extension does not have to wait for an organization account.
5. **macOS system extension distribution** (section 4). TN3134 says system-extension packet tunnels support both the Mac App Store and Developer ID; the report had Developer ID only. Notarization is now marked [unverified].
6. **`nftnl` licence** (section 1, recommendation 5). The crate is MIT/Apache but wraps `libnftnl`, which is GPL-2.0-or-later. Recommendation 5 now explains why the `nftables` JSON crate is the permissive choice and what it costs.
7. **Mullvad code licence** (section 6, recommendation 5). The app workspace, including every `talpid-*` crate cited as a reference, is GPL-3.0-or-later; the report warned only about libtelio and `rustables`.
8. **`system-configuration` version** (section 4). Mullvad's lockfile has 0.7.0, not 0.8.0 (which is the crates.io latest).
9. **NepTUN** (section 1). Latest tag is v3.0.7 as stated, but libtelio pins v3.0.6.

Tags upgraded from [memory] to [verified]: `SO_MARK` capability (also `CAP_NET_RAW` since Linux 5.17); the `nftables` crate spawning `nft`; nftables `drop` being final across base chains; `SetLinkDomains` routing-only flag; Tailscale on userspace wireguard-go; 100.100.100.100; boringtun in the 1.1.1.1 apps; Apple keychain sharing between app and extension; no per-domain DNS method in `VpnService.Builder`.

Important omissions added

- `tailscale-rs` (crate `tailscale` 0.7.1, BSD-3-Clause): official but work-in-progress Rust Tailscale library with its own partial WireGuard implementation; desktop platforms only.
- EasyTier (v2.7.1, LGPL-3.0): a shipping Rust mesh VPN with Android support and a WireGuard portal for stock clients.
- innernet (v2.0.0, MIT), the origin of `wireguard-control`.
- TUN crates `tun` (WTFPL, a GotaTun dependency) and `tun-rs` as cross-platform device layers.
- Mullvad's production use of upstream `hickory-server` (macOS local resolver).
- The `boringtun` README restructuring warning.
- Google Play's `VpnService` policy as the Android counterpart of guideline 5.4.

Re-verified without change (selection): Apple DTS 50 MiB figure and the "unchanged on iOS 26" reply; guideline 5.4 wording; Tailscale fwmarks, table 52 and rule priorities; wg-quick rules; `CurrentCapabilityVersion` 152 and Headscale minimum 116; Tailscale TPM default in 1.90.2 and opt-in from 1.92.5; Wintun 0.14.1 and `wireguard-nt-1.1.zip`; NRPT limit of 50 domains per rule; Doze nine-minute alarm limit; tokio defaults; hickory 0.26.0 restructuring; Firezone thread model, `tun-apple` buffers and mimalloc exclusion; Mullvad multi-thread runtime on iOS; libtelio adapter types, UniFFI 0.28.3 and GPL-3.0-only; boringtun release gap 2023-07 to 2026-01; patchbay and xtool versions.

Not checked in this pass (still tagged [memory] in the text): `SO_PEERCRED` authorization, iOS timer behaviour during sleep, the stock-client spoke mechanics, Windows DPAPI/service model, "packet tunnels need real devices", and the Apple forum thread on sleep/wake frequency.
