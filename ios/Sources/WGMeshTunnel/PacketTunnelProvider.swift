import CWgmeshProbe
import Foundation
import NetworkExtension
import os
import Security
import WGMeshShared

/// Spike S3 and S4 extension (DESIGN.md sections 11.2 and 16.1).
///
/// `startTunnel` applies minimal settings (one app IPv4 address in 100.64.0.0/10, the ULA address,
/// MTU 1280, split DNS for `mesh.internal`), stores and reads back one Keychain item, writes a file
/// into the App Group container, calls the Rust probe (`wgm_probe_aead`, ring's ChaCha20-Poly1305
/// against RFC 8439) and logs every result through `os_log`. `handleAppMessage` returns the same
/// results as JSON. No packets are read or written: traffic to the routes below is dropped.
///
/// Info.plist names this class as `WGMeshTunnel.PacketTunnelProvider`.
/// `@unchecked Sendable`: the only mutable state, `results`, is behind `lock`.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let log = Logger(subsystem: Identifiers.logSubsystem, category: "tunnel")

    // Example addresses of DESIGN.md section 7.1 (node 3 in mesh4 100.80.7.0/24, ULA fd5e:1c2b:3a49::/48).
    private static let appIPv4 = "100.80.7.3"
    private static let mesh4 = ("100.80.7.0", "255.255.255.0")
    private static let appIPv6 = "fd5e:1c2b:3a49::3"
    private static let ula = ("fd5e:1c2b:3a49::", NSNumber(value: 48))
    private static let dnsSentinel = "fd5e:1c2b:3a49:ffff::53"
    private static let mtu = 1280

    private let lock = NSLock()
    private var results: [String: String] = [:]

    private func record(_ key: String, _ value: String) {
        lock.withLock { results[key] = value }
        Self.log.notice("wgmesh \(key, privacy: .public): \(value, privacy: .public)")
    }

    // The completion-handler forms: Swift 6 rejects the async overrides, whose `options` is not Sendable.
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        record("start", "startTunnel called, bundle \(Identifiers.bundleID)")
        record("identifiers", "app \(Identifiers.appBundleID), group \(Identifiers.appGroup)"
            + " (derived \(Identifiers.derivedAppGroup))")
        if let profile = ProvisioningProfile.embedded {
            let expiry = profile.expirationDate.map { ISO8601DateFormatter().string(from: $0) } ?? "?"
            record("profile", "\(profile.name), expires \(expiry), networkextension \(profile.networkExtension)")
        } else {
            record("profile", "no embedded.mobileprovision")
        }

        let aead = wgm_probe_aead()
        record("rust", aead == 0 ? "wgm_probe_aead() = 0: RFC 8439 vector ok" : "wgm_probe_aead() = \(aead): FAILED")

        // S4's second question: the idle footprint of the engine's runtime (tokio, two workers).
        let beforeRuntime = Memory.physFootprint()
        let runtime = wgm_probe_runtime_start()
        if runtime == 0, let before = beforeRuntime, let after = Memory.physFootprint() {
            let delta = (Double(after) - Double(before)) / 1_048_576
            record("runtime", "tokio multi-thread runtime, 2 workers: started; phys_footprint "
                + String(format: "%+.1f MiB", delta) + " (\(Memory.summary()))")
        } else {
            record("runtime", "wgm_probe_runtime_start() = \(runtime)" + (runtime == 0 ? "" : ": FAILED"))
        }

        record("keychain", KeychainProbe.storeAndReadBack())
        record("groupWrite", GroupProbe.writeOwnMarker())
        record("groupRead", GroupProbe.readPeerMarker())
        record("memory", Memory.summary())

        // The system's handler is not annotated @Sendable; calling it once from NE's queue is the documented use.
        nonisolated(unsafe) let completionHandler = completionHandler
        setTunnelNetworkSettings(Self.settings()) { error in
            if let error {
                self.record("settings", "setTunnelNetworkSettings failed: \(error.localizedDescription)")
            } else {
                self.record("settings", "applied: \(Self.appIPv4)/32, \(Self.appIPv6)/128, MTU \(Self.mtu),"
                    + " DNS mesh.internal")
                self.record("memory", Memory.summary())
            }
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        record("stop", "stopTunnel reason \(reason.rawValue)")
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        record("message", "handleAppMessage \(messageData.count) bytes")
        var snapshot = lock.withLock { results }
        snapshot["memoryNow"] = Memory.summary()
        snapshot["groupReadNow"] = GroupProbe.readPeerMarker()
        let data = try? JSONSerialization.data(withJSONObject: snapshot, options: [.sortedKeys, .prettyPrinted])
        completionHandler?(data)
    }

    private static func settings() -> NEPacketTunnelNetworkSettings {
        // The remote address only labels the tunnel in Settings; it is a documentation address.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
        let v4 = NEIPv4Settings(addresses: [appIPv4], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route(destinationAddress: mesh4.0, subnetMask: mesh4.1)]
        settings.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: [appIPv6], networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route(destinationAddress: ula.0, networkPrefixLength: ula.1)]
        settings.ipv6Settings = v6
        // DESIGN.md section 7.4: split DNS for the mesh suffix, the engine's sentinel as server.
        let dns = NEDNSSettings(servers: [dnsSentinel])
        dns.matchDomains = ["mesh.internal"]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: mtu)
        return settings
    }
}

/// Stores one generic-password item in the extension's Keychain and reads it back (spike S3).
/// No access group is named: xtool gives each bundle its own, and the report shows which one iOS used.
enum KeychainProbe {
    private static let service = "org.wgmesh.s3-probe"
    private static let account = "probe"

    static func storeAndReadBack() -> String {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let value = Data("s3 \(ISO8601DateFormatter().string(from: Date()))".utf8)

        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = value
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecReturnAttributes as String] = true
        var added: CFTypeRef?
        let addStatus = SecItemAdd(add as CFDictionary, &added)
        guard addStatus == errSecSuccess else { return "SecItemAdd failed: OSStatus \(addStatus)" }
        let group = (added as? [String: Any])?[kSecAttrAccessGroup as String] as? String ?? "?"

        var query = base
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let readStatus = SecItemCopyMatching(query as CFDictionary, &out)
        guard readStatus == errSecSuccess else { return "SecItemCopyMatching failed: OSStatus \(readStatus)" }
        guard (out as? Data) == value else { return "read back a different value" }
        return "stored and read back ok, access group \(group)"
    }
}
