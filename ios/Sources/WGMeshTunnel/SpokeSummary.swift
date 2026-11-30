import Foundation
import NetworkExtension
import WGMeshShared

/// The public part of a profile as `wgm_spoke_summary` gives it: what `NEPacketTunnelNetworkSettings` and the
/// resolver need, and what the report shows. No secret: only whether the keys are present.
struct SpokeSummary: Decodable, Sendable {
    struct Cidr: Decodable, Sendable {
        let address: String
        let prefix: Int

        var isIPv6: Bool { address.contains(":") }
        var text: String { "\(address)/\(prefix)" }
    }

    struct Endpoint: Decodable, Sendable {
        /// A name or an IP; an IPv6 host comes without brackets.
        let host: String
        let port: UInt16
        let isIP: Bool

        /// As written in a profile: "home.example.net:51820" or "[2001:db8::7]:51820".
        var text: String { IPText.endpointText(host: host, port: port) }

        init(host: String, port: UInt16, isIP: Bool) {
            self.host = host
            self.port = port
            self.isIP = isIP
        }

        enum CodingKeys: String, CodingKey {
            case host, port
            case isIP = "is_ip"
        }
    }

    let addresses: [Cidr]
    let mtu: Int
    let allowedIPs: [Cidr]
    let endpoint: Endpoint?
    let peerPublicKey: String
    let persistentKeepalive: Int?
    let hasPrivateKey: Bool
    let hasPresharedKey: Bool
    /// This device's public key, derived from the private key.
    let publicKey: String?

    enum CodingKeys: String, CodingKey {
        case addresses, mtu, endpoint
        case allowedIPs = "allowed_ips"
        case peerPublicKey = "peer_public_key"
        case persistentKeepalive = "persistent_keepalive"
        case hasPrivateKey = "has_private_key"
        case hasPresharedKey = "has_preshared_key"
        case publicKey = "public_key"
    }

    /// The tunnel's settings: the profile's addresses, `AllowedIPs` as the included routes, its MTU, and no
    /// DNS (the hub runs no resolver for a spoke). `remote` labels the tunnel in Settings, and is excluded
    /// explicitly so that a profile whose `AllowedIPs` covers the hub's own address cannot loop.
    func networkSettings(remote: ResolvedEndpoint) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote.ip)

        let v4 = addresses.filter { !$0.isIPv6 }
        if !v4.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: v4.map(\.address), subnetMasks: v4.map { Self.mask($0.prefix) })
            ipv4.includedRoutes = allowedIPs.filter { !$0.isIPv6 }.map { cidr in
                cidr.prefix == 0 ? .default()
                    : NEIPv4Route(destinationAddress: cidr.address, subnetMask: Self.mask(cidr.prefix))
            }
            if !remote.isIPv6 {
                ipv4.excludedRoutes = [NEIPv4Route(destinationAddress: remote.ip, subnetMask: Self.mask(32))]
            }
            settings.ipv4Settings = ipv4
        }

        let v6 = addresses.filter(\.isIPv6)
        if !v6.isEmpty {
            // iOS ignores interface prefixes longer than /120 (WireGuardKit clamps them too); the stock text
            // gives /128. Routes keep their own prefix.
            let ipv6 = NEIPv6Settings(addresses: v6.map(\.address),
                                      networkPrefixLengths: v6.map { NSNumber(value: min($0.prefix, 120)) })
            ipv6.includedRoutes = allowedIPs.filter(\.isIPv6).map { cidr in
                cidr.prefix == 0 ? .default()
                    : NEIPv6Route(destinationAddress: cidr.address, networkPrefixLength: NSNumber(value: cidr.prefix))
            }
            if remote.isIPv6 {
                ipv6.excludedRoutes = [NEIPv6Route(destinationAddress: remote.ip, networkPrefixLength: 128)]
            }
            settings.ipv6Settings = ipv6
        }

        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    /// One line for the log and the `settings` check.
    var settingsDescription: String {
        "addresses \(addresses.map(\.text).joined(separator: ", ")); "
            + "routes \(allowedIPs.map(\.text).joined(separator: ", ")); MTU \(mtu)"
    }

    /// The report's view of this profile. `effective` is the endpoint in use, the owner's override when
    /// `overridden`; the profile's own then goes in `profileEndpoint`.
    func info(effective: Endpoint?, overridden: Bool, resolved: ResolvedEndpoint?, importedAt: Date?) -> ProfileInfo {
        ProfileInfo(addresses: addresses.map(\.text), endpoint: (effective ?? endpoint)?.text ?? "",
                    profileEndpoint: overridden ? endpoint?.text : nil,
                    resolvedEndpoint: resolved?.engineText, mtu: mtu, allowedIPs: allowedIPs.map(\.text),
                    peerPublicKey: peerPublicKey, publicKey: publicKey, persistentKeepalive: persistentKeepalive,
                    hasPresharedKey: hasPresharedKey, importedAt: importedAt)
    }

    /// A dotted IPv4 mask for a prefix length.
    static func mask(_ prefix: Int) -> String {
        let bits = max(0, min(prefix, 32))
        let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        return [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xff) }.joined(separator: ".")
    }
}
