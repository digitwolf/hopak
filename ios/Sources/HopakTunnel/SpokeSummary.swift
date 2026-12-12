import Foundation
import NetworkExtension
import HopakShared

/// The public part of a profile as `hpk_spoke_summary` gives it: what `NEPacketTunnelNetworkSettings` and the
/// resolver need, and what the report shows. No secret: only whether the keys are present.
///
/// The engine is linked into this extension, so the summary always has every key (hpk_spoke.h): `dns` and
/// `full_tunnel` are decoded as required, and a summary without them is refused rather than read as a
/// profile without the internet exit.
struct SpokeSummary: Decodable, Sendable {
    struct Cidr: Decodable, Sendable {
        let address: String
        let prefix: Int

        var isIPv6: Bool { address.contains(":") }
        var text: String { "\(address)/\(prefix)" }
    }

    struct Endpoint: Decodable, Sendable, Equatable {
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
    /// The resolvers of a profile with the internet exit, IPv4 addresses as text; empty for a mesh-only
    /// profile.
    let dns: [String]
    let mtu: Int
    let allowedIPs: [Cidr]
    /// Whether the profile is a full tunnel, the form of a device with the internet exit (DESIGN.md section
    /// 9.1, row 138): `allowedIPs` holds `0.0.0.0/0` and `::/0` beside the mesh prefixes, and `dns` is not
    /// empty. The engine accepts the two default routes only together, with `DNS` and with an address of
    /// each family, so `networkSettings` installs both: a family without an address gets no settings here.
    let fullTunnel: Bool
    let endpoint: Endpoint?
    let peerPublicKey: String
    let persistentKeepalive: Int?
    let hasPrivateKey: Bool
    let hasPresharedKey: Bool
    /// This device's public key, derived from the private key.
    let publicKey: String?

    enum CodingKeys: String, CodingKey {
        case addresses, dns, mtu, endpoint
        case allowedIPs = "allowed_ips"
        case fullTunnel = "full_tunnel"
        case peerPublicKey = "peer_public_key"
        case persistentKeepalive = "persistent_keepalive"
        case hasPrivateKey = "has_private_key"
        case hasPresharedKey = "has_preshared_key"
        case publicKey = "public_key"
    }

    /// The tunnel's settings: the profile's addresses, `AllowedIPs` as the included routes (a default route
    /// as `.default()`), its MTU, and `remote`, which labels the tunnel in Settings and is excluded explicitly
    /// so that the engine's own datagrams to the hub cannot loop into the tunnel. A full tunnel's default
    /// routes cover the hub's address, so the provider applies the settings again whenever `remote` changes.
    ///
    /// A mesh-only profile gets no DNS: the hub runs no resolver for a device, and the device's lookups stay
    /// on its own network. A full tunnel gets `NEDNSSettings` with the profile's resolvers and
    /// `matchDomains = [""]`, so they answer every name, unless `withDNS` is false: the provider leaves them
    /// out for a moment to look up the hub's name when the tunnel cannot carry the lookup (row 138).
    func networkSettings(remote: ResolvedEndpoint, withDNS: Bool = true) -> NEPacketTunnelNetworkSettings {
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

        if fullTunnel && withDNS && !dns.isEmpty {
            let resolvers = NEDNSSettings(servers: dns)
            // The empty domain matches every name: the tunnel's resolvers answer all lookups.
            resolvers.matchDomains = [""]
            settings.dnsSettings = resolvers
        }

        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    /// One line for the log and the `settings` check, for the settings `networkSettings(remote:withDNS:)`
    /// makes: a full tunnel says so and names its resolvers, or that they were left out.
    func settingsDescription(remote: ResolvedEndpoint, withDNS: Bool = true) -> String {
        var line = "addresses \(addresses.map(\.text).joined(separator: ", ")); "
            + "routes \(allowedIPs.map(\.text).joined(separator: ", ")); MTU \(mtu)"
        if fullTunnel {
            line += withDNS ? "; all traffic, DNS \(dns.joined(separator: ", "))" : "; all traffic, DNS left out"
        }
        // Excluded only where the family has settings, as `networkSettings` does it.
        return addresses.contains(where: { $0.isIPv6 == remote.isIPv6 }) ? line + "; \(remote.ip) excluded" : line
    }

    /// The report's view of this profile. `effective` is the endpoint in use, the owner's override when
    /// `overridden`; the profile's own then goes in `profileEndpoint`.
    func info(effective: Endpoint?, overridden: Bool, resolved: ResolvedEndpoint?, importedAt: Date?) -> ProfileInfo {
        ProfileInfo(addresses: addresses.map(\.text), endpoint: (effective ?? endpoint)?.text ?? "",
                    profileEndpoint: overridden ? endpoint?.text : nil,
                    resolvedEndpoint: resolved?.engineText, mtu: mtu, allowedIPs: allowedIPs.map(\.text),
                    peerPublicKey: peerPublicKey, publicKey: publicKey, persistentKeepalive: persistentKeepalive,
                    hasPresharedKey: hasPresharedKey, importedAt: importedAt,
                    dns: fullTunnel ? dns : nil, fullTunnel: fullTunnel)
    }

    /// A dotted IPv4 mask for a prefix length.
    static func mask(_ prefix: Int) -> String {
        let bits = max(0, min(prefix, 32))
        let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        return [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xff) }.joined(separator: ".")
    }
}
