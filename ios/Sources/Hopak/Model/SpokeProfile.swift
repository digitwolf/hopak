import Darwin
import Foundation
import HopakShared

/// The public part of a device's profile, the wg-quick text that `hopak admin device add` prints on the hub
/// (DESIGN.md section 9.1). The app reads only what it shows and checks; the extension validates the whole
/// text with the engine when the tunnel starts. No key is kept here, only whether the text carries one.
///
/// Saved as JSON in the VPN configuration's `providerConfiguration`, so the profile and the configuration in
/// iOS Settings come and go together. A field added later is optional: a configuration saved by an older
/// build lacks it, and a field it cannot decode would lose the whole profile.
struct SpokeProfile: Codable, Sendable, Equatable {
    /// The tunnel's own addresses as written, in CIDR form ("100.80.7.20/32").
    var addresses: [String]
    var mtu: Int
    /// The endpoint's host: a DNS name, an IPv4 address, or an IPv6 address without brackets.
    var endpointHost: String
    var endpointPort: UInt16
    /// The routes into the tunnel, in CIDR form: the mesh's IPv4 /24 and its ULA prefix, and for a device
    /// with the internet exit `0.0.0.0/0` and `::/0` as well (row 138).
    var allowedIPs: [String]
    /// The hub's gateway key; public, shown so the owner can compare it with the hub.
    var peerPublicKey: String
    var persistentKeepalive: Int?
    var hasPresharedKey: Bool
    /// When this app handed the profile to the extension.
    var importedAt: Date?
    /// The resolvers of a profile with the internet exit, IPv4 addresses as written; nil for a mesh-only
    /// profile, and in a configuration saved before the exit existed.
    var dns: [String]?
    /// Optional home Wi-Fi LAN endpoint parsed from `# Hopak-LanEndpoint: <host:port>`.
    var lanEndpointHost: String? = nil
    var lanEndpointPort: UInt16? = nil

    /// Formatted `# Hopak-LanEndpoint` ("192.0.2.10:51822" or "[2001:db8::10]:51822"), if present.
    var lanEndpoint: String? {
        guard let host = lanEndpointHost, let port = lanEndpointPort else { return nil }
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// Whether the profile is a full tunnel: `AllowedIPs` holds `0.0.0.0/0` and `::/0` (the parser takes
    /// them only together, with `DNS` and an address of each family), so all of this device's traffic is
    /// routed to the hub, which sends it on to the internet. Derived, so it can never disagree with the
    /// routes.
    var isFullTunnel: Bool { Self.isFullTunnel(allowedIPs) }

    static func isFullTunnel(_ allowedIPs: [String]) -> Bool {
        allowedIPs.contains { IPText.cidr($0, network: true).map(IPText.isDefaultRoute) ?? false }
    }

    /// "home.example.net:51820" or "[2001:db8::7]:51820", as a profile writes it.
    var endpoint: String {
        endpointHost.contains(":") ? "[\(endpointHost)]:\(endpointPort)" : "\(endpointHost):\(endpointPort)"
    }

    /// The addresses without their host prefix ("100.80.7.20").
    var addressesWithoutPrefix: [String] { addresses.map(Self.stripHostPrefix) }

    /// The mesh prefixes the tunnel routes, IPv4 first: `AllowedIPs` without the default routes.
    var meshPrefixes: [String] { Self.meshPrefixes(in: allowedIPs) }

    static func meshPrefixes(in allowedIPs: [String]) -> [String] {
        allowedIPs.filter { !(IPText.cidr($0, network: true).map(IPText.isDefaultRoute) ?? false) }
    }

    /// The hub: node 1, the first host of the mesh's IPv4 prefix (100.80.7.1 for 100.80.7.0/24).
    var hubAddress: String? { Self.hubAddress(in: allowedIPs) }

    /// Only a prefix inside 100.64.0.0/10 counts, so a default route is never taken for the mesh, wherever
    /// it stands in the list.
    static func hubAddress(in allowedIPs: [String]) -> String? {
        allowedIPs.lazy.compactMap(firstHost).first
    }

    static func stripHostPrefix(_ cidr: String) -> String {
        guard let slash = cidr.firstIndex(of: "/") else { return cidr }
        let prefix = cidr[cidr.index(after: slash)...]
        let isV6 = cidr.contains(":")
        return (prefix == "32" && !isV6) || (prefix == "128" && isV6) ? String(cidr[..<slash]) : cidr
    }

    /// The first host of an IPv4 mesh prefix (inside 100.64.0.0/10) shorter than /31, or nil.
    private static func firstHost(of cidr: String) -> String? {
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let parsed = IPText.cidr(cidr, network: false), parsed.bytes.count == 4,
              parsed.prefix < 31, IPText.inMeshRange(parsed) else { return nil }
        let bytes = parsed.bytes, prefix = parsed.prefix
        let value = bytes.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let mask: UInt32 = prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix)
        let host = (value & mask) &+ 1
        return (0..<4).map { String((host >> UInt32(24 - 8 * $0)) & 0xFF) }.joined(separator: ".")
    }
}

// MARK: - What the screens show

/// The profile as the Status and Settings tabs show it, from either source: the extension's `ProfileInfo`
/// while its report is current (it parsed and resolved the text), or the app's saved `SpokeProfile`.
struct ProfileFacts: Equatable {
    /// The endpoint in use: the one the owner set in hopak, else the profile's.
    var endpoint: String
    var endpointHost: String
    /// The profile's own endpoint when the owner set another in hopak; nil when `endpoint` is the profile's.
    var profileEndpoint: String?
    /// Optional home Wi-Fi LAN endpoint parsed from `# Hopak-LanEndpoint: <host:port>`.
    var lanEndpoint: String?
    /// The address the engine sends to ("[64:ff9b::cb00:7107]:51820" on NAT64); nil until resolved.
    var resolvedEndpoint: String?
    var addresses: [String]
    /// The mesh prefixes the tunnel routes, without the default routes of a full tunnel.
    var meshPrefixes: [String]
    var hubAddress: String?
    /// Whether all of this device's traffic goes to the hub (the internet exit), and the resolvers it then
    /// uses; empty for a mesh-only profile.
    var fullTunnel: Bool
    var dns: [String]
    var mtu: Int
    var peerPublicKey: String
    /// This device's public key; only the extension knows it (it derives it from the private key), so nil
    /// until its report is current.
    var publicKey: String?
    var hasPresharedKey: Bool
    var importedAt: Date?

    init(_ profile: SpokeProfile, endpointOverride: String?) {
        if let endpointOverride {
            endpoint = endpointOverride
            endpointHost = Self.host(of: endpointOverride)
            profileEndpoint = profile.endpoint
        } else {
            endpoint = profile.endpoint
            endpointHost = profile.endpointHost
            profileEndpoint = nil
        }
        resolvedEndpoint = nil
        lanEndpoint = profile.lanEndpoint
        addresses = profile.addressesWithoutPrefix
        meshPrefixes = profile.meshPrefixes
        hubAddress = profile.hubAddress
        fullTunnel = profile.isFullTunnel
        dns = profile.dns ?? []
        mtu = profile.mtu
        peerPublicKey = profile.peerPublicKey
        hasPresharedKey = profile.hasPresharedKey
        importedAt = profile.importedAt
    }

    /// `savedImport` is the app's own date, used when the extension could not store the profile.
    init(_ info: ProfileInfo, savedImport: Date?) {
        endpoint = info.endpoint
        endpointHost = Self.host(of: info.endpoint)
        profileEndpoint = info.profileEndpoint
        lanEndpoint = nil
        resolvedEndpoint = info.resolvedEndpoint
        addresses = info.addresses.map(SpokeProfile.stripHostPrefix)
        meshPrefixes = SpokeProfile.meshPrefixes(in: info.allowedIPs)
        hubAddress = SpokeProfile.hubAddress(in: info.allowedIPs)
        fullTunnel = info.isFullTunnel
        dns = info.dns ?? []
        mtu = info.mtu
        peerPublicKey = info.peerPublicKey
        publicKey = info.publicKey
        hasPresharedKey = info.hasPresharedKey
        importedAt = info.importedAt ?? savedImport
    }

    /// "home.example.net" from "home.example.net:51820", "2001:db8::7" from "[2001:db8::7]:51820".
    static func host(of endpoint: String) -> String {
        if endpoint.hasPrefix("["), let close = endpoint.firstIndex(of: "]") {
            return String(endpoint[endpoint.index(after: endpoint.startIndex)..<close])
        }
        guard let colon = endpoint.lastIndex(of: ":") else { return endpoint }
        return String(endpoint[..<colon])
    }
}

// MARK: - The secret text

/// The profile text, private key and preshared key included, held in one buffer of its own from the moment
/// it is read until the extension has it. `wipe()` and `deinit` overwrite it with zeros. Copies the system
/// makes (a pasteboard string, a scanned payload, the `NSString` of the start options) cannot be wiped, and
/// neither can the parser's: `withString` makes a `String` of the whole text, and the parser makes a
/// `Substring` and a trimmed `String` per line, so the key lines exist in a few short-lived heap copies that
/// are freed, not zeroed. Only the decoded key bytes are wiped (`ProfileParser.isKey`).
final class SecretText {
    private var bytes: Data

    /// Takes over `data`, the text's bytes as read (UTF-8 is checked when it is parsed).
    init(_ data: Data) {
        bytes = data
    }

    convenience init(_ string: String) {
        self.init(Data(string.utf8))
    }

    deinit { wipe() }

    var count: Int { bytes.count }

    func wipe() {
        bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex)
        bytes.removeAll()
    }

    /// The text as the extension's start option. The `NSString` belongs to the system from then on.
    func optionValue() -> NSString? {
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return nil }
            return NSString(bytes: base, length: raw.count, encoding: String.Encoding.utf8.rawValue)
        }
    }

    /// Runs `body` on a temporary `String` of the text, for the parser. The string is not kept.
    func withString<T>(_ body: (String) -> T) -> T? {
        guard let text = String(data: bytes, encoding: .utf8) else { return nil }
        return body(text)
    }
}

/// A profile that parsed, waiting for the owner to confirm it.
final class ProfileDraft {
    enum Source: Sendable { case scan, paste, file }

    let profile: SpokeProfile
    let secret: SecretText
    let source: Source

    init(profile: SpokeProfile, secret: SecretText, source: Source) {
        self.profile = profile
        self.secret = secret
        self.source = source
    }

    /// Parses `secret`; on failure the buffer is wiped and the error says what is wrong, never with a value
    /// from the text.
    static func make(_ secret: SecretText, source: Source) -> Result<ProfileDraft, ProfileProblem> {
        let result: Result<SpokeProfile, ProfileProblem>
        if secret.count == 0 {
            result = .failure(ProfileProblem("The text is empty."))
        } else if secret.count > ProfileParser.maxLength {
            result = .failure(ProfileProblem(
                "This is longer than a profile can be (\(ProfileParser.maxLength) bytes). Use the text the hub printed for this device."))
        } else {
            result = secret.withString(ProfileParser.parse)
                ?? .failure(ProfileProblem("This isn’t text. Use the profile the hub printed for this device."))
        }
        switch result {
        case .success(let profile):
            return .success(ProfileDraft(profile: profile, secret: secret, source: source))
        case .failure(let problem):
            secret.wipe()
            return .failure(problem)
        }
    }
}

/// Why a text is not a profile: a full sentence for the screen, with a line number but no value from the text.
struct ProfileProblem: Error, Sendable, Equatable {
    let message: String

    init(_ message: String) {
        self.message = message
    }
}

// MARK: - Parser

/// A light parse of the profile text, following the engine's rules (ios/spoke-engine/src/config.rs) closely
/// enough that a text the engine accepts passes here too, and the other way round: lines end at "\n" with
/// one "\r" before it dropped (Rust's `lines()`), values are trimmed of Unicode white space (`trim()`),
/// numbers are ASCII digits read as a 16-bit value, and keys are canonical padded base64. It checks shape
/// and values and keeps only the public fields; the keys are decoded to check their length and wiped at
/// once.
///
/// A profile has one of the engine's two forms (DESIGN.md section 9.1, rows 128 and 138): mesh only, with
/// every `AllowedIPs` prefix inside 100.64.0.0/10 or fc00::/7 and no `DNS`; or a full tunnel for a device
/// with the internet exit, which adds `0.0.0.0/0` and `::/0`, both, and a `DNS` line of 1 to 4 IPv4
/// addresses in `[Interface]` (the key may repeat), and whose `Address` holds an IPv4 and an IPv6 address
/// (iOS installs a family's routes only beside an address of that family). Like the engine, it judges the
/// form once the whole text is read, since `DNS` comes before `AllowedIPs`. A change to either parser is
/// made to both.
enum ProfileParser {
    /// The engine's limit; the hub's text is about 400 bytes.
    static let maxLength = 4096

    private enum Section: String { case interface = "Interface", peer = "Peer" }

    /// wg-quick keys that are valid elsewhere but not where the text has them; named in the error. `DNS` is
    /// one of `interfaceKeys`, and stays here for `[Peer]`.
    private static let foreignKeys = ["DNS", "ListenPort", "FwMark", "Table", "PreUp", "PostUp", "PreDown",
                                      "PostDown", "SaveConfig", "Endpoint", "AllowedIPs", "PublicKey",
                                      "PresharedKey", "PersistentKeepalive", "PrivateKey", "Address", "MTU"]

    private static let interfaceKeys = ["PrivateKey", "Address", "DNS", "MTU"]
    private static let peerKeys = ["PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"]

    /// For a text that doesn't start like a profile at all, such as another QR code.
    static let notAProfile = "This isn’t a WireGuard profile. Use the code or text the hub printed with "
        + "hopak admin device add."

    static func parse(_ text: String) -> Result<SpokeProfile, ProfileProblem> {
        let trimmedWhole = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedWhole.hasPrefix("hpkadm1.")
            || trimmedWhole.hasPrefix("hpkadm2.")
            || (trimmedWhole.hasPrefix("{") && trimmedWhole.contains("\"hub_url\"")
                && (trimmedWhole.contains("\"client_cert_der\"") || trimmedWhole.contains("\"invite_id\""))) {
            return .failure(ProfileProblem(
                "This is a Hub Admin Certificate or Enrollment Token, not a VPN device profile. Add your VPN "
                    + "profile here first, then import this admin credential on the Admin tab."
            ))
        }
        if trimmedWhole.hasPrefix("hpk1.") {
            return .failure(ProfileProblem(
                "This is a Linux server join token (hpk1) for sudo hopak join. For this device, run "
                    + "sudo hopak admin device add <name> on your hub instead."
            ))
        }

        var draft = Draft()
        var section: Section?
        var seen: Set<String> = []
        var sawInterface = false, sawPeer = false
        var sawContent = false
        var lineNumber = 0

        // Split on the bytes: in a `String`, "\r\n" is one `Character` that no "\n" matches.
        for bytes in text.utf8.split(separator: 0x0A, omittingEmptySubsequences: false) {
            lineNumber += 1
            let raw = Substring(bytes.last == 0x0D ? bytes.dropLast() : bytes)
            let pieces = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
            let content = (pieces.first ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if content.isEmpty {
                if pieces.count == 2 {
                    let comment = pieces[1].trimmingCharacters(in: .whitespacesAndNewlines)
                    if let rawLan = parseLanEndpointComment(comment) {
                        guard let parsed = IPText.endpoint(rawLan) else {
                            return .failure(ProfileProblem(
                                "Line \(lineNumber): Hopak-LanEndpoint must be host:port, e.g. 192.0.2.10:51822."
                            ))
                        }
                        draft.lanEndpoint = (parsed.host, parsed.port)
                    }
                }
                continue
            }
            let at = "Line \(lineNumber)"
            let first = !sawContent
            sawContent = true

            if content.hasPrefix("[") {
                guard content.hasSuffix("]") else {
                    return .failure(ProfileProblem("\(at) isn’t a section header or a setting."))
                }
                let name = content.dropFirst().dropLast().trimmingCharacters(in: .whitespacesAndNewlines)
                let known = ["Interface", "Peer"].contains { name.caseInsensitiveCompare($0) == .orderedSame }
                if first && !known { return .failure(ProfileProblem(notAProfile)) }
                if name.caseInsensitiveCompare("Interface") == .orderedSame {
                    if sawInterface { return .failure(ProfileProblem("\(at): the profile has a second [Interface] section.")) }
                    sawInterface = true
                    section = .interface
                } else if name.caseInsensitiveCompare("Peer") == .orderedSame {
                    if sawPeer {
                        return .failure(ProfileProblem("\(at): the profile has a second [Peer] section. hopak connects to one hub."))
                    }
                    sawPeer = true
                    section = .peer
                } else {
                    return .failure(ProfileProblem("\(at): a profile has only [Interface] and [Peer] sections."))
                }
                continue
            }

            if first { return .failure(ProfileProblem(notAProfile)) }
            guard let equals = content.firstIndex(of: "=") else {
                return .failure(ProfileProblem("\(at) isn’t a section header or a setting."))
            }
            let name = content[..<equals].trimmingCharacters(in: .whitespacesAndNewlines)
            let value = content[content.index(after: equals)...].trimmingCharacters(in: .whitespacesAndNewlines)
            guard let section else {
                return .failure(ProfileProblem("\(at): a setting comes before [Interface]."))
            }
            let allowed = section == .interface ? interfaceKeys : peerKeys
            guard let key = allowed.first(where: { $0.caseInsensitiveCompare(name) == .orderedSame }) else {
                // Only a known name is repeated: an unknown "name" may be a pasted key.
                if let known = foreignKeys.first(where: { $0.caseInsensitiveCompare(name) == .orderedSame }) {
                    return .failure(ProfileProblem("\(at): hopak doesn’t use \(known) in [\(section.rawValue)]. "
                        + "Use the profile exactly as the hub printed it."))
                }
                return .failure(ProfileProblem("\(at): a setting hopak doesn’t know in [\(section.rawValue)]."))
            }
            // The lists may be split over several lines, as the engine takes them.
            if key != "Address" && key != "AllowedIPs" && key != "DNS" {
                guard seen.insert(key).inserted else {
                    return .failure(ProfileProblem("\(at): \(key) is given twice."))
                }
            }
            if let problem = draft.set(key, value, line: lineNumber) {
                return .failure(ProfileProblem("\(at): \(key) \(problem)."))
            }
        }

        // The form, before anything missing, as the engine checks it (config.rs `finish`).
        switch (draft.defaultV4Line, draft.defaultV6Line, draft.dnsLine) {
        case (nil, nil, nil):
            break
        case (let v4?, let v6?, _?):
            // iOS installs a family's routes only beside an address of that family: without one, that
            // family's default route would be dropped and its traffic would go around the tunnel.
            guard draft.hasIPv4Address && draft.hasIPv6Address else {
                return .failure(ProfileProblem("Line \(min(v4, v6)): a profile with the internet exit (0.0.0.0/0 "
                    + "and ::/0) needs an IPv4 and an IPv6 address in Address, so that no traffic can go around "
                    + "the tunnel. Use the profile exactly as the hub printed it."))
            }
        case (nil, nil, let line?):
            return .failure(ProfileProblem("Line \(line): hopak uses DNS only in a profile with the internet exit, "
                + "whose AllowedIPs hold 0.0.0.0/0 and ::/0. Use the profile exactly as the hub printed it."))
        case (let line?, nil, _):
            return .failure(ProfileProblem("Line \(line): AllowedIPs has 0.0.0.0/0 without ::/0. A profile with "
                + "the internet exit routes both, so that IPv6 can’t go around the tunnel."))
        case (nil, let line?, _):
            return .failure(ProfileProblem("Line \(line): AllowedIPs has ::/0 without 0.0.0.0/0. A profile with "
                + "the internet exit routes both."))
        case (let v4?, let v6?, nil):
            return .failure(ProfileProblem("Line \(min(v4, v6)): a profile with the internet exit (0.0.0.0/0 and "
                + "::/0) needs a DNS line in [Interface]. Use the profile exactly as the hub printed it."))
        }

        guard sawInterface else { return .failure(ProfileProblem("The [Interface] section is missing.")) }
        guard sawPeer else { return .failure(ProfileProblem("The [Peer] section is missing.")) }
        guard draft.hasPrivateKey else {
            return .failure(ProfileProblem("The profile has no private key. Import the text the hub printed for "
                + "this device, which includes it."))
        }
        guard !draft.addresses.isEmpty else { return .failure(ProfileProblem("The profile has no Address.")) }
        guard let peerKey = draft.peerPublicKey else {
            return .failure(ProfileProblem("The profile has no PublicKey for the hub."))
        }
        guard let endpoint = draft.endpoint else {
            return .failure(ProfileProblem("The profile has no Endpoint, so the tunnel can’t reach the hub."))
        }
        guard !draft.allowedIPs.isEmpty else { return .failure(ProfileProblem("The profile has no AllowedIPs.")) }

        return .success(SpokeProfile(
            addresses: draft.addresses, mtu: draft.mtu ?? 1280, endpointHost: endpoint.host,
            endpointPort: endpoint.port, allowedIPs: draft.allowedIPs, peerPublicKey: peerKey,
            persistentKeepalive: draft.keepalive, hasPresharedKey: draft.hasPresharedKey, importedAt: nil,
            dns: draft.dns.isEmpty ? nil : draft.dns, lanEndpointHost: draft.lanEndpoint?.host,
            lanEndpointPort: draft.lanEndpoint?.port))
    }

    /// Parses optional `# Hopak-LanEndpoint: <host:port>` or `# Hopak-LanEndpoint = <host:port>`
    /// directives while leaving ordinary `#` comments untouched for stock WireGuard compatibility.
    private static func parseLanEndpointComment(_ comment: String) -> String? {
        let prefix = "Hopak-LanEndpoint"
        guard comment.count >= prefix.count else { return nil }
        let end = comment.index(comment.startIndex, offsetBy: prefix.count)
        guard comment[..<end].caseInsensitiveCompare(prefix) == .orderedSame else { return nil }
        let rest = comment[end...].trimmingCharacters(in: .whitespaces)
        guard let sep = rest.first, sep == ":" || sep == "=" else { return nil }
        return String(rest.dropFirst()).trimmingCharacters(in: .whitespaces)
    }

    /// What has been read so far. Each setter returns the rest of an error sentence, or nil.
    private struct Draft {
        var hasPrivateKey = false
        var hasPresharedKey = false
        var addresses: [String] = []
        /// The families in `addresses`, as parsed: an IPv4-mapped address is IPv6, as the engine and iOS read it.
        var hasIPv4Address = false
        var hasIPv6Address = false
        var mtu: Int?
        var peerPublicKey: String?
        var endpoint: (host: String, port: UInt16)?
        var lanEndpoint: (host: String, port: UInt16)?
        var allowedIPs: [String] = []
        var keepalive: Int?
        var dns: [String] = []
        /// The first `DNS` line, and the first lines with `0.0.0.0/0` and `::/0`, for the form.
        var dnsLine: Int?
        var defaultV4Line: Int?
        var defaultV6Line: Int?

        mutating func set(_ key: String, _ value: String, line: Int) -> String? {
            switch key {
            case "PrivateKey", "PresharedKey":
                guard ProfileParser.isKey(value) else { return "isn’t a WireGuard key (32 bytes of base64)" }
                if key == "PrivateKey" { hasPrivateKey = true } else { hasPresharedKey = true }
            case "PublicKey":
                guard ProfileParser.isKey(value) else { return "isn’t a WireGuard key (32 bytes of base64)" }
                peerPublicKey = value
            case "Address", "AllowedIPs":
                let routes = key == "AllowedIPs"
                for item in value.split(separator: ",", omittingEmptySubsequences: false) {
                    let entry = item.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard let cidr = IPText.cidr(entry, network: routes) else {
                        return routes ? "has an entry that isn’t a network prefix" : "has an entry that isn’t an address"
                    }
                    if routes {
                        let isDefault = IPText.isDefaultRoute(cidr)
                        guard IPText.inMeshRange(cidr) || isDefault else {
                            return "may hold only the mesh prefixes (inside 100.64.0.0/10 or fc00::/7), and "
                                + "0.0.0.0/0 with ::/0 for the internet exit"
                        }
                        guard allowedIPs.count < 16 else { return "has too many entries" }
                        allowedIPs.append(cidr.text)
                        if isDefault && cidr.bytes.count == 4 {
                            defaultV4Line = defaultV4Line ?? line
                        } else if isDefault {
                            defaultV6Line = defaultV6Line ?? line
                        }
                    } else {
                        guard addresses.count < 4 else { return "has too many entries" }
                        addresses.append(cidr.text)
                        if cidr.bytes.count == 4 { hasIPv4Address = true } else { hasIPv6Address = true }
                    }
                }
            case "DNS":
                // IPv4 literals only, as the engine reads them: no names or search domains, and no IPv6
                // resolver, which the exit cannot reach.
                for item in value.split(separator: ",", omittingEmptySubsequences: false) {
                    let entry = item.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !entry.isEmpty else { return "has an empty entry" }
                    guard IPText.dottedQuad(entry) != nil else {
                        return IPText.v6(entry) != nil
                            ? "has an IPv6 address, and the internet exit carries IPv4 only"
                            : "has an entry that isn’t an IPv4 address"
                    }
                    guard dns.count < 4 else { return "may list at most 4 addresses" }
                    dns.append(entry)
                }
                dnsLine = dnsLine ?? line
            case "MTU":
                guard let mtu = ProfileParser.digits(value), (1280...1420).contains(mtu) else {
                    return "must be 1280 to 1420"
                }
                self.mtu = mtu
            case "Endpoint":
                guard let endpoint = IPText.endpoint(value) else {
                    return "must be a host name or an address and a port, such as home.example.net:51820"
                }
                self.endpoint = endpoint
            case "PersistentKeepalive":
                if value.caseInsensitiveCompare("off") == .orderedSame {
                    keepalive = nil
                } else {
                    guard let seconds = ProfileParser.digits(value) else {
                        return "must be a number of seconds"
                    }
                    keepalive = seconds == 0 ? nil : seconds
                }
            default:
                break
            }
            return nil
        }
    }

    /// The base64 digits whose two low bits are zero: the only ones that may come last before the "=" of
    /// 32 bytes, whose last 2 bits are padding.
    private static let canonicalLastDigits = Set("AEIMQUYcgkosw048".utf8)

    /// 32 bytes of canonical padded base64, as the engine's decoder wants it: 44 characters ending in one
    /// "=", with zero padding bits (checked on the character, so no re-encoded copy of a secret key is made).
    /// The decoded bytes are wiped before returning.
    static func isKey(_ value: String) -> Bool {
        let utf8 = value.utf8
        guard utf8.count == 44, utf8.last == UInt8(ascii: "="), let last = utf8.dropLast().last,
              canonicalLastDigits.contains(last), var bytes = Data(base64Encoded: value) else { return false }
        defer { bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex) }
        return bytes.count == 32
    }

    /// ASCII digits only, read as a 16-bit value as the engine reads numbers (no sign, no spaces; leading
    /// zeros are fine). The caller checks the range.
    static func digits(_ value: String) -> Int? {
        guard !value.isEmpty, value.utf8.allSatisfy({ (48...57).contains($0) }), let number = UInt16(value) else {
            return nil
        }
        return Int(number)
    }
}

// MARK: - Endpoint override

/// The endpoint the owner types in place of the profile's: checked with the engine's rules (`IPText.endpoint`),
/// with a sentence that says what to fix when it fails.
enum EndpointInput {
    static let example = "home.example.net:51820"

    /// The endpoint as the configuration stores it (trimmed, host in lower case), or why it isn't one.
    static func check(_ raw: String) -> Result<String, ProfileProblem> {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let parsed = IPText.endpoint(text) {
            return .success(IPText.endpointText(host: parsed.host.lowercased(), port: parsed.port))
        }
        return .failure(ProfileProblem(problem(text)))
    }

    /// The override to save for `endpoint`: nil when it is the profile's own.
    static func override(_ endpoint: String, profile: SpokeProfile) -> String? {
        endpoint.caseInsensitiveCompare(profile.endpoint) == .orderedSame ? nil : endpoint
    }

    /// A note for an endpoint that passes the check but cannot work: an address inside the mesh, which the
    /// tunnel carries, so the tunnel can't be reached through it. Never blocks saving.
    static func meshNote(_ raw: String, profile: SpokeProfile) -> String? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let host = IPText.endpoint(text)?.host, let address = IPText.cidr(host, network: false) else {
            return nil
        }
        // The profile's mesh prefixes all lie in these ranges (the parser checks), so this covers them too.
        // A full tunnel's default routes cover every other address as well, but the extension excludes the
        // endpoint's address from them.
        guard IPText.inMeshRange(address) else { return nil }
        let advice = "Use its public name or address, such as \(example)."
        if let hub = profile.hubAddress, (IPText.v4(hub) ?? IPText.v6(hub)) == address.bytes {
            return "That’s the hub’s address inside the mesh. " + advice
        }
        return "That address is inside the mesh, so the tunnel can’t use it to reach your hub. " + advice
    }

    private static func problem(_ text: String) -> String {
        let general = "Enter the hub’s name or address and its port, such as \(example)."
        if text.isEmpty { return general }
        // A web address, such as a URL suggestion: it has a scheme, which an endpoint has none of.
        if let separator = text.range(of: "://") {
            let scheme = text[..<separator.lowerBound]
            let shown = !scheme.isEmpty && scheme.count <= 10 && scheme.allSatisfy(\.isLetter)
                ? "\(scheme)://" : "the part up to ://"
            return "Leave out \(shown) and enter only the name and port, such as \(example)."
        }
        let host: Substring
        let port: Substring?
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else {
                return "Close the IPv6 address with ], then add the port, such as [2001:db8::7]:51820."
            }
            host = text[text.index(after: text.startIndex)..<close]
            let rest = text[text.index(after: close)...]
            guard IPText.v6(String(host)) != nil else {
                return "That isn’t an IPv6 address. Only an IPv6 address goes in brackets."
            }
            if rest.isEmpty {
                port = nil
            } else if rest.hasPrefix(":") {
                port = rest.dropFirst()
            } else {
                return "After the ], add a colon and the port, such as [2001:db8::7]:51820."
            }
        } else if text.filter({ $0 == ":" }).count > 1 {
            return "Put an IPv6 address in brackets, then the port, such as [2001:db8::7]:51820."
        } else {
            if let colon = text.lastIndex(of: ":") {
                host = text[..<colon]
                port = text[text.index(after: colon)...]
            } else {
                host = Substring(text)
                port = nil
            }
            guard IPText.v4(String(host)) != nil || IPText.isDNSName(String(host)) else {
                return "That isn’t a host name or an IP address. A name has letters, digits, hyphens and dots, "
                    + "such as home.example.net."
            }
        }
        guard let port else { return "Add the port after a colon, such as \(example)." }
        guard IPText.isPort(port) else { return "The port must be a number from 1 to 65535." }
        return general
    }
}
