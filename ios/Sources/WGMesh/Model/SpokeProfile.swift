import Darwin
import Foundation
import WGMeshShared

/// The public part of a spoke profile, the wg-quick text that `wgmesh admin spoke add` prints on the hub
/// (DESIGN.md section 9.1). The app reads only what it shows and checks; the extension validates the whole
/// text with the engine when the tunnel starts. No key is kept here, only whether the text carries one.
///
/// Saved as JSON in the VPN configuration's `providerConfiguration`, so the profile and the configuration in
/// iOS Settings come and go together.
struct SpokeProfile: Codable, Sendable, Equatable {
    /// The tunnel's own addresses as written, in CIDR form ("100.80.7.20/32").
    var addresses: [String]
    var mtu: Int
    /// The endpoint's host: a DNS name, an IPv4 address, or an IPv6 address without brackets.
    var endpointHost: String
    var endpointPort: UInt16
    /// The routes into the tunnel, in CIDR form: the mesh's IPv4 /24 and its ULA prefix.
    var allowedIPs: [String]
    /// The hub's gateway key; public, shown so the owner can compare it with the hub.
    var peerPublicKey: String
    var persistentKeepalive: Int?
    var hasPresharedKey: Bool
    /// When this app handed the profile to the extension.
    var importedAt: Date?

    /// "home.example.net:51820" or "[2001:db8::7]:51820", as a profile writes it.
    var endpoint: String {
        endpointHost.contains(":") ? "[\(endpointHost)]:\(endpointPort)" : "\(endpointHost):\(endpointPort)"
    }

    /// The addresses without their host prefix ("100.80.7.20").
    var addressesWithoutPrefix: [String] { addresses.map(Self.stripHostPrefix) }

    /// The mesh prefixes the tunnel routes, IPv4 first.
    var meshPrefixes: [String] { allowedIPs }

    /// The hub: node 1, the first host of the mesh's IPv4 prefix (100.80.7.1 for 100.80.7.0/24).
    var hubAddress: String? { Self.hubAddress(in: allowedIPs) }

    static func hubAddress(in allowedIPs: [String]) -> String? {
        allowedIPs.lazy.compactMap(firstHost).first
    }

    static func stripHostPrefix(_ cidr: String) -> String {
        guard let slash = cidr.firstIndex(of: "/") else { return cidr }
        let prefix = cidr[cidr.index(after: slash)...]
        let isV6 = cidr.contains(":")
        return (prefix == "32" && !isV6) || (prefix == "128" && isV6) ? String(cidr[..<slash]) : cidr
    }

    /// The first host of an IPv4 prefix shorter than /31, or nil.
    private static func firstHost(of cidr: String) -> String? {
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let prefix = Int(parts[1]), prefix < 31,
              let bytes = IPText.v4(String(parts[0])) else { return nil }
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
    var endpoint: String
    var endpointHost: String
    /// The address the engine sends to ("[64:ff9b::cb00:7107]:51820" on NAT64); nil until resolved.
    var resolvedEndpoint: String?
    var addresses: [String]
    var meshPrefixes: [String]
    var hubAddress: String?
    var mtu: Int
    var peerPublicKey: String
    /// This device's public key; only the extension knows it (it derives it from the private key), so nil
    /// until its report is current.
    var publicKey: String?
    var hasPresharedKey: Bool
    var importedAt: Date?

    init(_ profile: SpokeProfile) {
        endpoint = profile.endpoint
        endpointHost = profile.endpointHost
        resolvedEndpoint = nil
        addresses = profile.addressesWithoutPrefix
        meshPrefixes = profile.allowedIPs
        hubAddress = profile.hubAddress
        mtu = profile.mtu
        peerPublicKey = profile.peerPublicKey
        hasPresharedKey = profile.hasPresharedKey
        importedAt = profile.importedAt
    }

    /// `savedImport` is the app's own date, used when the extension could not store the profile.
    init(_ info: ProfileInfo, savedImport: Date?) {
        endpoint = info.endpoint
        endpointHost = Self.host(of: info.endpoint)
        resolvedEndpoint = info.resolvedEndpoint
        addresses = info.addresses.map(SpokeProfile.stripHostPrefix)
        meshPrefixes = info.allowedIPs
        hubAddress = SpokeProfile.hubAddress(in: info.allowedIPs)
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
enum ProfileParser {
    /// The engine's limit; the hub's text is about 400 bytes.
    static let maxLength = 4096

    private enum Section: String { case interface = "Interface", peer = "Peer" }

    /// wg-quick keys that are valid elsewhere but never in a spoke profile; named in the error.
    private static let foreignKeys = ["DNS", "ListenPort", "FwMark", "Table", "PreUp", "PostUp", "PreDown",
                                      "PostDown", "SaveConfig", "Endpoint", "AllowedIPs", "PublicKey",
                                      "PresharedKey", "PersistentKeepalive", "PrivateKey", "Address", "MTU"]

    private static let interfaceKeys = ["PrivateKey", "Address", "MTU"]
    private static let peerKeys = ["PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"]

    /// For a text that doesn't start like a profile at all, such as another QR code.
    static let notAProfile = "This isn’t a WireGuard profile. Use the code or text the hub printed with "
        + "wgmesh admin spoke add."

    static func parse(_ text: String) -> Result<SpokeProfile, ProfileProblem> {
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
            let content = (raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if content.isEmpty { continue }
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
                        return .failure(ProfileProblem("\(at): the profile has a second [Peer] section. wgmesh connects to one hub."))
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
                    return .failure(ProfileProblem("\(at): wgmesh doesn’t use \(known) in [\(section.rawValue)]. "
                        + "Use the profile exactly as the hub printed it."))
                }
                return .failure(ProfileProblem("\(at): a setting wgmesh doesn’t know in [\(section.rawValue)]."))
            }
            if key != "Address" && key != "AllowedIPs" {
                guard seen.insert(key).inserted else {
                    return .failure(ProfileProblem("\(at): \(key) is given twice."))
                }
            }
            if let problem = draft.set(key, value) {
                return .failure(ProfileProblem("\(at): \(key) \(problem)."))
            }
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
            persistentKeepalive: draft.keepalive, hasPresharedKey: draft.hasPresharedKey, importedAt: nil))
    }

    /// What has been read so far. Each setter returns the rest of an error sentence, or nil.
    private struct Draft {
        var hasPrivateKey = false
        var hasPresharedKey = false
        var addresses: [String] = []
        var mtu: Int?
        var peerPublicKey: String?
        var endpoint: (host: String, port: UInt16)?
        var allowedIPs: [String] = []
        var keepalive: Int?

        mutating func set(_ key: String, _ value: String) -> String? {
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
                        guard IPText.inMeshRange(cidr) else {
                            return "may hold only mesh prefixes (inside 100.64.0.0/10 or fc00::/7)"
                        }
                        guard allowedIPs.count < 16 else { return "has too many entries" }
                        allowedIPs.append(cidr.text)
                    } else {
                        guard addresses.count < 4 else { return "has too many entries" }
                        addresses.append(cidr.text)
                    }
                }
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

// MARK: - Addresses

/// IP literals, prefixes and endpoints, read with `inet_pton` as the engine reads them with Rust's parsers.
enum IPText {
    struct Cidr {
        let bytes: [UInt8]
        let prefix: Int
        let text: String
    }

    static func v4(_ text: String) -> [UInt8]? {
        var addr = in_addr()
        guard inet_pton(AF_INET, text, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    static func v6(_ text: String) -> [UInt8]? {
        var addr = in6_addr()
        guard inet_pton(AF_INET6, text, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    /// `addr/prefix` or a bare address (a host prefix). With `network`, the host bits must be zero.
    static func cidr(_ text: String, network: Bool) -> Cidr? {
        let parts = text.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let address = parts[0].trimmingCharacters(in: .whitespaces)
        guard let bytes = v4(address) ?? v6(address) else { return nil }
        let max = bytes.count * 8
        var prefix = max
        if parts.count == 2 {
            let p = parts[1].trimmingCharacters(in: .whitespaces)
            guard !p.isEmpty, p.count <= 3, p.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int(p), n <= max
            else { return nil }
            prefix = n
        }
        if network {
            for bit in prefix..<max where bytes[bit / 8] & (0x80 >> UInt8(bit % 8)) != 0 {
                return nil
            }
        }
        return Cidr(bytes: bytes, prefix: prefix, text: "\(address)/\(prefix)")
    }

    /// Inside 100.64.0.0/10 (where mesh4 lives) or fc00::/7 (where the ULA lives).
    static func inMeshRange(_ cidr: Cidr) -> Bool {
        if cidr.bytes.count == 4 {
            return cidr.prefix >= 10 && cidr.bytes[0] == 100 && cidr.bytes[1] & 0xC0 == 64
        }
        return cidr.prefix >= 7 && cidr.bytes[0] & 0xFE == 0xFC
    }

    /// `a.b.c.d:port`, `[v6]:port` or `name:port`; the host comes back without brackets.
    static func endpoint(_ text: String) -> (host: String, port: UInt16)? {
        let host: String
        let portText: Substring
        if text.hasPrefix("[") {
            guard let close = text.range(of: "]:") else { return nil }
            host = String(text[text.index(after: text.startIndex)..<close.lowerBound])
            guard v6(host) != nil else { return nil }
            portText = text[close.upperBound...]
        } else {
            guard let colon = text.lastIndex(of: ":") else { return nil }
            host = String(text[..<colon])
            guard !host.contains(":"), v4(host) != nil || isDNSName(host) else { return nil }
            portText = text[text.index(after: colon)...]
        }
        guard !portText.isEmpty, portText.count <= 5, portText.utf8.allSatisfy({ (48...57).contains($0) }),
              let port = UInt16(portText), port != 0 else { return nil }
        return (host, port)
    }

    /// Labels of letters, digits and `-`, and a last label that is not all digits (config.rs `is_dns_name`).
    static func isDNSName(_ name: String) -> Bool {
        let trimmed = name.hasSuffix(".") ? String(name.dropLast()) : name
        guard !trimmed.isEmpty, trimmed.utf8.count <= 253 else { return false }
        let labels = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        if let last = labels.last, last.utf8.allSatisfy({ (48...57).contains($0) }) { return false }
        return labels.allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.utf8.allSatisfy { $0 == 45 || (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) }
        }
    }
}
