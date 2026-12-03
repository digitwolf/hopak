import Darwin
import Foundation

/// IP literals, prefixes and endpoints, read with `inet_pton` as the engine reads them with Rust's parsers
/// (ios/spoke-engine/src/config.rs). Shared: the app checks a profile and the endpoint the owner types with
/// it, and the extension checks that endpoint again when it reads it from the configuration.
public enum IPText {
    public struct Cidr: Sendable {
        public let bytes: [UInt8]
        public let prefix: Int
        public let text: String
    }

    public static func v4(_ text: String) -> [UInt8]? {
        var addr = in_addr()
        guard inet_pton(AF_INET, text, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    public static func v6(_ text: String) -> [UInt8]? {
        var addr = in6_addr()
        guard inet_pton(AF_INET6, text, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    /// Whether `host` is an IP literal (IPv6 without brackets) rather than a name.
    public static func isIP(_ host: String) -> Bool {
        v4(host) != nil || v6(host) != nil
    }

    /// `addr/prefix` or a bare address (a host prefix). With `network`, the host bits must be zero.
    public static func cidr(_ text: String, network: Bool) -> Cidr? {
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
    public static func inMeshRange(_ cidr: Cidr) -> Bool {
        if cidr.bytes.count == 4 {
            return cidr.prefix >= 10 && cidr.bytes[0] == 100 && cidr.bytes[1] & 0xC0 == 64
        }
        return cidr.prefix >= 7 && cidr.bytes[0] & 0xFE == 0xFC
    }

    /// `0.0.0.0/0` or `::/0`: the default routes of a profile with the internet exit (DESIGN.md section 9.1,
    /// row 138), which the engine takes beside the mesh prefixes, both together (config.rs
    /// `is_default_route`).
    public static func isDefaultRoute(_ cidr: Cidr) -> Bool {
        cidr.prefix == 0 && cidr.bytes.allSatisfy { $0 == 0 }
    }

    /// An IPv4 address in dotted-quad form as Rust's `Ipv4Addr` parser reads it: four decimal octets of one
    /// to three ASCII digits, at most 255, without a leading zero ("198.51.100.053" is refused). The engine
    /// reads a `DNS` entry this way; written out here rather than left to `inet_pton`, so that the two
    /// parsers agree on it whatever the C library does.
    public static func dottedQuad(_ text: String) -> [UInt8]? {
        let parts = text.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var bytes: [UInt8] = []
        for part in parts {
            guard (1...3).contains(part.count), part.allSatisfy({ (48...57).contains($0) }),
                  part.count == 1 || part.first != UInt8(ascii: "0") else { return nil }
            let value = part.reduce(0) { $0 * 10 + Int($1 - 48) }
            guard value <= 255 else { return nil }
            bytes.append(UInt8(value))
        }
        return bytes
    }

    /// `a.b.c.d:port`, `[v6]:port` or `name:port`; the host comes back without brackets. An IPv4-mapped
    /// IPv6 host (`[::ffff:192.0.2.7]`) comes back as its IPv4 address, as the engine's `canonical_ip` has it.
    public static func endpoint(_ text: String) -> (host: String, port: UInt16)? {
        let host: String
        let portText: Substring
        if text.hasPrefix("[") {
            guard let close = text.range(of: "]:") else { return nil }
            let literal = String(text[text.index(after: text.startIndex)..<close.lowerBound])
            guard let bytes = v6(literal) else { return nil }
            host = mappedV4(bytes) ?? literal
            portText = text[close.upperBound...]
        } else {
            guard let colon = text.lastIndex(of: ":") else { return nil }
            host = String(text[..<colon])
            guard !host.contains(":"), v4(host) != nil || isDNSName(host) else { return nil }
            portText = text[text.index(after: colon)...]
        }
        guard isPort(portText), let port = UInt16(portText) else { return nil }
        return (host, port)
    }

    /// The IPv4 address an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) stands for, as dotted text; nil for
    /// any other IPv6 address (Rust's `to_ipv4_mapped`).
    public static func mappedV4(_ v6: [UInt8]) -> String? {
        guard v6.count == 16, v6[0..<10].allSatisfy({ $0 == 0 }), v6[10] == 0xFF, v6[11] == 0xFF else { return nil }
        return v6[12...].map(String.init).joined(separator: ".")
    }

    /// 1 to 65535 in ASCII digits, as the engine reads a port.
    public static func isPort(_ text: Substring) -> Bool {
        guard !text.isEmpty, text.count <= 5, text.utf8.allSatisfy({ (48...57).contains($0) }),
              let port = UInt16(text) else { return false }
        return port != 0
    }

    /// "home.example.net:51820" or "[2001:db8::7]:51820": how a profile writes an endpoint.
    public static func endpointText(host: String, port: UInt16) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// Labels of letters, digits and `-`, and a last label that is not all digits (config.rs `is_dns_name`).
    public static func isDNSName(_ name: String) -> Bool {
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
