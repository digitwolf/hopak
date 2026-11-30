import Darwin
import Foundation
import Network

/// The hub's address as the engine takes it.
struct ResolvedEndpoint: Equatable, Sendable {
    /// A numeric address without brackets or scope; `tunnelRemoteAddress` takes it as it is.
    let ip: String
    let port: UInt16
    let isIPv6: Bool

    /// "a.b.c.d:port" or "[v6]:port", the forms `wgm_spoke_start` and `wgm_spoke_set_endpoint` accept.
    var engineText: String { isIPv6 ? "[\(ip)]:\(port)" : "\(ip):\(port)" }
}

/// Why a name did not resolve: a plain sentence that names it, for the app, and the resolver's own words
/// for the log.
struct ResolutionError: Error, Sendable {
    let message: String
    let logLine: String
}

/// Resolves the endpoint's host with `getaddrinfo`, which also handles NAT64.
///
/// Every endpoint goes through `getaddrinfo`, IP literals included and never with `AI_NUMERICHOST`: on
/// IPv6-only cellular with NAT64 that is how an IPv4 literal (a `--lan-endpoint`, say) or a name with only an
/// A record comes back as a synthesised IPv6 address. `AI_ADDRCONFIG` drops families the device has no
/// address in, but once the tunnel is up the utun itself holds an IPv4 address, so the caller also states
/// which family the current path supports.
enum EndpointResolver {
    enum Family: Sendable {
        case ipv4, ipv6
    }

    /// `getaddrinfo` has no timeout of its own; a name that takes longer than this counts as unresolved.
    static let timeout: DispatchTimeInterval = .seconds(10)

    /// The family the path can reach the hub over, or nil when both (or neither) are known to work, in which
    /// case `getaddrinfo`'s own order (RFC 6724) decides.
    static func preferredFamily(for path: NWPath?) -> Family? {
        guard let path, path.status == .satisfied else { return nil }
        switch (path.supportsIPv4, path.supportsIPv6) {
        case (true, false): return .ipv4
        case (false, true): return .ipv6
        default: return nil
        }
    }

    /// Resolves `host`, waiting at most `timeout`, and picks the first address of the preferred family, or
    /// the first address. Blocks the caller.
    static func resolve(host: String, port: UInt16, prefer family: Family?) -> Result<ResolvedEndpoint, ResolutionError> {
        let box = ResultBox()
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            box.set(lookup(host: host, port: port))
            done.signal()
        }
        guard done.wait(timeout: .now() + timeout) == .success, let result = box.get() else {
            return .failure(ResolutionError(
                message: "DNS didn’t answer for \(host) within \(timeoutSeconds) seconds. Check that this device has a working network.",
                logLine: "resolving \(host): no answer within \(timeoutSeconds) s"))
        }
        return result.flatMap { candidates in
            let match = family.flatMap { family in candidates.first { $0.isIPv6 == (family == .ipv6) } }
            guard let chosen = match ?? candidates.first else {
                return .failure(ResolutionError(message: "\(host) has no address this network can reach.",
                                                logLine: "resolving \(host): no usable address"))
            }
            return .success(chosen)
        }
    }

    /// `timeout` in whole seconds, for the messages.
    private static var timeoutSeconds: Int {
        if case .seconds(let seconds) = timeout { return seconds }
        return 10
    }

    /// A plain sentence for the common `getaddrinfo` failures. With `AI_ADDRCONFIG`, a device without a
    /// usable network also gets `EAI_NONAME`, so that sentence names both causes.
    private static func explain(_ rc: Int32, host: String) -> String {
        switch rc {
        case EAI_NONAME:
            "\(host) has no address on this network, or the name doesn’t exist. Check that this device is online "
                + "and that the endpoint’s name is right."
        case EAI_AGAIN, EAI_FAIL:
            "DNS didn’t answer for \(host). Check that this device has a working network."
        default:
            "Couldn’t look up \(host)."
        }
    }

    /// Every UDP address `getaddrinfo` returns, in its order.
    private static func lookup(host: String, port: UInt16) -> Result<[ResolvedEndpoint], ResolutionError> {
        var hints = addrinfo()
        hints.ai_flags = AI_ADDRCONFIG
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_protocol = IPPROTO_UDP
        var list: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, String(port), &hints, &list)
        guard rc == 0 else {
            let reason = rc == EAI_SYSTEM ? String(cString: strerror(errno)) : String(cString: gai_strerror(rc))
            return .failure(ResolutionError(message: explain(rc, host: host),
                                            logLine: "resolving \(host): getaddrinfo \(rc): \(reason)"))
        }
        defer { freeaddrinfo(list) }

        var out: [ResolvedEndpoint] = []
        var node = list
        while let info = node?.pointee {
            if let address = info.ai_addr, let ip = numeric(address, family: info.ai_family),
               !out.contains(where: { $0.ip == ip }) {
                out.append(ResolvedEndpoint(ip: ip, port: port, isIPv6: info.ai_family == AF_INET6))
            }
            node = info.ai_next
        }
        return .success(out)
    }

    /// `inet_ntop` of the address alone, so no `%scope` suffix reaches the engine.
    private static func numeric(_ address: UnsafeMutablePointer<sockaddr>, family: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let written: UnsafePointer<CChar>?
        switch family {
        case AF_INET:
            written = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                var addr = sin.pointee.sin_addr
                return inet_ntop(AF_INET, &addr, &buffer, socklen_t(buffer.count))
            }
        case AF_INET6:
            written = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                var addr = sin6.pointee.sin6_addr
                return inet_ntop(AF_INET6, &addr, &buffer, socklen_t(buffer.count))
            }
        default:
            return nil
        }
        guard written != nil else { return nil }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

/// Carries the lookup's result from the resolving thread to a caller that may have stopped waiting.
private final class ResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<[ResolvedEndpoint], ResolutionError>?

    func set(_ result: Result<[ResolvedEndpoint], ResolutionError>) { lock.withLock { value = result } }
    func get() -> Result<[ResolvedEndpoint], ResolutionError>? { lock.withLock { value } }
}
