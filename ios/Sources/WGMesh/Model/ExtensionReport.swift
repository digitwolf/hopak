import Foundation

/// The extension's answer to a `status` message, parsed.
///
/// `PacketTunnelProvider.handleAppMessage` replies with a flat JSON object of strings: the results
/// it recorded when the tunnel started, plus `memoryNow` and `groupReadNow` read at reply time.
/// The rules below match those exact strings (and `GroupProbe` and `Memory.summary()` in
/// WGMeshShared), so changing a string there means changing its rule here.
struct ExtensionReport: Sendable {
    let values: [String: String]
    let receivedAt: Date
    /// `connectedDate` of the connection the reply came from; tells a current report from a stale one.
    let connectionStartedAt: Date?
    /// The six `ext.*` checks, in the order the Diagnostics tab shows them.
    let checks: [Check]
    let memory: MemorySample?
    let tunnelSettings: TunnelSettings?
    /// What starting the tokio runtime added to the extension's footprint.
    let runtimeDeltaMiB: Double?

    init(values: [String: String], receivedAt: Date, connectionStartedAt: Date?) {
        self.values = values
        self.receivedAt = receivedAt
        self.connectionStartedAt = connectionStartedAt
        runtimeDeltaMiB = values["runtime"].flatMap { Self.number(after: "phys_footprint ", in: $0) }
        checks = Self.checks(values, runtimeDelta: runtimeDeltaMiB)
        memory = (values["memoryNow"] ?? values["memory"]).flatMap(MemorySample.init(summary:))
        tunnelSettings = values["settings"].flatMap(TunnelSettings.init(reply:))
    }

    /// The rows shown before any reply exists. The section footer says when they run.
    static let placeholderChecks: [Check] = titles.map {
        Check(id: $0.id, title: $0.title, level: .notRun, detail: "Not run yet", raw: nil)
    }

    private static let titles: [(id: String, title: String)] = [
        ("ext.rust", "Rust crypto"),
        ("ext.runtime", "Rust async runtime"),
        ("ext.keychain", "Keychain"),
        ("ext.group", "Shared container"),
        ("ext.settings", "Network settings"),
        ("ext.entitlement", "VPN entitlement"),
    ]

    /// Finds `marker` and converts the run of `+-0123456789.` right after it; the first
    /// occurrence wins, which matters for `runtime` (its delta comes before the summary).
    static func number(after marker: String, in text: String) -> Double? {
        guard let range = text.range(of: marker) else { return nil }
        let allowed = Set("+-0123456789.")
        let run = text[range.upperBound...].prefix { allowed.contains($0) }
        return Double(run)
    }

    private static func checks(_ v: [String: String], runtimeDelta: Double?) -> [Check] {
        func check(_ id: String, _ level: Check.Level, _ detail: String, raw: String?) -> Check {
            let title = titles.first { $0.id == id }?.title ?? id
            return Check(id: id, title: title, level: level, detail: detail, raw: raw)
        }
        func missing(_ id: String) -> Check { check(id, .info, "No result in the reply.", raw: nil) }

        var out: [Check] = []

        if let raw = v["rust"] {
            out.append(raw.hasPrefix("wgm_probe_aead() = 0:")
                ? check("ext.rust", .passed, "ChaCha20-Poly1305 matches the RFC 8439 test vector.", raw: raw)
                : check("ext.rust", .failed, "The test vector didn’t match (\(raw)).", raw: raw))
        } else { out.append(missing("ext.rust")) }

        if let raw = v["runtime"] {
            if raw.contains("started") || raw == "wgm_probe_runtime_start() = 0" {
                var detail = "tokio started with 2 worker threads."
                if let delta = runtimeDelta { detail += " It added \(String(format: "%+.1f", delta)) MiB." }
                out.append(check("ext.runtime", .passed, detail, raw: raw))
            } else {
                out.append(check("ext.runtime", raw.contains("FAILED") ? .failed : .warning, raw, raw: raw))
            }
        } else { out.append(missing("ext.runtime")) }

        if let raw = v["keychain"] {
            out.append(raw.hasPrefix("stored and read back ok")
                ? check("ext.keychain", .passed, "Stored an item and read it back.", raw: raw)
                : check("ext.keychain", .failed, raw, raw: raw))
        } else { out.append(missing("ext.keychain")) }

        if let write = v["groupWrite"], let read = v["groupReadNow"] ?? v["groupRead"] {
            let raw = "\(write) | \(read)"
            let writeOK = write.hasPrefix("group write: ok")
            if !writeOK {
                out.append(check("ext.group", .failed, write, raw: raw))
            } else if read.hasSuffix(": absent") {
                out.append(check("ext.group", .warning, "Wrote its file, but the app’s file isn’t there.", raw: raw))
            } else if read.hasPrefix("group read ") {
                out.append(check("ext.group", .passed, "Wrote its file and read the app’s.", raw: raw))
            } else {
                out.append(check("ext.group", .failed, read, raw: raw))
            }
        } else { out.append(missing("ext.group")) }

        if let raw = v["settings"] {
            if raw.hasPrefix("applied:") {
                out.append(check("ext.settings", .passed, "Addresses, routes, MTU and DNS applied.", raw: raw))
            } else {
                let failed = raw.hasPrefix("setTunnelNetworkSettings failed")
                out.append(check("ext.settings", failed ? .failed : .warning, raw, raw: raw))
            }
        } else { out.append(missing("ext.settings")) }

        if let raw = v["profile"] {
            out.append(raw.contains("packet-tunnel-provider")
                ? check("ext.entitlement", .passed, "The extension’s profile allows a packet tunnel.", raw: raw)
                : check("ext.entitlement", .failed,
                        "The extension’s profile lacks the packet-tunnel entitlement.", raw: raw))
        } else { out.append(missing("ext.entitlement")) }

        return out
    }
}

/// The extension's memory, from a `Memory.summary()` line:
/// `phys_footprint 12.3 MiB, available 37.6 MiB`.
struct MemorySample: Sendable, Equatable {
    let footprintMiB: Double
    let availableMiB: Double?

    /// Nil when the footprint is unknown (`phys_footprint ?`): no reading, no gauge.
    init?(summary: String) {
        guard let footprint = ExtensionReport.number(after: "phys_footprint ", in: summary) else { return nil }
        footprintMiB = footprint
        availableMiB = ExtensionReport.number(after: "available ", in: summary)
    }
}

/// What the extension applied, from its `settings` result:
/// `applied: <IPv4>/32, <IPv6>/128, MTU <n>, DNS <domain>`. The app shows only these values and
/// never hard-codes the addresses.
struct TunnelSettings: Sendable, Equatable {
    let ipv4, ipv6, mtu, dns: String

    init?(reply: String) {
        let prefix = "applied: "
        guard reply.hasPrefix(prefix) else { return nil }
        let parts = reply.dropFirst(prefix.count).components(separatedBy: ", ")
        guard parts.count == 4, parts[2].hasPrefix("MTU "), parts[3].hasPrefix("DNS ") else { return nil }
        func address(_ s: String) -> String { String(s.split(separator: "/", maxSplits: 1).first ?? "") }
        ipv4 = address(parts[0])
        ipv6 = address(parts[1])
        mtu = String(parts[2].dropFirst("MTU ".count))
        dns = String(parts[3].dropFirst("DNS ".count))
        guard !ipv4.isEmpty, !ipv6.isEmpty else { return nil }
    }
}
