import Foundation
import WGMeshShared

/// The extension's answer to a `status` (or `forget`) message: a `TunnelReport` (WGMeshShared), with when it
/// arrived and which connection it came from. The checks the Diagnostics tab shows are derived here: the
/// engine's state first, then the extension's own checks in the order it sends them.
struct ExtensionReport: Sendable {
    let report: TunnelReport
    let receivedAt: Date
    /// `connectedDate` of the connection the reply came from; tells a current report from a stale one.
    let connectionStartedAt: Date?

    var engine: EngineStatus? { report.engine }
    var profile: ProfileInfo? { report.profile }

    /// The engine check, then the extension's checks with their titles.
    var checks: [Check] {
        [engineCheck] + report.checks.map { check in
            Check(id: "ext.\(check.id)", title: Self.title(for: check.id), level: check.outcome.level,
                  detail: check.detail, raw: nil)
        }
    }

    /// The memory reading in MiB, for the gauge; nil when the footprint could not be read.
    var memory: MemorySample? {
        guard let reading = report.memory, let footprint = reading.physFootprint else { return nil }
        return MemorySample(footprintMiB: Double(footprint) / 1_048_576,
                            availableMiB: Double(reading.available) / 1_048_576)
    }

    /// The rows shown before any reply exists. The section footer says when they run.
    static let placeholderChecks: [Check] = [
        "engine", ExtensionCheck.keychain, ExtensionCheck.group, ExtensionCheck.settings,
        ExtensionCheck.entitlement, ExtensionCheck.memory,
    ].map { Check(id: "ext.\($0)", title: title(for: $0), level: .notRun, detail: "Not run yet", raw: nil) }

    static func title(for id: String) -> String {
        switch id {
        case "engine": "WireGuard engine"
        case ExtensionCheck.keychain: "Keychain"
        case ExtensionCheck.group: "Shared container"
        case ExtensionCheck.settings: "Network settings"
        case ExtensionCheck.entitlement: "VPN entitlement"
        case ExtensionCheck.memory: "Memory"
        default: id
        }
    }

    private var engineCheck: Check {
        let title = Self.title(for: "engine")
        guard let engine else {
            return Check(id: "ext.engine", title: title, level: .warning,
                         detail: "The extension couldn’t read the engine’s status.", raw: nil)
        }
        let level: Check.Level
        var detail: String
        switch engine.state {
        case .running:
            level = engine.lastError == nil ? .passed : .warning
            detail = engine.handshakeAgeSeconds == nil ? "Running, no handshake yet." : "Running, with a session to the hub."
        case .starting:
            (level, detail) = (.info, "Starting.")
        case .suspended:
            (level, detail) = (.info, "Suspended while the device sleeps.")
        case .failed:
            (level, detail) = (.failed, "Stopped carrying traffic.")
        case .stopped:
            (level, detail) = (.info, "Not running.")
        case .unknown:
            (level, detail) = (.warning, "In a state this app doesn’t know.")
        }
        if let error = engine.lastError { detail += " Last error: \(error)" }
        return Check(id: "ext.engine", title: title, level: level, detail: detail, raw: engine.state.rawValue)
    }
}

extension ExtensionCheck.Outcome {
    var level: Check.Level {
        switch self {
        case .passed: .passed
        case .warning: .warning
        case .failed: .failed
        // From a newer extension: shown as a note rather than dropping the report.
        case .unknown: .info
        }
    }
}

/// The extension's memory in MiB, from the report's byte counts.
struct MemorySample: Sendable, Equatable {
    let footprintMiB: Double
    let availableMiB: Double?
}
