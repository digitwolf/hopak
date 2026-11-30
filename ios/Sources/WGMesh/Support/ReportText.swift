import Foundation
import UIKit
import WGMeshShared

/// The plain-text diagnostics report the Share row exports: everything on the Diagnostics tab,
/// in a fixed layout that reads well in a mail or an issue.
///
/// It names the app's identifiers (which carry the developer team ID; the Share footer says so)
/// but nothing about the person: no device name, no UDID.
enum ReportText {
    @MainActor
    static func make(_ model: TunnelModel) -> String {
        let iso = ISO8601DateFormatter()
        var lines: [String] = []
        func pad(_ key: String) -> String { key.padding(toLength: 15, withPad: " ", startingAt: 0) }

        lines.append("wgmesh diagnostics")
        lines.append("Exported \(iso.string(from: .now))")
        lines.append("")

        lines.append(pad("App") + "\(model.launch.versionText) on iOS \(UIDevice.current.systemVersion)")
        var vpn = model.heroState.title
        if model.status == .connected, let since = model.connectedDate {
            vpn += ", connected since \(iso.string(from: since))"
        }
        lines.append(pad("VPN") + vpn)
        let config = model.appChecks.first { $0.id == "app.config" }?.detail ?? "–"
        lines.append(pad("Configuration") + config)
        lines.append("")

        let report = model.report
        let state = report == nil ? "no report" : (model.reportIsCurrent ? "current" : "from the last connection")
        var heading = "Tunnel extension (\(state)"
        if let report {
            heading += ", checks from \(report.connectionStartedAt.map(iso.string(from:)) ?? "–")"
            heading += ", live values at \(iso.string(from: report.receivedAt))"
        }
        lines.append(heading + ")")
        for check in report?.checks ?? ExtensionReport.placeholderChecks {
            lines.append(line(check))
        }
        if let memory = report?.memory {
            var text = String(format: "Memory: %.1f MiB in use", memory.footprintMiB)
            if let available = memory.availableMiB { text += String(format: ", %.1f MiB available", available) }
            lines.append(text + " (limit about 50 MiB)")
        } else {
            lines.append("Memory: no reading")
        }
        if let error = model.reportError {
            lines.append("Couldn’t reach the extension: \(error)")
        }
        lines.append("")

        lines.append("This app")
        for check in model.appChecks {
            lines.append(line(check, preferRaw: check.id == "app.group"))
        }
        lines.append("")

        lines.append("Identifiers")
        lines.append(pad("App") + Identifiers.bundleID)
        lines.append(pad("Extension") + Identifiers.tunnelBundleID)
        lines.append(pad("App Group") + "\(Identifiers.appGroup) (derived \(Identifiers.derivedAppGroup))")

        if let report {
            lines.append("")
            lines.append("Extension reply (raw)")
            for key in report.values.keys.sorted() {
                lines.append("\(key) = \(report.values[key] ?? "")")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// `[level]  Title: value`. Extension checks print the raw reply; app checks their detail,
    /// except the shared container, whose two raw results say more.
    private static func line(_ check: Check, preferRaw: Bool = true) -> String {
        let tag = check.level.reportTag.padding(toLength: 11, withPad: " ", startingAt: 0)
        let value = preferRaw ? (check.raw ?? check.detail) : check.detail
        return "\(tag)\(check.title): \(value)"
    }
}
