import Foundation
import UIKit
import HopakShared

/// The plain-text diagnostics report the Share row exports: everything on the Diagnostics tab, the
/// connection and the profile's public settings, in a fixed layout that reads well in a mail or an issue.
///
/// Built from typed fields only, never from a raw reply, so that no secret can slip in: no private or
/// preshared key (the app never has them after the import). It prints the two public keys, the hub's and
/// this device's, because comparing them with the hub is the first check when no handshake comes. It names
/// the app's identifiers (which carry the developer team ID; the Share footer says so) and the hub's
/// endpoint, but nothing about the person: no device name, no UDID.
enum ReportText {
    @MainActor
    static func make(_ model: TunnelModel) -> String {
        let iso = ISO8601DateFormatter()
        var lines: [String] = []
        func pad(_ key: String) -> String { key.padding(toLength: 15, withPad: " ", startingAt: 0) }

        lines.append("hopak diagnostics")
        lines.append("Exported \(iso.string(from: .now))")
        lines.append("")

        lines.append(pad("App") + "\(model.launch.versionText) on iOS \(UIDevice.current.systemVersion)")
        var vpn = model.heroState.title
        if model.status == .connected, let since = model.connectedDate {
            vpn += ", connected since \(iso.string(from: since))"
        }
        lines.append(pad("VPN") + vpn)
        if let failure = model.lastFailure {
            let origin = failure.userStarted ? "started in hopak" : "started by iOS"
            let what = failure.duringStart ? "start \(origin)" : "tunnel stopped"
            lines.append(pad("Last failure") + "\(iso.string(from: failure.date)), \(what), \(failure.codeText): "
                + failure.message)
        }
        let config = model.appChecks.first { $0.id == "app.config" }?.detail ?? "–"
        lines.append(pad("Configuration") + config)
        lines.append(pad("On demand") + (model.onDemandEnabled ? "on" : "off"))
        let ts = model.tunnelSettings
        var protoSummary = "\(ts.backend) (protocols: \(ts.protocols))"
        if ts.isQuinn {
            protoSummary += ", quic_port \(ts.quicPort), \(ts.certMode), \(ts.pqKem)/\(ts.pqSig), \(ts.congestion)"
        }
        lines.append(pad("Tunnel") + protoSummary)
        lines.append("")

        lines.append("Profile")
        if let facts = model.profileFacts {
            lines.append(pad("Endpoint") + facts.endpoint)
            if let original = facts.profileEndpoint {
                lines.append(pad("Set in hopak") + "yes, the profile has \(original)")
            }
            // Changed while connected: the next start uses this one, not the one the tunnel started with.
            if model.endpointChangePending, let next = model.savedEndpoint {
                lines.append(pad("Next start") + next + (model.endpointOverride == nil ? " (the profile’s)" : " (set in hopak)"))
            }
            // Only for the connection that is up: an older report may belong to another profile.
            if model.reportIsCurrent, let resolved = model.report?.engine?.endpoint ?? facts.resolvedEndpoint {
                lines.append(pad("Resolved") + resolved)
            }
            lines.append(pad("Addresses") + facts.addresses.joined(separator: ", "))
            lines.append(pad("Mesh") + facts.meshPrefixes.joined(separator: ", "))
            if facts.fullTunnel {
                lines.append(pad("Routes") + "all traffic (internet exit)")
                lines.append(pad("DNS") + (facts.dns.isEmpty ? "–" : facts.dns.joined(separator: ", ")))
            }
            lines.append(pad("Hub") + (facts.hubAddress ?? "–"))
            lines.append(pad("MTU") + "\(facts.mtu)")
            lines.append(pad("Preshared key") + (facts.hasPresharedKey ? "present" : "none"))
            lines.append(pad("Hub key") + facts.peerPublicKey)
            lines.append(pad("Device key") + (facts.publicKey ?? "– (connect to read it)"))
            lines.append(pad("Imported") + (facts.importedAt.map(iso.string(from:)) ?? "–"))
        } else {
            lines.append("none")
        }
        lines.append("")

        let report = model.report
        let state = report == nil ? "no report" : (model.reportIsCurrent ? "current" : "from the last connection")
        var heading = "Tunnel extension (\(state)"
        if let report {
            heading += ", tunnel started \(report.report.startedAt.map(iso.string(from:)) ?? "–")"
            heading += ", report at \(iso.string(from: report.receivedAt))"
        }
        lines.append(heading + ")")
        for check in report?.checks ?? ExtensionReport.placeholderChecks {
            lines.append(line(check))
        }
        if let report {
            lines.append(pad("Stored profile") + (report.report.profileStored ? "yes" : "no"))
            if let resolved = report.profile?.resolvedEndpoint, !model.reportIsCurrent {
                lines.append(pad("Resolved") + "\(resolved) (from the last connection)")
            }
        }
        if let memory = report?.memory {
            var text = String(format: "Memory: %.1f MiB in use", memory.footprintMiB)
            if let available = memory.availableMiB { text += String(format: ", %.1f MiB available", available) }
            lines.append(text + " (limit about 50 MiB)")
        } else {
            lines.append("Memory: no reading")
        }
        if let error = model.reportError {
            lines.append("Report problem: \(error)")
        }
        lines.append("")

        if let engine = report?.engine {
            lines.append("Tunnel engine")
            lines.append(pad("State") + engine.state.rawValue)
            if let backend = engine.backend {
                lines.append(pad("Backend") + backend)
            }
            if let compiled = engine.compiledBackends {
                lines.append(pad("Compiled") + compiled)
            }
            if let certMode = engine.certMode {
                lines.append(pad("Cert mode") + certMode)
            }
            if let kem = engine.pqKem, let sig = engine.pqSig {
                lines.append(pad("Post-quantum") + "\(kem) / \(sig)")
            }
            lines.append(pad("Handshake") + (engine.handshakeAgeSeconds.map { "\($0) s ago" } ?? "none"))
            lines.append(pad("Received") + "\(engine.rxBytes) bytes")
            lines.append(pad("Sent") + "\(engine.txBytes) bytes")
            lines.append(pad("Endpoint") + (engine.endpoint ?? "–"))
            lines.append(pad("Local port") + (engine.localPort.map(String.init) ?? "–"))
            lines.append(pad("Last error") + (engine.lastError ?? "none"))
            if let drops = engine.drops {
                lines.append(pad("Drops") + "tun_write \(drops.tunWrite), udp_send \(drops.udpSend), "
                    + "udp_recv_invalid \(drops.udpRecvInvalid)")
            }
            if let errors = engine.errors {
                lines.append(pad("Errors") + "tun \(errors.tun), tun_malformed \(errors.tunMalformed), udp \(errors.udp)")
            }
            lines.append("")
        }

        lines.append("This app")
        for check in model.appChecks {
            lines.append(line(check, preferRaw: check.id == "app.group"))
        }
        lines.append("")

        lines.append("Identifiers")
        lines.append(pad("App") + Identifiers.bundleID)
        lines.append(pad("Extension") + Identifiers.tunnelBundleID)
        lines.append(pad("App Group") + "\(Identifiers.appGroup) (derived \(Identifiers.derivedAppGroup))")
        return lines.joined(separator: "\n") + "\n"
    }

    /// `[level]  Title: value`. Checks print their detail; the app's shared-container check prints its
    /// two raw results, which say more.
    private static func line(_ check: Check, preferRaw: Bool = false) -> String {
        let tag = check.level.reportTag.padding(toLength: 11, withPad: " ", startingAt: 0)
        let value = preferRaw ? (check.raw ?? check.detail) : check.detail
        return "\(tag)\(check.title): \(value)"
    }
}
