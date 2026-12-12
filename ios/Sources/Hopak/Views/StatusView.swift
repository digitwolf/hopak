import NetworkExtension
import SwiftUI
import UIKit
import HopakShared

/// The first tab: whether the tunnel is on, the control to change it, the connection to the hub, and the
/// hub to reach. The hero shows the state, so this tab has no toolbar pill.
///
/// While the tab is visible, the app is in front and the tunnel is connected, the extension's report is
/// read every 2 seconds; the loop ends when the tab disappears, the app leaves the foreground or the
/// status changes.
struct StatusView: View {
    @EnvironmentObject private var model: TunnelModel
    @Environment(\.scenePhase) private var scenePhase

    /// Restarts the refresh loop when the status or the scene phase changes.
    private struct RefreshKey: Equatable {
        let status: NEVPNStatus
        let phase: ScenePhase
    }

    var body: some View {
        ScrollView {
            VStack(spacing: Theme.cardSpacing) {
                StatusHero()
                if model.setup == .installed, let facts = model.profileFacts {
                    ConnectionCard(facts: facts)
                }
                HubCard()
            }
            .padding(Theme.pagePadding)
            .frame(maxWidth: Theme.maxContentWidth)
            .frame(maxWidth: .infinity)
        }
        // Asks the extension again, e.g. after a failed reply.
        .refreshable { await model.refreshReport() }
        .navigationTitle("Hopak")
        .task(id: RefreshKey(status: model.status, phase: scenePhase)) {
            guard model.status == .connected, scenePhase == .active else { return }
            while !Task.isCancelled {
                await model.refreshReport()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }
}

/// The live connection: the latest handshake, the traffic, the endpoint and this device's addresses. Before
/// a connection it shows only what the profile says.
private struct ConnectionCard: View {
    let facts: ProfileFacts
    @EnvironmentObject private var model: TunnelModel

    /// After this long connected without a handshake, the card suggests where to look.
    private static let handshakeGrace: TimeInterval = 15

    var body: some View {
        Card(title: "Connection") {
            VStack(alignment: .leading, spacing: Theme.rowSpacing) {
                live
                endpointRow
                if let lan = facts.lanEndpoint {
                    KeyValueRow("Home Wi-Fi LAN", lan, mono: true, secondary: "Preferred on Wi-Fi with WAN fallback")
                }
                KeyValueRow(facts.addresses.count == 1 ? "This device" : "This device’s addresses",
                            facts.addresses.joined(separator: "\n"), mono: true)
            }
        }
    }

    @ViewBuilder
    private var live: some View {
        if model.status != .connected {
            Text(Self.notConnectedText(model.status))
                .foregroundStyle(.secondary)
        } else if model.reportIsCurrent, let engine = model.report?.engine {
            protocolRow(engine)
            carrierRow(engine)
            spvPostureRow(engine)
            postureRejectionBanner(engine)
            handshakeRow(engine)
            KeyValueRow("Received", Self.bytes(engine.rxBytes))
            KeyValueRow("Sent", Self.bytes(engine.txBytes))
            engineProblem(engine)
        } else if let error = model.reportError {
            VStack(alignment: .leading, spacing: 6) {
                Text("Couldn’t read the connection from the extension.")
                    .foregroundStyle(.secondary)
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button("Try again") { Task { await model.refreshReport() } }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(model.isFetchingReport)
            }
        } else {
            HStack(spacing: 8) {
                ProgressView()
                Text("Asking the extension…")
            }
            .foregroundStyle(.secondary)
        }
    }

    /// What the card says while there is no connection to read.
    private static func notConnectedText(_ status: NEVPNStatus) -> String {
        switch status {
        case .connecting: "Connecting…"
        case .reasserting: "Reconnecting after a network change…"
        case .disconnecting: "Disconnecting…"
        default: "Connect to see the handshake and the traffic."
        }
    }

    @ViewBuilder
    private func protocolRow(_ engine: EngineStatus) -> some View {
        if engine.backend == "quinn" {
            let kem = engine.pqKem == "x25519-mlkem768" ? "X25519+ML-KEM-768" : "ML-KEM-1024"
            let sig = engine.pqSig == "mldsa65" ? "ML-DSA-65" : "ML-DSA-87"
            let mode = engine.certMode == "owner-ca" ? "Owner CA X.509" : "Self-issued X.509"
            KeyValueRow("Protocol", "QUIC PQC", secondary: "\(kem) · \(sig) · \(mode)")
        } else if engine.backend == "wireguard" {
            KeyValueRow("Protocol", "WireGuard (Fallback)")
        }
    }

    @ViewBuilder
    private func carrierRow(_ engine: EngineStatus) -> some View {
        let label: String = switch engine.peerCarrier?.lowercased() {
        case "tcp": "TCP/443 Stealth Fallback"
        case "udp": "UDP Direct"
        default: engine.backend == "wireguard" ? "UDP Direct" : "UDP (Auto TCP/443 Fallback)"
        }
        KeyValueRow("Transport carrier", label)
    }

    @ViewBuilder
    private func spvPostureRow(_ engine: EngineStatus) -> some View {
        if engine.peerRot != nil || engine.peerOs != nil || engine.peerAttestation != nil || engine.peerEpoch != nil {
            let rot = engine.peerRot?.uppercased() ?? "unknown"
            let os = engine.peerOs ?? "unknown OS"
            let details: [String] = [
                engine.peerAttestation,
                engine.peerEpoch.map { "epoch \($0)" },
                engine.spvRequireHardwareRot == true ? "Hardware RoT required" : nil
            ].compactMap { $0 }
            KeyValueRow(
                "Gateway SPV posture",
                "\(rot) · \(os)",
                secondary: details.isEmpty ? nil : details.joined(separator: " · ")
            )
        } else if engine.spvRequireHardwareRot == true {
            KeyValueRow("SPV posture policy", "Hardware RoT required")
        }
    }

    @ViewBuilder
    private func postureRejectionBanner(_ engine: EngineStatus) -> some View {
        if let rej = engine.lastPostureRejection {
            let reported = [
                rej.peerRot.map { "RoT: \($0)" },
                rej.peerOs.map { "OS: \($0)" }
            ].compactMap { $0 }.joined(separator: " · ")
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Gateway rejected by Security Posture Policy (SPV)")
                        .font(.footnote.weight(.semibold))
                    Text("\(rej.violation)\(reported.isEmpty ? "" : " (\(reported))"). Adjust “Require Hardware RoT” in Settings or enroll the hub with a hardware-backed certificate.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: "exclamationmark.shield.fill").foregroundStyle(.red)
            }
        }
    }

    @ViewBuilder
    private func handshakeRow(_ engine: EngineStatus) -> some View {
        if let age = engine.handshakeAgeSeconds {
            KeyValueRow("Latest handshake", AgeText.short(age), spokenValue: AgeText.spoken(age))
        } else if model.hadSessionThisConnection {
            // GotaTun drops a session that is too old; the next packet or keepalive starts a new one.
            KeyValueRow("Latest handshake", "Session lapsed, trying again")
        } else {
            VStack(alignment: .leading, spacing: 6) {
                KeyValueRow("Latest handshake", "No handshake yet")
                if engine.lastPostureRejection == nil,
                   let since = model.connectedDate, Date.now.timeIntervalSince(since) > Self.handshakeGrace {
                    let activePort = engine.backend == "quinn"
                        ? "\(model.tunnelSettings.quicPort)"
                        : Self.port(of: facts.endpoint)
                    let protoName = engine.backend == "quinn" ? "QUIC PQC" : "WireGuard"
                    Label {
                        Text("The hub hasn’t answered over \(protoName). Check that the endpoint is right, that "
                            + "your router forwards UDP port \(activePort) to the hub, and that cellular data is "
                            + "enabled for Hopak in iOS Settings. On the same home Wi-Fi as your hub, issue the "
                            + "profile with --lan-endpoint if your router lacks NAT loopback.")
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                }
            }
        }
    }

    /// The engine's own trouble, in words; nothing when it runs without an error.
    @ViewBuilder
    private func engineProblem(_ engine: EngineStatus) -> some View {
        if engine.state != .running || engine.lastError != nil {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(Self.stateText(engine.state))
                    if let error = engine.lastError {
                        Text(error)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            }
            .font(.subheadline)
        }
    }

    /// The endpoint as written, with the address the engine sends to under it when it differs (a resolved
    /// name, or a NAT64-synthesised address on IPv6-only cellular), and whether it was set in hopak rather
    /// than taken from the profile.
    private var endpointRow: some View {
        let resolved = model.report?.engine?.endpoint ?? facts.resolvedEndpoint
        let shown = model.status == .connected && model.reportIsCurrent ? resolved : nil
        let address = shown.flatMap { $0 == facts.endpoint ? nil : $0 }
        let secondary: String? = switch (facts.profileEndpoint != nil, address) {
        case (true, let address?): "Set in hopak, resolved to \(address)"
        case (true, nil): "Set in hopak"
        case (false, let address?): "Resolved to \(address)"
        case (false, nil): nil
        }
        return KeyValueRow("Endpoint", facts.endpoint, mono: true, secondary: secondary)
    }

    private static func bytes(_ count: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: count), countStyle: .binary)
    }

    private static func port(of endpoint: String) -> String {
        endpoint.split(separator: ":").last.map(String.init) ?? "51820"
    }

    private static func stateText(_ state: EngineState) -> String {
        switch state {
        case .running: "The engine reported an error."
        case .starting: "The engine is starting."
        case .suspended: "The engine is suspended while the device sleeps."
        case .failed: "The engine stopped carrying traffic."
        case .stopped: "The engine isn’t running."
        case .unknown: "The engine is in a state this app doesn’t know."
        }
    }
}

/// The hub this device reaches: node 1 of the mesh. Spoke mode connects to the hub's gateway only, so the
/// card says that and does not list mesh members.
private struct HubCard: View {
    @EnvironmentObject private var model: TunnelModel
    @EnvironmentObject private var nav: RootNavigation

    var body: some View {
        Card(
            title: "Hub",
            footer: model.profile == nil ? nil
                : "This device connects to your hub’s gateway, as with the WireGuard app. Other devices in your "
                    + "mesh are reachable only where the hub forwards to them."
                    + (model.profileFacts?.fullTunnel == true
                        ? " Your internet traffic goes through the hub too (the internet exit)." : "")
        ) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Image(systemName: "server.rack")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(headline)
                        .font(.subheadline.weight(.semibold))
                    Text(detail)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityAction(named: "Copy hub address") {
                if let hub { UIPasteboard.general.string = hub }
            }
            if model.profile == nil {
                Button {
                    nav.profileSheet = .welcome
                } label: {
                    Label("How Hopak works & Linux hub setup", systemImage: "questionmark.circle")
                        .font(.footnote)
                }
                .buttonStyle(.borderless)
                .padding(.top, 2)
            }
        }
    }

    private var hub: String? { model.profileFacts?.hubAddress }

    private var headline: String {
        guard model.profile != nil else { return "No hub yet" }
        guard let hub else { return "Hub address unknown" }
        return "Your hub is \(hub)"
    }

    /// "Connected" comes when the engine starts, before any handshake, so reachability is promised only
    /// while a session exists; a session that lapsed is said to have lapsed, not to be still to come.
    private var detail: String {
        guard model.profile != nil else {
            return "Add the profile your hub printed for this device. The hub’s address appears here."
        }
        guard let hub else {
            return "The profile routes no IPv4 mesh prefix, so the hub’s address can’t be derived from it."
        }
        guard model.status == .connected else { return "Connect, then SSH or browse to \(hub)." }
        guard model.reportIsCurrent, let engine = model.report?.engine else {
            return "SSH or browse to \(hub) once the first handshake completes."
        }
        if engine.handshakeAgeSeconds != nil && engine.state == .running {
            return "SSH or browse to \(hub)."
        }
        if model.hadSessionThisConnection {
            return "The session to the hub lapsed. The tunnel is trying again."
        }
        return "SSH or browse to \(hub) once the first handshake completes."
    }
}

/// Short and spoken forms of an age in seconds: "12 s ago", "3 min ago".
enum AgeText {
    static func short(_ seconds: UInt64) -> String {
        switch seconds {
        case ..<60: "\(seconds) s ago"
        case ..<3600: "\(seconds / 60) min ago"
        default: "\(seconds / 3600) h ago"
        }
    }

    static func spoken(_ seconds: UInt64) -> String {
        let duration = Duration.seconds(Int64(clamping: seconds))
        let units: Set<Duration.UnitsFormatStyle.Unit> = seconds < 60 ? [.seconds] : (seconds < 3600 ? [.minutes] : [.hours])
        return duration.formatted(.units(allowed: units, width: .wide)) + " ago"
    }
}
