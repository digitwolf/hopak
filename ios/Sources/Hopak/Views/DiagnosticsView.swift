import CoreTransferable
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers
import HopakShared

/// The extension's checks and the app's own, the memory gauge, the engine's counters and a shareable
/// report. While the tunnel is up and the app is in front, the report is re-read every 5 s.
struct DiagnosticsView: View {
    @EnvironmentObject private var model: TunnelModel
    @Environment(\.scenePhase) private var scenePhase

    /// Restarts the refresh loop when the status or the scene phase changes.
    private struct RefreshKey: Equatable {
        let status: NEVPNStatus
        let phase: ScenePhase
    }

    var body: some View {
        List {
            if let failure = model.lastFailure {
                failureSection(failure)
            }
            extensionSection
            memorySection
            if let engine = model.report?.engine {
                engineSection(engine)
            }
            appSection
            shareSection
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Diagnostics")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { StatusPill() }
        }
        .onAppear { model.refreshAppChecks() }
        .refreshable {
            model.refreshAppChecks()
            await model.refreshReport()
        }
        .task(id: RefreshKey(status: model.status, phase: scenePhase)) {
            guard model.status == .connected, scenePhase == .active else { return }
            while !Task.isCancelled {
                await model.refreshReport()
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    // MARK: Tunnel extension

    /// Connected, but the reply for this connection has not arrived yet.
    private var awaitingFirstReply: Bool {
        model.status == .connected && !model.reportIsCurrent && model.reportError == nil
    }

    /// Connected, no report at all, and the extension did not answer: the placeholders would
    /// wrongly say the checks have not run.
    private var noAnswer: Bool {
        model.status == .connected && model.report == nil && model.reportError != nil
    }

    private var extensionSection: some View {
        Section {
            if awaitingFirstReply {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("Asking the extension…")
                }
                .foregroundStyle(.secondary)
            } else if noAnswer {
                Label {
                    Text("The extension didn’t answer.")
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                Button("Try again") { Task { await model.refreshReport() } }
                    .disabled(model.isFetchingReport)
            } else {
                ForEach(model.report?.checks ?? ExtensionReport.placeholderChecks) { CheckRow(check: $0) }
            }
        } header: {
            Text("Tunnel extension")
        } footer: {
            extensionFooter
        }
    }

    @ViewBuilder
    private var extensionFooter: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let report = model.report {
                if model.reportIsCurrent {
                    // Static text: a relative time here would tick every second and reset with each poll.
                    if let started = report.connectionStartedAt {
                        Text("From the tunnel that started at \(started, style: .time). The report refreshes every 5 seconds while this tab is open.")
                    } else {
                        Text("The report refreshes every 5 seconds while this tab is open.")
                    }
                } else if !awaitingFirstReply {
                    if let started = report.connectionStartedAt {
                        Text("From the last connection, which started at \(started, style: .time). Connect to run the checks again.")
                    } else {
                        Text("From the last connection. Connect to run the checks again.")
                    }
                }
            } else if model.status != .connected {
                Text("The extension makes these checks while the tunnel runs. Connect on the Status tab to see them.")
            }
            if let error = model.reportError {
                Text(error)
            }
        }
    }

    // MARK: Last failure

    /// The extension's own sentence for the last start that failed or tunnel that stopped, also when iOS
    /// started it and no alert was shown.
    private func failureSection(_ failure: FailureNote) -> some View {
        Section {
            Label {
                VStack(alignment: .leading, spacing: 4) {
                    Text(failure.message)
                    Text(Self.failureOrigin(failure))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            }
            .accessibilityElement(children: .combine)
        } header: {
            Text("Last failure")
        }
    }

    private static func failureOrigin(_ failure: FailureNote) -> String {
        let when = failure.date.formatted(date: .abbreviated, time: .shortened)
        switch (failure.duringStart, failure.userStarted) {
        case (true, true): return "A start you asked for, \(when)."
        case (true, false): return "A start by iOS (on demand, Settings or Control Center), \(when)."
        case (false, _): return "The tunnel stopped, \(when)."
        }
    }

    // MARK: Memory

    private var memorySection: some View {
        Section {
            if let report = model.report, let memory = report.memory {
                MemoryGauge(sample: memory, stale: !model.reportIsCurrent)
                if let available = memory.availableMiB {
                    KeyValueRow("Available to the extension", String(format: "%.1f MiB", available))
                }
            } else {
                Text("No memory reading yet.")
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Extension memory")
        } footer: {
            Text("iOS stops a packet-tunnel extension at about 50 MiB. hopak aims for 20 MiB and fails its tests above 30 MiB.")
        }
    }

    // MARK: This app

    private var appSection: some View {
        Section {
            ForEach(model.appChecks) { CheckRow(check: $0) }
        } header: {
            Text("This app")
        } footer: {
            Text("Pull down to check again.")
        }
    }

    // MARK: Engine

    /// The engine's state and what it counted; the counters exist only while it runs.
    private func engineSection(_ engine: EngineStatus) -> some View {
        Section {
            KeyValueRow("State", Self.stateName(engine.state))
            if let backend = engine.backend {
                KeyValueRow("Backend", backend == "quinn" ? "QUIC (PQC mTLS)" : "WireGuard (GotaTun)")
            }
            if let compiled = engine.compiledBackends {
                KeyValueRow("Compiled backends", compiled)
            }
            if let certMode = engine.certMode {
                KeyValueRow("Certificate mode", certMode)
            }
            if let kem = engine.pqKem {
                KeyValueRow("Key exchange", kem)
            }
            if let sig = engine.pqSig {
                KeyValueRow("Signatures", sig)
            }
            if let error = engine.lastError {
                KeyValueRow("Last error", error, stacked: true)
            }
            if let port = engine.localPort {
                KeyValueRow("Local UDP port", "\(port)")
            }
            if let drops = engine.drops {
                KeyValueRow("Packets dropped for the tunnel", "\(drops.tunWrite)")
                KeyValueRow("Datagrams dropped on send", "\(drops.udpSend)")
                KeyValueRow("Invalid datagrams received", "\(drops.udpRecvInvalid)")
            }
            if let errors = engine.errors {
                KeyValueRow("Tunnel errors", "\(errors.tun)")
                KeyValueRow("Malformed packets", "\(errors.tunMalformed)")
                KeyValueRow("UDP errors", "\(errors.udp)")
            }
        } header: {
            Text("Tunnel engine")
        } footer: {
            Text(model.reportIsCurrent
                ? "Counted since the tunnel started. A few dropped or invalid datagrams are normal on a changing network."
                : "From the last connection.")
        }
    }

    static func stateName(_ state: EngineState) -> String {
        switch state {
        case .starting: "Starting"
        case .running: "Running"
        case .suspended: "Suspended"
        case .failed: "Failed"
        case .stopped: "Stopped"
        case .unknown: "Unknown"
        }
    }

    // MARK: Share

    private var shareSection: some View {
        Section {
            // Built when shared, not on every render: the export time and live values are those
            // of the moment of sharing.
            ShareLink(
                item: DiagnosticsExport(model: model),
                subject: Text("hopak diagnostics"),
                preview: SharePreview("hopak diagnostics")
            ) {
                Label("Share report", systemImage: "square.and.arrow.up")
            }
        } footer: {
            Text("Plain text with everything on this screen, your hub’s endpoint and the two public keys. It never contains the private or preshared key. It includes the app’s identifiers and signing details, which contain your developer team ID.")
        }
    }
}

/// The shared diagnostics report. The text is built when the share sheet asks for it.
private struct DiagnosticsExport: Transferable {
    let model: TunnelModel

    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .utf8PlainText) { export in
            Data(await export.model.reportText().utf8)
        }
        .suggestedFileName("hopak-diagnostics.txt")
    }
}
