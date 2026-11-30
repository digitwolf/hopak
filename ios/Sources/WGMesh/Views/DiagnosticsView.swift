import CoreTransferable
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

/// The extension's checks and the app's own, the memory gauge, the raw reply and a shareable
/// report. While the tunnel is up and the app is in front, the reply is re-read every 5 s.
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
            extensionSection
            memorySection
            appSection
            if let report = model.report {
                replySection(report)
            }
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
            // 5 s at least: every message makes the extension log a `message` line.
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
                        Text("Run when the tunnel started at \(started, style: .time). Memory and the shared-container read refresh every 5 seconds while this tab is open.")
                    } else {
                        Text("Memory and the shared-container read refresh every 5 seconds while this tab is open.")
                    }
                } else if !awaitingFirstReply {
                    if let started = report.connectionStartedAt {
                        Text("From the last connection, which started at \(started, style: .time). Connect to run the checks again.")
                    } else {
                        Text("From the last connection. Connect to run the checks again.")
                    }
                }
            } else if model.status != .connected {
                Text("The extension runs these checks each time the tunnel starts. Connect on the Status tab to see them.")
            }
            if let error = model.reportError {
                Text("Couldn’t reach the extension: \(error)")
            }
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
                if let delta = report.runtimeDeltaMiB {
                    KeyValueRow("Runtime start-up", String(format: "%+.1f MiB", delta))
                }
            } else {
                Text("No memory reading yet.")
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Extension memory")
        } footer: {
            Text("iOS stops a packet-tunnel extension at about 50 MiB. wgmesh aims for 20 MiB and fails its tests above 30 MiB.")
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

    // MARK: Raw reply

    private func replySection(_ report: ExtensionReport) -> some View {
        Section("Extension reply") {
            DisclosureGroup("Raw reply (\(report.values.count) values)") {
                ForEach(report.values.keys.sorted(), id: \.self) { key in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(key)
                            .font(.caption.monospaced())
                        Text(report.values[key] ?? "")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    .textSelection(.enabled)
                }
            }
        }
    }

    // MARK: Share

    private var shareSection: some View {
        Section {
            // Built when shared, not on every render: the export time and live values are those
            // of the moment of sharing.
            ShareLink(
                item: DiagnosticsExport(model: model),
                subject: Text("wgmesh diagnostics"),
                preview: SharePreview("wgmesh diagnostics")
            ) {
                Label("Share report", systemImage: "square.and.arrow.up")
            }
        } footer: {
            Text("Plain text with everything on this screen. It includes the app’s identifiers and signing details, which contain your developer team ID.")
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
        .suggestedFileName("wgmesh-diagnostics.txt")
    }
}
