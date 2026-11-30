import SwiftUI

/// The first tab: whether the tunnel is on, the control to change it, what the tunnel applied,
/// and where the mesh will appear. The hero shows the state, so this tab has no toolbar pill.
struct StatusView: View {
    @EnvironmentObject private var model: TunnelModel

    var body: some View {
        ScrollView {
            VStack(spacing: Theme.cardSpacing) {
                StatusHero()
                if model.setup == .installed {
                    TunnelSettingsCard()
                }
                MeshCard()
            }
            .padding(Theme.pagePadding)
            .frame(maxWidth: Theme.maxContentWidth)
            .frame(maxWidth: .infinity)
        }
        // Asks the extension again, e.g. after a failed first reply.
        .refreshable { await model.refreshReport() }
        .navigationTitle("wgmesh")
    }
}

/// What the extension applied, read only from its `settings` reply: nothing here is hard-coded.
private struct TunnelSettingsCard: View {
    @EnvironmentObject private var model: TunnelModel

    var body: some View {
        Card(
            title: "Tunnel addresses",
            footer: "Fixed test settings built into this version. Only traffic for the mesh’s test ranges "
                + "enters the tunnel, and this build drops it. The rest of your traffic is unaffected."
        ) {
            content
        }
    }

    @ViewBuilder
    private var content: some View {
        if model.status != .connected {
            Text("Connect to see the addresses and DNS the tunnel applies.")
                .foregroundStyle(.secondary)
        } else if model.reportIsCurrent, let report = model.report {
            if let settings = report.tunnelSettings {
                VStack(alignment: .leading, spacing: Theme.rowSpacing) {
                    KeyValueRow("IPv4 address", settings.ipv4, mono: true)
                    KeyValueRow("IPv6 address", settings.ipv6, mono: true)
                    KeyValueRow("MTU", settings.mtu)
                    KeyValueRow("DNS domain", settings.dns, mono: true)
                    if let since = model.connectedDate {
                        KeyValueRow("Connected since", since.formatted(date: .omitted, time: .shortened))
                    }
                }
            } else {
                unreadable(raw: report.values["settings"], error: nil)
            }
        } else if let error = model.reportError {
            unreadable(raw: nil, error: error)
        } else {
            HStack(spacing: 8) {
                ProgressView()
                Text("Asking the extension…")
            }
            .foregroundStyle(.secondary)
        }
    }

    private func unreadable(raw: String?, error: String?) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Couldn’t read the settings from the extension.")
                .foregroundStyle(.secondary)
            if let error {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let raw {
                Text(raw)
                    .font(.footnote.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            if error != nil {
                Button("Try again") { Task { await model.refreshReport() } }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(model.isFetchingReport)
            }
        }
    }
}

/// Where the peers will be. In this build it says so in words; there is no control to press.
/// A compact row, not a `ContentUnavailableView`, so it does not outweigh the hero.
private struct MeshCard: View {
    var body: some View {
        Card(title: "Mesh") {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Image(systemName: "laptopcomputer.and.iphone")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Not part of a mesh yet")
                        .font(.subheadline.weight(.semibold))
                    Text("Devices in your mesh will appear here. Joining a mesh by scanning a QR code "
                        + "from your hub comes in a later version.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .accessibilityElement(children: .combine)
        }
    }
}
