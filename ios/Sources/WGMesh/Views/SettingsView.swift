import SwiftUI
import UIKit
import WGMeshShared

/// Local state of the Settings tab, as an `ObservableObject` because this toolchain lacks the `State` macro.
@MainActor
final class SettingsUIState: ObservableObject {
    @Published var confirmRemove = false
    @Published var reinstalling = false
}

/// Install, reinstall or remove the VPN configuration; what this build is; its version,
/// identifiers and signing profile.
struct SettingsView: View {
    @EnvironmentObject private var model: TunnelModel
    @EnvironmentObject private var nav: RootNavigation
    @StateObject private var ui = SettingsUIState()
    /// Set on removal too, so a deliberate removal does not bring Onboarding back at next launch.
    @AppStorage("onboarding.done") private var onboardingDone = false

    var body: some View {
        List {
            configurationSection
            buildSection
            identifiersSection
            profileSection
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Settings")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { StatusPill() }
        }
        .sensoryFeedback(.success, trigger: model.reinstallCount)
    }

    // MARK: VPN configuration

    private var configurationSection: some View {
        Section {
            configurationLabel
            switch model.setup {
            case .loading:
                EmptyView()
            case .failed(let message):
                Text(message).foregroundStyle(.secondary)
                Button("Try again") { Task { await model.load() } }
            case .missing:
                Button {
                    // Onboarding explains the system prompt first; it is the only path to the first save.
                    nav.showOnboarding = true
                } label: {
                    Label("Add VPN configuration", systemImage: "plus.circle")
                }
                .disabled(model.isBusy)
            case .installed:
                if let name = model.configurationName {
                    KeyValueRow("Name in iOS Settings", name)
                }
                Button {
                    let ui = self.ui
                    ui.reinstalling = true
                    Task {
                        await model.reinstall()
                        ui.reinstalling = false
                    }
                } label: {
                    Label {
                        Text("Reinstall VPN configuration")
                    } icon: {
                        if ui.reinstalling {
                            ProgressView()
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                }
                .disabled(model.isBusy)
                Button(role: .destructive) {
                    ui.confirmRemove = true
                } label: {
                    Label("Remove VPN configuration", systemImage: "trash")
                }
                .disabled(model.isBusy)
                // On the button, so the iPad popover points at it.
                .confirmationDialog("Remove the VPN configuration?", isPresented: $ui.confirmRemove, titleVisibility: .visible) {
                    Button("Remove", role: .destructive) {
                        onboardingDone = true
                        Task { await model.remove() }
                    }
                } message: {
                    Text("wgmesh disconnects and disappears from iOS Settings. You can add it again later.")
                }
            }
        } header: {
            Text("VPN configuration")
        } footer: {
            switch model.setup {
            case .missing:
                Text("iOS asks you to allow it and may ask for your passcode. Only the mesh’s test addresses go through the tunnel.")
            case .installed:
                Text("Reinstall after rebuilding the app with a different signing identity, or if iOS reports the configuration as invalid. Removing it disconnects wgmesh.")
            default:
                EmptyView()
            }
        }
    }

    @ViewBuilder
    private var configurationLabel: some View {
        switch model.setup {
        case .loading:
            Label { Text("Checking…") } icon: { ProgressView() }
        case .missing:
            Label { Text("Not installed") } icon: {
                Image(systemName: "circle.dashed").foregroundStyle(.secondary)
            }
        case .failed:
            warningLabel("Couldn’t read the VPN configuration")
        case .installed:
            // Same precedence as the Status hero: build mismatch first.
            if !model.providerMatches {
                warningLabel("Installed for a different build")
            } else if !model.isEnabled {
                warningLabel("Installed, not selected")
            } else {
                Label { Text("Installed") } icon: {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                }
            }
        }
    }

    private func warningLabel(_ text: String) -> some View {
        Label { Text(text) } icon: {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
    }

    // MARK: This build

    private var buildSection: some View {
        Section("This build") {
            Text("This is a test build of wgmesh. When you connect, the tunnel extension checks that its Rust code, the Keychain and the shared container work on this \(UIDevice.current.localizedModel), and reports how much memory it uses.")
            Text("It doesn’t join a mesh, reach other devices or carry traffic yet. Joining a mesh by scanning a QR code comes in a later version.")
            KeyValueRow("Version", model.launch.versionText)
            KeyValueRow("iOS", UIDevice.current.systemVersion)
            // This build never enables on-demand; it comes after enrolment.
            KeyValueRow("Connect on demand", "Off")
        }
    }

    // MARK: Identifiers

    private var identifiersSection: some View {
        Section {
            KeyValueRow("App", Identifiers.bundleID, mono: true, stacked: true)
            KeyValueRow("Tunnel extension", Identifiers.tunnelBundleID, mono: true, stacked: true)
            KeyValueRow("App Group", Identifiers.appGroup, mono: true, stacked: true)
            if Identifiers.derivedAppGroup != Identifiers.appGroup {
                KeyValueRow("Derived App Group", Identifiers.derivedAppGroup, mono: true, stacked: true)
            }
        } header: {
            Text("Identifiers")
        } footer: {
            Text("Read from the installed app. xtool adds your developer team ID when it signs, so these differ from the names in the source.")
        }
    }

    // MARK: Signing profile

    private var profileSection: some View {
        Section {
            if let profile = model.launch.profile {
                if let expiry = profile.expirationDate {
                    KeyValueRow(
                        "Expires",
                        expiry.formatted(date: .abbreviated, time: .shortened),
                        secondary: expiry.formatted(.relative(presentation: .named))
                    )
                }
                KeyValueRow("Packet tunnel allowed", profile.networkExtension.contains("packet-tunnel-provider") ? "Yes" : "No")
            } else {
                Text("No profile embedded.").foregroundStyle(.secondary)
            }
        } header: {
            Text("Signing profile")
        } footer: {
            Text("When the profile expires, iOS won’t open wgmesh until you rebuild and reinstall it.")
        }
    }
}
