import SwiftUI
import UIKit
import WGMeshShared

/// Local state of the Settings tab, as an `ObservableObject` because this toolchain lacks the `State` macro.
@MainActor
final class SettingsUIState: ObservableObject {
    @Published var confirmRemove = false
    @Published var reinstalling = false
    @Published var removing = false
}

/// The profile (replace or remove it), Connect on demand, the VPN configuration it lives in, what this
/// build is, and its identifiers and provisioning profile.
struct SettingsView: View {
    @EnvironmentObject private var model: TunnelModel
    @EnvironmentObject private var nav: RootNavigation
    @StateObject private var ui = SettingsUIState()
    @StateObject private var endpointEditor = EndpointEditor()
    /// Set on removal too, so a deliberate removal does not bring the welcome back at next launch.
    @AppStorage("onboarding.done") private var onboardingDone = false

    var body: some View {
        List {
            profileSection
            if model.profile != nil {
                onDemandSection
            }
            configurationSection
            buildSection
            identifiersSection
            signingSection
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Settings")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { StatusPill() }
        }
        .sensoryFeedback(.success, trigger: model.reinstallCount)
        // Another profile (replaced, or removed and added again) starts with the field closed, so the old
        // hub's text can't be applied to it.
        .onChange(of: Self.profileIdentity(model.profile)) { _, _ in endpointEditor.close() }
    }

    /// What tells one hub's profile for this device from another. Not the whole profile: its import date
    /// loses its fraction of a second when the configuration is read back, which is no new profile. A
    /// replacement with the same hub and addresses closes the field from the Replace button instead.
    private static func profileIdentity(_ profile: SpokeProfile?) -> String? {
        profile.map { "\($0.peerPublicKey) \($0.addresses.joined(separator: ","))" }
    }

    // MARK: Profile

    private var profileSection: some View {
        Section {
            if let facts = model.profileFacts, let profile = model.profile {
                // The saved endpoint, which the next start uses; the Status tab shows the running one.
                EndpointRows(editor: endpointEditor, profile: profile, current: model.endpointOverride,
                             disabled: model.isBusy) { value in
                    await model.setEndpointOverride(value)
                }
                endpointChangeRows
                KeyValueRow(facts.addresses.count == 1 ? "Address" : "Addresses",
                            facts.addresses.joined(separator: "\n"), mono: true)
                KeyValueRow("Mesh", facts.meshPrefixes.joined(separator: "\n"), mono: true)
                if facts.fullTunnel {
                    KeyValueRow("Routes", "All traffic", secondary: "To the internet through your hub")
                    if !facts.dns.isEmpty {
                        KeyValueRow("DNS", facts.dns.joined(separator: "\n"), mono: true)
                    }
                }
                if let hub = facts.hubAddress {
                    KeyValueRow("Hub", hub, mono: true)
                }
                if let imported = facts.importedAt {
                    KeyValueRow("Imported", imported.formatted(date: .abbreviated, time: .shortened),
                                secondary: imported.formatted(.relative(presentation: .named)))
                }
                KeyValueRow("Hub’s public key", facts.peerPublicKey, mono: true, stacked: true)
                if let key = facts.publicKey {
                    // Public, not a secret: what the hub lists for this device (wg show).
                    KeyValueRow("This device’s public key", key, mono: true, stacked: true)
                }
                Button {
                    endpointEditor.close()
                    nav.profileSheet = .replace
                } label: {
                    Label("Replace profile", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(model.isBusy)
                removeButton(title: "Remove profile")
            } else {
                Button {
                    nav.profileSheet = .add
                } label: {
                    Label("Add profile", systemImage: "plus.circle")
                }
                .disabled(model.isBusy || model.setup == .loading)
            }
        } header: {
            Text("Profile")
        } footer: {
            profileFooter
        }
    }

    /// After the endpoint changed while connected: the tunnel still uses the old one until it reconnects.
    @ViewBuilder
    private var endpointChangeRows: some View {
        if model.endpointChangePending {
            Label {
                if let running = model.runningEndpoint {
                    Text("The tunnel still uses \(running). The new endpoint applies at the next connection.")
                } else {
                    Text("The new endpoint applies at the next connection.")
                }
            } icon: {
                Image(systemName: "info.circle").foregroundStyle(.secondary)
            }
            .font(.footnote)
            Button {
                Task { await model.reconnect() }
            } label: {
                Label {
                    Text("Reconnect now")
                } icon: {
                    if model.reconnecting { ProgressView() } else { Image(systemName: "arrow.clockwise") }
                }
            }
            .disabled(model.isBusy)
            .accessibilityHint("Disconnects briefly and connects again with the new endpoint.")
        }
    }

    @ViewBuilder
    private var profileFooter: some View {
        if model.profile != nil {
            Text("Use your hub’s name as the endpoint if its address changes, for example a dynamic DNS name. The private key is kept only in the tunnel extension’s Keychain on this device; wgmesh never shows it. To move to a new profile, run sudo wgmesh admin device add on the hub again and replace this one.")
        } else if let removal = model.removal {
            Text(Self.removalText(removal))
        } else {
            Text("Run sudo wgmesh admin device add on your hub, then scan, paste or import the profile it prints.")
        }
    }

    static func removalText(_ removal: RemovalOutcome) -> String {
        switch removal {
        case .deleted:
            "Profile removed. The tunnel extension deleted its copy from its Keychain."
        case .keptInExtension:
            "Profile removed. wgmesh couldn’t start its tunnel extension to delete its copy (another VPN may be selected). The copy stays in the extension’s Keychain, unused, until your next import replaces it; deleting the app doesn’t remove it."
        case .notConfirmed:
            "Profile removed. The extension didn’t confirm that it deleted its copy; your next import replaces it. Deleting the app doesn’t remove it."
        }
    }

    /// One removal for the profile and the configuration it lives in.
    private func removeButton(title: String) -> some View {
        let ui = self.ui
        return Button(role: .destructive) {
            ui.confirmRemove = true
        } label: {
            Label {
                Text(title)
            } icon: {
                if ui.removing { ProgressView() } else { Image(systemName: "trash") }
            }
        }
        .disabled(model.isBusy)
        // On the button, so the iPad popover points at it.
        .confirmationDialog(model.profile == nil ? "Remove the VPN configuration?" : "Remove the profile?",
                            isPresented: $ui.confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                onboardingDone = true
                ui.removing = true
                Task {
                    await model.remove()
                    ui.removing = false
                }
            }
        } message: {
            Text(removalMessage)
        }
    }

    private var removalMessage: String {
        let connected = model.status == .connected
        if model.profile == nil {
            return "wgmesh disconnects and disappears from iOS Settings. You can add it again with a profile."
        }
        if connected || (model.isEnabled && model.providerMatches) {
            return "wgmesh asks the tunnel extension to delete its copy of the profile from its Keychain, "
                + "disconnects, and removes its VPN configuration from iOS Settings. To connect again, add a "
                + "profile from your hub."
        }
        return "wgmesh removes its VPN configuration from iOS Settings. Another VPN is selected, so the tunnel "
            + "extension isn’t started to delete its copy of the profile: it stays in its Keychain, unused, until "
            + "your next import replaces it, and deleting the app doesn’t remove it. To delete it, select wgmesh "
            + "in iOS Settings > VPN first."
    }

    // MARK: Connect on demand

    private var onDemandSection: some View {
        let model = self.model
        // The requested side until the save ends, so the switch does not flick back meanwhile.
        let isOn = Binding(
            get: { model.requestedOnDemand ?? model.onDemandEnabled },
            set: { on in Task { await model.setOnDemand(on) } }
        )
        return Section {
            Toggle("Connect on demand", isOn: isOn)
                .disabled(model.isBusy || model.setup != .installed)
                .accessibilityHint("Lets iOS start the tunnel by itself whenever a network is available. Turning it on connects now.")
        } footer: {
            Text("iOS connects by itself whenever this \(UIDevice.current.localizedModel) has a network, also after a restart once you have unlocked it. Turning this on connects now. Turning the VPN off in wgmesh turns this off too, so that off stays off.")
        }
    }

    // MARK: VPN configuration

    private var configurationSection: some View {
        Section {
            configurationLabel
            switch model.setup {
            case .loading, .missing:
                EmptyView()
            case .failed(let message):
                Text(message).foregroundStyle(.secondary)
                Button("Try again") { Task { await model.load() } }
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
                if model.profile == nil {
                    // A configuration without a profile (from the test build): removing it needs no profile copy.
                    removeButton(title: "Remove VPN configuration")
                }
            }
        } header: {
            Text("VPN configuration")
        } footer: {
            switch model.setup {
            case .missing:
                Text("Adding a profile adds the VPN configuration. iOS asks you to allow it and may ask for your passcode.")
            case .installed:
                Text("Reinstall after rebuilding the app with a different signing identity, or if iOS reports the configuration as invalid. It keeps the profile. Removing the profile removes the configuration too.")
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
            Text("wgmesh runs WireGuard in its tunnel extension and connects this \(UIDevice.current.localizedModel) to your hub as one of its devices, from the profile the hub prints, like the WireGuard app does.")
            Text("It reaches the hub, and other devices in your mesh only where the hub forwards to them.")
            if model.profile?.isFullTunnel == true {
                Text("This profile has the internet exit: the rest of this device’s traffic goes through the hub to the internet too.")
            }
            KeyValueRow("Version", model.launch.versionText)
            KeyValueRow("iOS", UIDevice.current.systemVersion)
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

    // MARK: Provisioning profile

    private var signingSection: some View {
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
                Text("No provisioning profile embedded.").foregroundStyle(.secondary)
            }
        } header: {
            Text("Provisioning profile")
        } footer: {
            Text("When the provisioning profile expires, iOS won’t open wgmesh until you rebuild and reinstall it.")
        }
    }
}
