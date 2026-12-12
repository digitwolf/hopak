import SwiftUI
import UIKit
import HopakShared

/// Local state of the Settings tab, as an `ObservableObject` because this toolchain lacks the `State` macro.
@MainActor
final class SettingsUIState: ObservableObject {
    @Published var confirmRemove = false
    @Published var reinstalling = false
    @Published var removing = false
    @Published var quicPortText = "\(TunnelProtocolSettings.defaultQuicPort)"
    @Published var quicPortError: String?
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
            tunnelProtocolSection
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
        .onAppear { ui.quicPortText = "\(model.tunnelSettings.quicPort)" }
        .onChange(of: model.tunnelSettings.quicPort) { _, newPort in
            ui.quicPortText = "\(newPort)"
            ui.quicPortError = nil
        }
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
            Text("Use your hub’s name as the endpoint if its address changes, for example a dynamic DNS name. The private key is kept only in the tunnel extension’s Keychain on this device; hopak never shows it. To move to a new profile, run sudo hopak admin device add on the hub again and replace this one.")
        } else if let removal = model.removal {
            Text(Self.removalText(removal))
        } else {
            Text("Run sudo hopak admin device add on your hub, then scan, paste or import the profile it prints.")
        }
    }

    static func removalText(_ removal: RemovalOutcome) -> String {
        switch removal {
        case .deleted:
            "Profile removed. The tunnel extension deleted its copy from its Keychain."
        case .keptInExtension:
            "Profile removed. hopak couldn’t start its tunnel extension to delete its copy (another VPN may be selected). The copy stays in the extension’s Keychain, unused, until your next import replaces it; deleting the app doesn’t remove it."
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
            return "hopak disconnects and disappears from iOS Settings. You can add it again with a profile."
        }
        if connected || (model.isEnabled && model.providerMatches) {
            return "hopak asks the tunnel extension to delete its copy of the profile from its Keychain, "
                + "disconnects, and removes its VPN configuration from iOS Settings. To connect again, add a "
                + "profile from your hub."
        }
        return "hopak removes its VPN configuration from iOS Settings. Another VPN is selected, so the tunnel "
            + "extension isn’t started to delete its copy of the profile: it stays in its Keychain, unused, until "
            + "your next import replaces it, and deleting the app doesn’t remove it. To delete it, select hopak "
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
            Text("iOS connects by itself whenever this \(UIDevice.current.localizedModel) has a network, also after a restart once you have unlocked it. Turning this on connects now. Turning the VPN off in hopak turns this off too, so that off stays off.")
        }
    }

    // MARK: Tunnel & Post-Quantum

    private func updateSettings(_ mutate: @escaping @Sendable (inout TunnelProtocolSettings) -> Void) {
        var next = model.tunnelSettings
        mutate(&next)
        let updated = next
        Task { await model.setTunnelSettings(updated) }
    }

    private var tunnelProtocolSection: some View {
        let settings = model.tunnelSettings
        let backendBinding = Binding<String>(
            get: { settings.backend },
            set: { value in updateSettings { $0.backend = value } }
        )
        let protocolsBinding = Binding<String>(
            get: { settings.protocols },
            set: { value in updateSettings { $0.protocols = value } }
        )
        let certModeBinding = Binding<String>(
            get: { settings.certMode },
            set: { value in updateSettings { $0.certMode = value } }
        )
        let pqKemBinding = Binding<String>(
            get: { settings.pqKem },
            set: { value in updateSettings { $0.pqKem = value } }
        )
        let pqSigBinding = Binding<String>(
            get: { settings.pqSig },
            set: { value in updateSettings { $0.pqSig = value } }
        )
        let congestionBinding = Binding<String>(
            get: { settings.congestion },
            set: { value in updateSettings { $0.congestion = value } }
        )
        let requireHardwareRotBinding = Binding<Bool>(
            get: { settings.spvRequireHardwareRot },
            set: { value in updateSettings { $0.spvRequireHardwareRot = value } }
        )
        return Section {
            Picker("Backend", selection: backendBinding) {
                if settings.protocols != "wireguard" {
                    Text("QUIC PQC · X.509 mTLS (Primary)").tag("quinn")
                }
                if settings.protocols != "quinn" {
                    Text("WireGuard (Fallback)").tag("wireguard")
                }
            }
            .disabled(model.isBusy)

            Picker("Supported protocols", selection: protocolsBinding) {
                Text("QUIC PQC & WireGuard fallback").tag("both")
                Text("QUIC PQC only").tag("quinn")
                Text("WireGuard fallback only").tag("wireguard")
            }
            .disabled(model.isBusy)

            if settings.isQuinn {
                HStack {
                    Text("QUIC UDP port")
                    Spacer()
                    TextField("51823", text: $ui.quicPortText)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .monospacedDigit()
                        .frame(maxWidth: 96)
                        .disabled(model.isBusy)
                        .onSubmit { applyQuicPort() }
                    if ui.quicPortText != "\(settings.quicPort)" {
                        Button("Save") { applyQuicPort() }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(model.isBusy)
                    }
                }
                if let portError = ui.quicPortError {
                    Text(portError)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }

                Picker("Certificate mode", selection: certModeBinding) {
                    Text("Self-issued X.509 (Roster SPKI)").tag("self-issued")
                    Text("Owner Root CA X.509 (ML-DSA)").tag("owner-ca")
                }
                .disabled(model.isBusy)

                Picker("Key exchange", selection: pqKemBinding) {
                    Text("ML-KEM-1024 (CNSA 2.0)").tag("mlkem1024")
                    Text("X25519 + ML-KEM-768").tag("x25519-mlkem768")
                }
                .disabled(model.isBusy)

                Picker("Signatures", selection: pqSigBinding) {
                    Text("ML-DSA-87 (CNSA 2.0)").tag("mldsa87")
                    Text("ML-DSA-65").tag("mldsa65")
                }
                .disabled(model.isBusy)

                Picker("Congestion control", selection: congestionBinding) {
                    Text("Unconstrained (tunnel)").tag("unconstrained")
                    Text("BBR").tag("bbr")
                }
                .disabled(model.isBusy)

                Toggle(isOn: requireHardwareRotBinding) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Require Hardware RoT (SPV)")
                        Text("Reject gateways without a hardware Root of Trust (TPM 2.0, Secure Enclave, StrongBox, or HSM).")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(model.isBusy)

                if settings.certMode == "owner-ca" {
                    ownerCaCertRows(settings)
                }
                peerSpkiPinRow(settings)
            }

            if model.tunnelSettingsChangePending {
                Label {
                    Text("The running tunnel still uses the previous protocol settings. Reconnect to apply.")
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
            }
        } header: {
            Text("Tunnel & Post-Quantum")
        } footer: {
            if settings.isQuinn {
                Text(settings.certMode == "owner-ca"
                     ? "Primary transport: CNSA 2.0 QUIC PQC with Owner Root CA X.509 certificate chains signed offline (`hopak admin quic-ca`) over UDP port \(settings.quicPort). Secrets at rest are sealed in the Secure Enclave with ML-KEM-1024 + AES-256-GCM."
                     : "Primary transport: CNSA 2.0 QUIC PQC using self-issued ML-DSA X.509 certificate identities pinned to your device QUIC seed over UDP port \(settings.quicPort). WireGuard remains available as a fallback. Secrets at rest are sealed in the Secure Enclave with ML-KEM-1024 + AES-256-GCM.")
            } else {
                Text("WireGuard (GotaTun) fallback mode is active. Switch back to QUIC PQC for CNSA 2.0 post-quantum encryption and X.509 ML-DSA certificate identities. Tunnel keys at rest are sealed in the Secure Enclave with ML-KEM-1024 + AES-256-GCM.")
            }
        }
    }

    private func applyQuicPort() {
        let trimmed = ui.quicPortText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = UInt16(trimmed), port > 0 else {
            ui.quicPortError = "Enter a UDP port between 1 and 65535."
            return
        }
        ui.quicPortError = nil
        updateSettings { $0.quicPort = port }
    }

    @ViewBuilder
    private func ownerCaCertRows(_ settings: TunnelProtocolSettings) -> some View {
        let hasRoot = !(settings.ownerCaCertBase64 ?? "").isEmpty
        let hasLeaf = !(settings.participantCertBase64 ?? "").isEmpty
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Owner Root CA cert")
                Text(hasRoot ? "Configured (DER Base64)" : "Not set")
                    .font(.footnote)
                    .foregroundStyle(hasRoot ? .green : .orange)
            }
            Spacer()
            Button("Paste") {
                if let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !text.isEmpty {
                    updateSettings { $0.ownerCaCertBase64 = text }
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.isBusy)
            if hasRoot {
                Button("Clear", role: .destructive) {
                    updateSettings { $0.ownerCaCertBase64 = nil }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)
            }
        }
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Device participant cert")
                Text(hasLeaf ? "Configured (DER Base64)" : "Not set")
                    .font(.footnote)
                    .foregroundStyle(hasLeaf ? .green : .orange)
            }
            Spacer()
            Button("Paste") {
                if let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !text.isEmpty {
                    updateSettings { $0.participantCertBase64 = text }
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.isBusy)
            if hasLeaf {
                Button("Clear", role: .destructive) {
                    updateSettings { $0.participantCertBase64 = nil }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)
            }
        }
    }

    @ViewBuilder
    private func peerSpkiPinRow(_ settings: TunnelProtocolSettings) -> some View {
        let hasPin = !(settings.peerSpkiCommitBase64 ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Gateway SPKI pin")
                Text(hasPin ? "Pinned (SHA-256 Base64)" : "Optional")
                    .font(.footnote)
                    .foregroundStyle(hasPin ? .green : .secondary)
            }
            Spacer()
            Button("Paste") {
                if let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !text.isEmpty {
                    updateSettings { $0.peerSpkiCommitBase64 = text }
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.isBusy)
            if hasPin {
                Button("Clear", role: .destructive) {
                    updateSettings { $0.peerSpkiCommitBase64 = nil }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)
            }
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
            Text("hopak runs WireGuard in its tunnel extension and connects this \(UIDevice.current.localizedModel) to your hub as one of its devices, from the profile the hub prints, like the WireGuard app does.")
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
            Text("When the provisioning profile expires, iOS won’t open hopak until you rebuild and reinstall it.")
        }
    }
}
