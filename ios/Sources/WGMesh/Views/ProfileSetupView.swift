import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// A page of the profile sheet's navigation stack.
enum ProfileRoute: Hashable {
    case methods, scan, paste, confirm
}

/// The profile sheet's state, as an `ObservableObject` because this toolchain lacks the `State` macro.
///
/// It holds the parsed draft, and with it the only copy of the profile text the app keeps, until the
/// owner confirms (the model hands it to the extension and wipes it) or closes the sheet (this object goes
/// away and the draft's buffer wipes itself).
@MainActor
final class ProfileFlow: ObservableObject {
    /// Fixed when the sheet opens: the import itself saves a profile, and the copy must not flip mid-way.
    let replacing: Bool
    @Published var path: [ProfileRoute] = []
    @Published private(set) var draft: ProfileDraft?
    /// Why the last text was not a profile; shown on the page it came from.
    @Published var problem: String?
    @Published var showFileImporter = false
    /// The endpoint the owner set on the confirmation page in place of the profile's; nil for the profile's.
    /// Saved with the configuration, never written into the profile text.
    @Published var endpointOverride: String?
    let endpointEditor = EndpointEditor()
    /// The endpoint the owner set for the profile being replaced, with that profile's hub key; fixed when
    /// the sheet opens, like `replacing`.
    let previous: PreviousEndpoint?

    struct PreviousEndpoint {
        let hubKey: String
        let endpoint: String
    }

    init(replacing: Bool, previous: PreviousEndpoint?) {
        self.replacing = replacing
        self.previous = replacing ? previous : nil
    }

    /// The previous endpoint, for a profile of the same hub (the same gateway key) that names another one:
    /// the hub writes the same fixed address into every profile, so a new one from it needs the owner's
    /// endpoint just as much.
    func previousEndpoint(for profile: SpokeProfile) -> String? {
        guard let previous, previous.hubKey == profile.peerPublicKey,
              EndpointInput.override(previous.endpoint, profile: profile) != nil else { return nil }
        return previous.endpoint
    }

    /// Parses the text and, when it is a profile, moves on to the confirmation page in place of the
    /// scanner or the paste page, so Back leads to the choice of methods. True when it was a profile.
    @discardableResult
    func accept(_ secret: SecretText, source: ProfileDraft.Source) -> Bool {
        // A scanner still running behind the confirmation page must not stack a second one.
        guard path.last != .confirm else {
            secret.wipe()
            return false
        }
        draft?.secret.wipe()
        draft = nil
        // A new draft starts from its own endpoint, or the one kept from the profile it replaces.
        endpointOverride = nil
        endpointEditor.close()
        switch ProfileDraft.make(secret, source: source) {
        case .success(let made):
            draft = made
            // A replacement from the same hub keeps the endpoint the owner set; the page says so and offers
            // the profile's own.
            endpointOverride = previousEndpoint(for: made.profile)
            problem = nil
            if let last = path.last, last == .scan || last == .paste { path.removeLast() }
            path.append(.confirm)
            return true
        case .failure(let failure):
            report(failure.message)
            return false
        }
    }

    /// Shows why the text was not usable on the page in front, and has VoiceOver say it.
    func report(_ message: String) {
        problem = message
        AccessibilityNotification.Announcement(message).post()
    }

    /// Reads a picked file: security-scoped, and never more than a profile can hold.
    func importFile(_ result: Result<URL, Error>) {
        switch result {
        case .failure(let error):
            report("Couldn’t open the file: \(error.localizedDescription)")
        case .success(let url):
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            if let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > ProfileParser.maxLength {
                report("This file is larger than a profile can be. Choose the .conf file of this device’s profile.")
                return
            }
            do {
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                let data = try handle.read(upToCount: ProfileParser.maxLength + 1) ?? Data()
                accept(SecretText(data), source: .file)
            } catch {
                report("Couldn’t read the file: \(error.localizedDescription)")
            }
        }
    }

    func clearProblem() {
        problem = nil
    }
}

/// The sheet that sets up or replaces the profile: the welcome (first launch only), the three ways to bring
/// the profile in, and the confirmation page that saves it and connects.
struct ProfileSetupView: View {
    let start: ProfileSheet
    @EnvironmentObject private var model: TunnelModel
    @StateObject private var flow: ProfileFlow

    init(start: ProfileSheet, previous: ProfileFlow.PreviousEndpoint?) {
        self.start = start
        _flow = StateObject(wrappedValue: ProfileFlow(replacing: start == .replace, previous: previous))
    }

    /// `.conf` has no system type; the picker also offers plain text.
    private static let fileTypes: [UTType] = [UTType(filenameExtension: "conf"), .plainText].compactMap { $0 }

    var body: some View {
        NavigationStack(path: $flow.path) {
            Group {
                if start == .welcome {
                    OnboardingView()
                } else {
                    ProfileMethodsPage().profileSheetCancel()
                }
            }
            .navigationDestination(for: ProfileRoute.self) { route in
                Group {
                    switch route {
                    case .methods: ProfileMethodsPage()
                    case .scan: QRScanPage()
                    case .paste: PastePage()
                    case .confirm: ConfirmProfilePage()
                    }
                }
                .profileSheetCancel()
            }
        }
        // Here rather than on one page, so the scanner page can offer the file too.
        .fileImporter(isPresented: $flow.showFileImporter, allowedContentTypes: Self.fileTypes,
                      allowsMultipleSelection: false) { result in
            flow.importFile(result.flatMap { urls in
                urls.first.map(Result.success) ?? .failure(CocoaError(.fileNoSuchFile))
            })
        }
        .environmentObject(flow)
        .interactiveDismissDisabled(model.isBusy)
    }
}

/// Cancel on every page of the profile sheet, so it can be left from any of them (the swipe down is hard
/// to find with VoiceOver). Disabled while a save or start is in flight.
private struct ProfileSheetCancel: ViewModifier {
    @EnvironmentObject private var model: TunnelModel
    @EnvironmentObject private var nav: RootNavigation

    func body(content: Content) -> some View {
        content.toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { nav.profileSheet = nil }
                    .disabled(model.isBusy)
            }
        }
    }
}

private extension View {
    func profileSheetCancel() -> some View { modifier(ProfileSheetCancel()) }
}

// MARK: - Methods

/// Scan, paste or import: the three ways the hub's profile reaches this device.
struct ProfileMethodsPage: View {
    @EnvironmentObject private var flow: ProfileFlow

    var body: some View {
        List {
            Section {
                Button {
                    flow.clearProblem()
                    flow.path.append(.scan)
                } label: {
                    methodLabel("Scan QR code", "The code the hub shows in its terminal.", "qrcode.viewfinder")
                }
                Button {
                    flow.clearProblem()
                    flow.path.append(.paste)
                } label: {
                    methodLabel("Paste text", "The text the hub printed, copied to this device.", "doc.on.clipboard")
                }
                Button {
                    flow.clearProblem()
                    flow.showFileImporter = true
                } label: {
                    methodLabel("Import file", "A .conf file with the same text, from Files.", "doc.text")
                }
            } header: {
                Text("Bring in the profile")
            } footer: {
                Text("On the hub, run sudo wgmesh admin device add with a name for this device. It prints the profile as a QR code and as text. Nothing is saved until you confirm.\n\nScanning is safest. Don’t send the profile by e-mail or chat: it holds this device’s private key.")
            }

            if let problem = flow.problem {
                Section {
                    ProblemLabel(text: problem)
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(flow.replacing ? "Replace profile" : "Add profile")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func methodLabel(_ title: String, _ text: String, _ symbol: String) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).foregroundStyle(.primary)
                Text(text)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } icon: {
            Image(systemName: symbol)
        }
        .padding(.vertical, 4)
    }
}

/// A problem with the text, in words; the symbol and its colour only reinforce them.
struct ProblemLabel: View {
    let text: String

    var body: some View {
        Label {
            Text(text).foregroundStyle(.primary)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
        .font(.footnote)
    }
}

// MARK: - Paste

/// Takes the text straight from the pasteboard into the profile buffer. There is no text field: the text
/// holds the private key, and a field would show it and keep copies of it.
struct PastePage: View {
    @EnvironmentObject private var flow: ProfileFlow

    var body: some View {
        List {
            Section {
                Text("Copy the whole profile on the hub, from [Interface] to the last line, then paste it here.")
                // PasteButton reads the pasteboard without the "Allow Paste" prompt, and only when tapped.
                PasteButton(payloadType: String.self) { strings in
                    let text = strings.first ?? ""
                    Task { @MainActor in
                        // Read before parsing: the clipboard is cleared only if it still holds what was pasted.
                        let pasted = UIPasteboard.general.changeCount
                        if flow.accept(SecretText(text), source: .paste), UIPasteboard.general.changeCount == pasted {
                            // Replacing the items needs no paste prompt.
                            UIPasteboard.general.items = []
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 4)
            } footer: {
                Text("wgmesh never shows the text: it holds the private key. wgmesh clears the clipboard once it has read the profile.")
            }

            if let problem = flow.problem {
                Section {
                    ProblemLabel(text: problem)
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Paste text")
        .navigationBarTitleDisplayMode(.inline)
        // A problem belongs to this page; it must not follow the owner back to the methods.
        .onDisappear { flow.clearProblem() }
    }
}

// MARK: - Confirm

/// What will be set up, before anything is saved: the hub, this device's addresses and the mesh prefixes,
/// and for a profile with the internet exit that all traffic goes to the hub, with its DNS servers. The keys
/// are only said to be there. Confirming saves the VPN configuration (iOS asks first, and this page
/// says so when it will) and connects with the new profile.
///
/// Outcomes show inline, never as alerts: `RootView` cannot present an alert while this sheet is up.
struct ConfirmProfilePage: View {
    @EnvironmentObject private var model: TunnelModel
    @EnvironmentObject private var flow: ProfileFlow
    @EnvironmentObject private var nav: RootNavigation
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        Group {
            if let draft = flow.draft {
                content(draft)
            } else {
                // Only after the buffer was handed over or dropped; Back starts again.
                Text("The profile is no longer in memory. Go back and add it again.")
                    .foregroundStyle(.secondary)
                    .padding()
            }
        }
        .navigationTitle("Check profile")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(model.isBusy)
        // A new draft: an earlier attempt's outcome does not apply to it.
        .onAppear { if !model.isBusy { model.clearImportOutcome() } }
        .onChange(of: model.installDeclined) { _, declined in
            if declined { AccessibilityNotification.Announcement("VPN configuration not added.").post() }
        }
        .onChange(of: model.installError) { _, error in
            if error != nil { AccessibilityNotification.Announcement("Couldn’t add the profile.").post() }
        }
    }

    private func content(_ draft: ProfileDraft) -> some View {
        let profile = draft.profile
        let replacing = flow.replacing
        let host = flow.endpointOverride.map(ProfileFacts.host(of:)) ?? profile.endpointHost
        return List {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Connect to \(host)")
                        .font(.title2.bold())
                        .accessibilityAddTraits(.isHeader)
                    if let hub = profile.hubAddress {
                        Text("Your hub is \(hub). Once connected, you can SSH or browse to it from this device.")
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }

            // Before the details, so it is read before the pinned button can be tapped. Only when no
            // configuration exists: the prompt comes with the first one.
            if model.setup == .missing {
                Section {
                    FeatureRow(
                        symbol: "hand.raised",
                        title: "iOS asks first",
                        text: "Next, iOS asks you to allow a VPN configuration and may ask for your passcode. "
                            + "iOS shows the same notice for every VPN app."
                    )
                    .padding(.vertical, 4)
                }
            }

            Section {
                EndpointRows(editor: flow.endpointEditor, profile: profile, current: flow.endpointOverride,
                             suggestion: flow.previousEndpoint(for: profile), disabled: model.isBusy) { value in
                    flow.endpointOverride = value
                    return true
                }
                if let hub = profile.hubAddress {
                    KeyValueRow("Hub address", hub, mono: true)
                }
            } header: {
                Text("Hub")
            } footer: {
                Text("Use your hub’s name if its address changes, for example a dynamic DNS name. wgmesh keeps it with the VPN configuration; the profile isn’t changed.")
            }

            Section {
                KeyValueRow(profile.addresses.count == 1 ? "Address" : "Addresses",
                            profile.addressesWithoutPrefix.joined(separator: "\n"), mono: true, stacked: true)
                KeyValueRow("Mesh", profile.meshPrefixes.joined(separator: "\n"), mono: true, stacked: true)
                if profile.isFullTunnel {
                    KeyValueRow("Routes", "All traffic")
                    KeyValueRow("DNS", (profile.dns ?? []).joined(separator: "\n"), mono: true, stacked: true)
                }
                KeyValueRow("MTU", "\(profile.mtu)")
            } header: {
                Text("This device")
            } footer: {
                if profile.isFullTunnel {
                    // No kill switch: iOS routes new connections into the tunnel, but not every flow is forced.
                    Text("All your traffic goes through your hub, which sends it on to the internet over IPv4, and the DNS servers above look up every name. While the tunnel is off, traffic goes out directly, and a connection opened before it came up can stay outside it.")
                } else {
                    Text("Only traffic to the mesh goes through the tunnel. The rest of your traffic is unaffected.")
                }
            }

            Section {
                KeyValueRow("Private key", "Included")
                KeyValueRow("Preshared key", profile.hasPresharedKey ? "Included" : "None")
                KeyValueRow("Hub’s public key", profile.peerPublicKey, mono: true, stacked: true)
            } header: {
                Text("Keys")
            } footer: {
                if draft.source == .file {
                    Text("The private and preshared keys go to the tunnel extension’s Keychain on this device. wgmesh never shows them. Once the profile is added, delete the .conf file from Files: it holds the private key.")
                } else {
                    Text("The private and preshared keys go to the tunnel extension’s Keychain on this device. wgmesh never shows them.")
                }
            }

            if typeSize.isAccessibilitySize {
                if let note = replaceNote {
                    Section { Text(note).font(.footnote).foregroundStyle(.secondary) }
                }
                Section { outcome }
            }
        }
        .listStyle(.insetGrouped)
        .safeAreaInset(edge: .bottom) { actions(draft, replacing: replacing) }
    }

    private func actions(_ draft: ProfileDraft, replacing: Bool) -> some View {
        VStack(spacing: 12) {
            if !typeSize.isAccessibilitySize { outcome }
            Button {
                // A changed endpoint still in its field counts, once it is valid.
                let editor = flow.endpointEditor
                if editor.isEditing {
                    guard let endpoint = editor.validated() else { return }
                    flow.endpointOverride = EndpointInput.override(endpoint, profile: draft.profile)
                    editor.close()
                }
                let endpointOverride = flow.endpointOverride
                Task {
                    if await model.importProfile(draft, endpointOverride: endpointOverride) {
                        AccessibilityNotification.Announcement("Profile added. Connecting.").post()
                        // `dismiss` here would only pop this page off the sheet's stack.
                        nav.profileSheet = nil
                    }
                }
            } label: {
                Group {
                    if model.isBusy {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(Self.busyText(model.importPhase))
                        }
                    } else {
                        Text(replacing ? "Replace and connect" : "Add and connect")
                    }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .tint(Color.wgAccentFill)
            .disabled(model.isBusy)

            if !typeSize.isAccessibilitySize, let note = replaceNote {
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
            }
        }
        .padding(.horizontal, 24)
        .padding(.top, 12)
        .padding(.bottom, 16)
        .frame(maxWidth: .infinity)
        .background(.bar)
    }

    /// Pinned under the button, or in the list at accessibility sizes, where pinned text would cover much
    /// of the screen.
    /// Also says what happens to the endpoint the owner set: kept, or not.
    private var replaceNote: String? {
        guard flow.replacing, !model.isBusy, let current = model.profileFacts else { return nil }
        var note = "This replaces the profile for \(current.endpointHost). The tunnel restarts with the new one."
        if let previous = flow.previous?.endpoint, let profile = flow.draft?.profile {
            let next = flow.endpointOverride ?? profile.endpoint
            if next.caseInsensitiveCompare(previous) == .orderedSame {
                note += " Your endpoint \(previous) is kept."
            } else if flow.previous?.hubKey == profile.peerPublicKey {
                note += " Your endpoint \(previous) isn’t kept unless you set it above."
            } else {
                note += " Your endpoint \(previous) isn’t kept: this profile is for another hub."
            }
        }
        return note
    }

    /// The step in progress: iOS's prompt and the save, the old tunnel stopping, then the start.
    private static func busyText(_ phase: TunnelModel.ImportPhase?) -> String {
        switch phase {
        case .stopping: "Stopping the tunnel…"
        case .starting: "Connecting…"
        case .saving, nil: "Saving…"
        }
    }

    @ViewBuilder
    private var outcome: some View {
        if model.installDeclined {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("VPN configuration not added. You can try again now or later from the Status tab.")
                    if let detail = model.installDeclineDetail {
                        Text(detail).font(.caption)
                    }
                }
            } icon: {
                Image(systemName: "info.circle")
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
        } else if let error = model.installError {
            Label {
                Text("Couldn’t add the profile: \(error)")
                    .foregroundStyle(.primary)
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
            .font(.footnote)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
