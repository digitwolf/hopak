import NetworkExtension
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import VisionKit

@MainActor
private final class AdminTabUIState: ObservableObject {
    @Published var showPasteSheet = false
    @Published var showScanner = false
    @Published var showFileImporter = false
    @Published var pasteText = ""
    @Published var importError: String?
    @Published var editHubURL = ""
    @Published var editingHubURL = false
    @Published var confirmRemove = false
}

/// Integrated Admin tab for an iOS spoke granted an ECDSA P-256 mTLS admin certificate by the
/// Hopak hub. Shows scoped administrative tools strictly matching the certificate's permissions.
struct AdminView: View {
    @EnvironmentObject private var admin: AdminModel
    @EnvironmentObject private var tunnel: TunnelModel
    @EnvironmentObject private var nav: RootNavigation
    @StateObject private var ui = AdminTabUIState()

    private var deviceModel: String { UIDevice.current.localizedModel }

    var body: some View {
        Group {
            if let cred = admin.credential {
                dashboard(cred)
            } else {
                onboarding
            }
        }
        .navigationTitle("Admin")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { StatusPill() }
        }
        .sheet(isPresented: $ui.showPasteSheet) {
            pasteSheet
        }
        .sheet(isPresented: $ui.showScanner) {
            scannerSheet
        }
        .sheet(isPresented: $admin.showUnlockSheet) {
            AdminUnlockSheet().environmentObject(admin)
        }
        .sheet(item: $admin.secretSheet) { secret in
            AdminSecretSheetView(secret: secret)
        }
        .fileImporter(
            isPresented: $ui.showFileImporter,
            allowedContentTypes: [.data, .plainText, .json],
            allowsMultipleSelection: false
        ) { result in
            handleFileImport(result)
        }
    }

    // MARK: - Onboarding (No Admin Cert Yet)

    private var onboarding: some View {
        ScrollView {
            VStack(spacing: Theme.cardSpacing) {
                if tunnel.status != .connected {
                    Card {
                        Label {
                            Text("Connect the VPN on the Status tab first so your hub’s private mesh IP (https://100.x.y.1:8443) is reachable.")
                        } icon: {
                            Image(systemName: "network.slash").foregroundStyle(.orange)
                        }
                        .font(.footnote)
                        Button("Go to Status Tab") { nav.tab = .status }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                }
                Card(title: "Hub Administration (Optional)") {
                    Text(
                        "Import a Hub-issued admin certificate bundle (`hpkadm1.…`) to manage devices, invites, firewall policies, and UDP defense directly from this \(deviceModel) over mutual TLS."
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                    Text(
                        "On your hub, run `sudo hopak web cert issue my-iphone --perms read,devices,defense --qr` or issue a certificate from the Hopak Web Console."
                    )
                    .font(.system(.caption, design: .monospaced))
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(.tertiarySystemBackground), in: RoundedRectangle(cornerRadius: 8))

                    if let err = ui.importError {
                        Text(err).font(.footnote).foregroundStyle(.red)
                    }

                    VStack(spacing: 10) {
                        if DataScannerViewController.isSupported {
                            Button {
                                ui.importError = nil
                                ui.showScanner = true
                            } label: {
                                Label("Scan Admin Certificate QR", systemImage: "qrcode.viewfinder")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(Color.wgAccentFill)
                        }

                        Button {
                            ui.importError = nil
                            ui.pasteText = ""
                            ui.showPasteSheet = true
                        } label: {
                            Label("Paste Admin Bundle (hpkadm1)", systemImage: "doc.on.clipboard")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)

                        Button {
                            ui.importError = nil
                            ui.showFileImporter = true
                        } label: {
                            Label("Import .hopak-admin File", systemImage: "folder")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(.top, 4)
                }
            }
            .padding(Theme.pagePadding)
            .frame(maxWidth: Theme.maxContentWidth)
            .frame(maxWidth: .infinity)
        }
    }

    // MARK: - Authenticated Admin Dashboard

    private func dashboard(_ cred: AdminCredentialMeta) -> some View {
        List {
            if tunnel.status != .connected {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Label(
                            "VPN is disconnected. Connect on the Status tab so this \(deviceModel) can reach \(cred.hubURL) over the mesh.",
                            systemImage: "network.slash"
                        )
                        .foregroundStyle(.orange)
                        .font(.footnote)
                        Button("Open Status Tab") { nav.tab = .status }
                            .font(.caption.weight(.semibold))
                    }
                }
            }

            if let notice = admin.noticeMessage {
                Section {
                    HStack {
                        Label(notice, systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                            .font(.footnote)
                        Spacer()
                        Button("Dismiss") { admin.noticeMessage = nil }
                            .font(.caption)
                    }
                }
            }

            if let err = admin.errorMessage {
                Section {
                    Label(err, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(.footnote)
                }
            }

            Section("Admin Certificate Identity") {
                KeyValueRow("Device", cred.name)
                if let spoke = cred.spokeName {
                    KeyValueRow("Spoke", spoke, mono: true)
                }
                KeyValueRow("Hub URL", cred.hubURL, mono: true)
                KeyValueRow("Certificate ID", cred.certID, mono: true)
                KeyValueRow(
                    "Expires",
                    cred.notAfter.formatted(date: .abbreviated, time: .shortened),
                    secondary: cred.isExpired ? "Expired" : nil
                )
                VStack(alignment: .leading, spacing: 6) {
                    Text("Granted Permissions")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    let perms = AdminPermission.allCases.filter { admin.has($0) }
                    if perms.isEmpty {
                        Text("None").foregroundStyle(.red)
                    } else {
                        Text(perms.map(\.rawValue).joined(separator: " · "))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(Color.wgAccent)
                    }
                }
                .padding(.vertical, 2)
            }

            Section("Hub Authority Signing Key") {
                let unlocked = admin.authority?.unlocked == true
                HStack {
                    Label(
                        unlocked ? "Unlocked on Hub" : "Locked",
                        systemImage: unlocked ? "lock.open.fill" : "lock.fill"
                    )
                    .foregroundStyle(unlocked ? .green : .orange)
                    Spacer()
                    if unlocked, let rem = admin.authority?.remaining_secs {
                        Text("\(max(1, rem / 60))m left")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                Button(unlocked ? "Lock or Extend Session" : "Unlock Authority Key") {
                    admin.showUnlockSheet = true
                }
            }

            if let snap = admin.snapshot {
                Section("Mesh Overview") {
                    KeyValueRow("Hub", snap.hubName)
                    KeyValueRow("Roster Serial", "#\(snap.rosterSerial)", mono: true)
                    KeyValueRow("Mesh Peers", "\(snap.peers.count)")
                    KeyValueRow("Devices / Spokes", "\(snap.spokes.count)")
                    KeyValueRow("Coordinator", snap.coordinatorConnected ? "Connected" : "Disconnected")
                    if let doc = admin.doctor {
                        KeyValueRow("Doctor", "\(doc.pass) pass · \(doc.warn) warn · \(doc.fail) fail")
                    }
                }
            }

            Section("Administration") {
                NavigationLink {
                    AdminDevicesView().environmentObject(admin)
                } label: {
                    Label("Devices & Spokes", systemImage: "iphone.and.arrow.forward")
                }
                .disabled(!admin.has(.read) && !admin.has(.devices))

                NavigationLink {
                    AdminMembersView().environmentObject(admin)
                } label: {
                    Label("Members & Invites", systemImage: "server.rack")
                }
                .disabled(!admin.has(.read) && !admin.has(.invites) && !admin.has(.nodes))

                NavigationLink {
                    AdminPolicyView().environmentObject(admin)
                } label: {
                    Label("Access Policy", systemImage: "checklist.checked")
                }
                .disabled(!admin.has(.read) && !admin.has(.policy))

                NavigationLink {
                    AdminDefenseView().environmentObject(admin)
                } label: {
                    Label("UDP Port Defense", systemImage: "shield.lefthalf.filled")
                }
                .disabled(!admin.has(.read) && !admin.has(.defense))

                if admin.has(.certs) {
                    NavigationLink {
                        AdminCertsView().environmentObject(admin)
                    } label: {
                        Label("Admin Certificates", systemImage: "key.horizontal")
                    }
                }
            }

            Section("Connection & Certificate") {
                if ui.editingHubURL {
                    TextField("https://100.80.7.1:8443", text: $ui.editHubURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Save Hub URL") {
                        Task {
                            await admin.updateHubURL(ui.editHubURL)
                            ui.editingHubURL = false
                        }
                    }
                    Button("Cancel", role: .cancel) { ui.editingHubURL = false }
                } else {
                    Button("Change Hub URL") {
                        ui.editHubURL = cred.hubURL
                        ui.editingHubURL = true
                    }
                }

                Button("Refresh from Hub") {
                    Task { await admin.refreshAll() }
                }
                .disabled(admin.isLoading)

                Button("Remove Admin Certificate", role: .destructive) {
                    ui.confirmRemove = true
                }
                .confirmationDialog(
                    "Remove this device's admin certificate from the Keychain?",
                    isPresented: $ui.confirmRemove,
                    titleVisibility: .visible
                ) {
                    Button("Remove Certificate", role: .destructive) {
                        admin.removeCredential()
                    }
                    Button("Cancel", role: .cancel) {}
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await admin.refreshAll() }
        .task {
            if admin.liveAuth == nil {
                await admin.refreshAll()
            }
        }
    }

    // MARK: - Import Sheets

    private var pasteSheet: some View {
        NavigationStack {
            Form {
                Section("Paste hpkadm1 Admin Bundle") {
                    TextEditor(text: $ui.pasteText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 160)
                }
                if let err = ui.importError {
                    Section { Text(err).foregroundStyle(.red).font(.footnote) }
                }
                Section {
                    Button("Import Certificate") {
                        Task {
                            do {
                                try await admin.importBundle(ui.pasteText)
                                ui.pasteText = ""
                                AdminIdentityStore.clearSensitivePasteboard()
                                ui.showPasteSheet = false
                            } catch {
                                ui.importError = error.localizedDescription
                            }
                        }
                    }
                    .disabled(ui.pasteText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .navigationTitle("Import Admin Bundle")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { ui.showPasteSheet = false }
                }
            }
        }
    }

    private var scannerSheet: some View {
        NavigationStack {
            AdminQRScannerRepresentable { scanned in
                ui.showScanner = false
                Task {
                    do {
                        try await admin.importBundle(scanned)
                    } catch {
                        ui.importError = error.localizedDescription
                    }
                }
            }
            .navigationTitle("Scan Admin QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { ui.showScanner = false }
                }
            }
        }
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        switch result {
        case .failure(let err):
            ui.importError = err.localizedDescription
        case .success(let urls):
            guard let url = urls.first else { return }
            let accessed = url.startAccessingSecurityScopedResource()
            defer { if accessed { url.stopAccessingSecurityScopedResource() } }
            do {
                let text = try String(contentsOf: url, encoding: .utf8)
                Task {
                    do {
                        try await admin.importBundle(text)
                    } catch {
                        ui.importError = error.localizedDescription
                    }
                }
            } catch {
                ui.importError = "Could not read file: \(error.localizedDescription)"
            }
        }
    }
}
