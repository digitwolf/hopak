import HopakShared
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

/// Integrated Hub Administration tab matching all 9 canonical `hopak-admin` sections
/// (Overview, Network Graph, Hub & Connections, Devices, Members, Policy, Defense,
/// Diagnostics & Updates, and Admin Access) scoped strictly to the certificate's permissions.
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
                        "Scan a Hub enrollment QR code (`hpkadm2.…`) or import an offline bundle (`hpkadm1.…`) to manage hubs, topology, devices, servers, firewall policies, Edge Shield, updates, and certificates directly from this \(deviceModel) over mutual TLS."
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                    Text(
                        "Open the Hopak Web Console → Admin & Mobile Certs → Generate Enrollment QR Code, or run `sudo hopak web cert invite my-iphone --qr` on your hub."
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
                                Label("Scan Admin QR", systemImage: "qrcode.viewfinder")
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
                            Label("Paste Enrollment Token or Bundle", systemImage: "doc.on.clipboard")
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

    // MARK: - Authenticated Admin Dashboard (Section 1: Overview + Navigation to All 9 Sections)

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

            if let snap = admin.snapshot {
                if let enrol = snap.enrolment {
                    Section("Hub Enrolment Pending") {
                        VStack(alignment: .leading, spacing: 6) {
                            Label("State: \(enrol.state)", systemImage: "hourglass")
                                .font(.headline)
                                .foregroundStyle(.orange)
                            if let fp = enrol.fingerprint, !fp.isEmpty {
                                Text("Confirm this 26-character fingerprint on the primary hub:")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(fp)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                                Button("Copy Fingerprint") {
                                    UIPasteboard.general.string = fp
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            if let lastErr = enrol.lastError, !lastErr.isEmpty {
                                Text(lastErr).font(.caption).foregroundStyle(.red)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                } else if !snap.initialised {
                    Section("Hub Not Initialised") {
                        Text("This hub has no active mesh roster yet. Open Hub & Connections to initialize a new mesh or join an existing hub.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Section("Hub Authority Signing Key") {
                let unlocked = admin.authority?.unlocked == true
                let custody = admin.authority?.custodyView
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
                if let custody {
                    Text(custody.custody_summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if admin.effectivePermissions.canSignAuthority {
                    Button(unlocked ? "Lock or Extend Session" : (custody?.submit_label ?? "Unlock Authority Key")) {
                        admin.showUnlockSheet = true
                    }
                }
            }

            if let snap = admin.snapshot {
                Section("Mesh Overview") {
                    KeyValueRow("Hub", snap.hubName)
                    KeyValueRow("Mesh IP", snap.hubApp4, mono: true)
                    KeyValueRow("Roster Serial", "#\(snap.rosterSerial)", mono: true)
                    KeyValueRow("Mesh Peers", "\(snap.peers.count)")
                    KeyValueRow("Devices / Spokes", "\(snap.spokes.count)")
                    KeyValueRow("Pending Invites", "\(admin.pendingInvites.count)")
                    KeyValueRow("Coordinator", snap.coordinatorConnected ? "Connected" : "Disconnected")
                    if let def = admin.defense {
                        KeyValueRow("UDP Flood Shield", "\(def.mode) · \(def.activeBans) bans")
                    }
                    if let doc = admin.doctor {
                        KeyValueRow("Doctor", "\(doc.pass) pass · \(doc.warn) warn · \(doc.fail) fail")
                    }
                    if let upd = admin.updateStatus {
                        KeyValueRow(
                            "Version",
                            upd.current_version,
                            mono: true,
                            secondary: upd.update_available ? "Update \(upd.latest_version ?? "") available" : "Up to date"
                        )
                    }
                }
            }

            Section("Administration") {
                if admin.canAccess(.graph) {
                    NavigationLink {
                        AdminGraphView().environmentObject(admin)
                    } label: {
                        sectionRow(.graph, badge: admin.graph.nodes.isEmpty ? nil : "\(admin.graph.nodes.count)")
                    }
                }

                if admin.canAccess(.hub) {
                    NavigationLink {
                        AdminHubView().environmentObject(admin)
                    } label: {
                        sectionRow(.hub, badge: admin.hubConfig?.edgeSettings.mode == "enabled" ? "Edge" : nil)
                    }
                }

                if admin.canAccess(.devices) {
                    NavigationLink {
                        AdminDevicesView().environmentObject(admin)
                    } label: {
                        sectionRow(.devices, badge: admin.snapshot.map { "\($0.spokes.count)" })
                    }
                }

                if admin.canAccess(.members) {
                    NavigationLink {
                        AdminMembersView().environmentObject(admin)
                    } label: {
                        sectionRow(
                            .members,
                            badge: admin.pendingInvites.isEmpty
                                ? admin.snapshot.map { "\($0.peers.count)" }
                                : "\(admin.pendingInvites.count) pending"
                        )
                    }
                }

                if admin.canAccess(.policy) {
                    NavigationLink {
                        AdminPolicyView().environmentObject(admin)
                    } label: {
                        sectionRow(.policy, badge: admin.policyDoc.map { "#\($0.roster_serial)" })
                    }
                }

                if admin.canAccess(.defense) {
                    NavigationLink {
                        AdminDefenseView().environmentObject(admin)
                    } label: {
                        sectionRow(.defense, badge: admin.defense.map { "\($0.activeBans) bans" })
                    }
                }

                if admin.canAccess(.diagnostics) {
                    NavigationLink {
                        AdminDiagnosticsView().environmentObject(admin)
                    } label: {
                        sectionRow(
                            .diagnostics,
                            badge: admin.updateStatus?.update_available == true ? "Update" : nil
                        )
                    }
                }

                if admin.canAccess(.access) {
                    NavigationLink {
                        AdminAccessView().environmentObject(admin)
                    } label: {
                        sectionRow(.access, badge: admin.certs.isEmpty ? nil : "\(admin.certs.count)")
                    }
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

    private func sectionRow(_ section: AdminSection, badge: String?) -> some View {
        HStack(spacing: 12) {
            Image(systemName: section.symbol)
                .foregroundStyle(Color.wgAccent)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(section.title)
                    .font(.body)
                Text(section.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 8)
            if let badge {
                Text(badge)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.wgAccent.opacity(0.14), in: Capsule())
                    .foregroundStyle(Color.wgAccent)
            }
        }
        .padding(.vertical, 2)
    }

    // MARK: - Import Sheets

    private var pasteSheet: some View {
        NavigationStack {
            Form {
                Section("Paste Admin Token (hpkadm2) or Bundle (hpkadm1)") {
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
