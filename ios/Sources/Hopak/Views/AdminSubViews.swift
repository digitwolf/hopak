import CoreImage
import SwiftUI
import UIKit
import Vision
import VisionKit

// MARK: - QR Scanner for Admin Bundle

/// VisionKit QR code scanner that delivers scanned `hpkadm1.` admin bundle strings.
struct AdminQRScannerRepresentable: UIViewControllerRepresentable {
    var onScan: @MainActor (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onScan: onScan)
    }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let controller = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .accurate,
            recognizesMultipleItems: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true
        )
        controller.delegate = context.coordinator
        return controller
    }

    func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) {
        if !uiViewController.isScanning {
            try? uiViewController.startScanning()
        }
    }

    static func dismantleUIViewController(_ uiViewController: DataScannerViewController, coordinator: Coordinator) {
        uiViewController.stopScanning()
    }

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let onScan: @MainActor (String) -> Void
        private var delivered = false

        init(onScan: @escaping @MainActor (String) -> Void) {
            self.onScan = onScan
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !delivered else { return }
            for item in addedItems {
                if case .barcode(let barcode) = item, let text = barcode.payloadStringValue, !text.isEmpty {
                    delivered = true
                    dataScanner.stopScanning()
                    onScan(text)
                    return
                }
            }
        }
    }
}

// MARK: - Authority Unlock Sheet

@MainActor
private final class UnlockFormState: ObservableObject {
    @Published var passphrase = ""
    @Published var busy = false
}

struct AdminUnlockSheet: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = UnlockFormState()
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("Authority key passphrase", text: $form.passphrase)
                        .textContentType(.password)
                        .autocorrectionDisabled()
                } header: {
                    Text("Unlock Hub Authority Key")
                } footer: {
                    Text("Unseals the hub's authority key in zeroized memory for the configured idle window so you can sign roster changes.")
                }

                if let err = admin.errorMessage {
                    Section {
                        Text(err).foregroundStyle(.red).font(.footnote)
                    }
                }

                Section {
                    Button {
                        Task {
                            form.busy = true
                            let ok = await admin.unlockAuthority(passphrase: form.passphrase)
                            form.passphrase = ""
                            form.busy = false
                            if ok { dismiss() }
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if form.busy { ProgressView() } else { Text("Unlock Authority Key") }
                            Spacer()
                        }
                    }
                    .disabled(form.passphrase.isEmpty || form.busy)

                    if admin.authority?.unlocked == true {
                        Button("Lock & Wipe Immediately", role: .destructive) {
                            Task {
                                await admin.lockAuthority()
                                dismiss()
                            }
                        }
                    }
                }
            }
            .navigationTitle("Authority Key")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}

// MARK: - One-time Secret Sheet

struct AdminSecretSheetView: View {
    let secret: AdminSecretPresentation
    @Environment(\.dismiss) private var dismiss

    private static func makeQRImage(from text: String) -> UIImage? {
        guard let data = text.data(using: .utf8),
              data.count <= 2900,
              let filter = CIFilter(name: "CIQRCodeGenerator") else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let context = CIContext()
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }

    var body: some View {
        NavigationStack {
            List {
                if let qrImage = Self.makeQRImage(from: secret.payload) {
                    Section("Scan QR Code") {
                        HStack {
                            Spacer()
                            Image(uiImage: qrImage)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(maxWidth: 220, maxHeight: 220)
                                .padding(12)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                .accessibilityLabel("QR code for \(secret.title)")
                            Spacer()
                        }
                        .padding(.vertical, 4)
                    }
                }
                Section {
                    Text(secret.subtitle)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text(secret.payload)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
                Section {
                    Button {
                        // Local-only + 60s expiry prevents Universal Clipboard sync of raw keys/tokens.
                        UIPasteboard.general.setItems(
                            [[UIPasteboard.typeAutomatic: secret.payload]],
                            options: [
                                .localOnly: true,
                                .expirationDate: Date().addingTimeInterval(60),
                            ]
                        )
                    } label: {
                        Label("Copy to Clipboard (Local, 60s)", systemImage: "doc.on.doc")
                    }
                    ShareLink(item: secret.payload) {
                        Label("Share", systemImage: "square.and.arrow.up")
                    }
                }
            }
            .navigationTitle(secret.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

// MARK: - Devices / Spokes Management

@MainActor
private final class DeviceFormState: ObservableObject {
    @Published var name = ""
    @Published var tags = ""
    @Published var days = "180"
    @Published var exitEnabled = false
    @Published var dns = "1.1.1.1"
    @Published var busy = false
    @Published var pendingRevoke: String?
}

struct AdminDevicesView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = DeviceFormState()

    var body: some View {
        List {
            if admin.has(.devices) {
                Section("Add WireGuard / iOS Spoke") {
                    TextField("Device name (e.g. ipad-pro)", text: $form.name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Tags (comma separated)", text: $form.tags)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Validity days", text: $form.days)
                        .keyboardType(.numberPad)
                    Toggle("Allow IPv4 Internet Exit", isOn: $form.exitEnabled)
                    if form.exitEnabled {
                        TextField("Exit DNS IPv4 (comma separated)", text: $form.dns)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    Button {
                        Task {
                            form.busy = true
                            let tagList = form.tags.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                            let dnsList = form.exitEnabled ? form.dns.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } : []
                            await admin.addDevice(
                                name: form.name.trimmingCharacters(in: .whitespaces),
                                tags: tagList,
                                days: Int(form.days) ?? 180,
                                exit: form.exitEnabled,
                                dns: dnsList
                            )
                            form.name = ""
                            form.busy = false
                        }
                    } label: {
                        Label("Add Device", systemImage: "plus.circle.fill")
                    }
                    .disabled(form.name.trimmingCharacters(in: .whitespaces).isEmpty || form.busy)
                }
            } else {
                Section {
                    Label("Your certificate has read-only access to devices.", systemImage: "lock")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            Section("Configured Devices") {
                let spokes = admin.snapshot?.spokes ?? []
                if spokes.isEmpty {
                    Text("No spoke devices configured.").foregroundStyle(.secondary)
                } else {
                    ForEach(spokes) { spoke in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(spoke.name).font(.headline)
                                Spacer()
                                Text(spoke.app4).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                            }
                            HStack(spacing: 8) {
                                Text("Gateway: \(spoke.gateway)").font(.caption).foregroundStyle(.secondary)
                                if spoke.exitEnabled {
                                    Text("Exit ON")
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.green.opacity(0.18), in: Capsule())
                                }
                            }
                            if admin.has(.devices) {
                                HStack(spacing: 12) {
                                    Button("Renew") {
                                        Task { await admin.renewDevice(name: spoke.name) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)

                                    Button(spoke.exitEnabled ? "Disable Exit" : "Enable Exit") {
                                        Task { await admin.toggleDeviceExit(name: spoke.name, enabled: !spoke.exitEnabled) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)

                                    Button("Revoke", role: .destructive) {
                                        form.pendingRevoke = spoke.name
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                .padding(.top, 4)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .navigationTitle("Devices & Spokes")
        .refreshable { await admin.refreshAll() }
        .confirmationDialog(
            "Revoke device \(form.pendingRevoke ?? "")?",
            isPresented: Binding(
                get: { form.pendingRevoke != nil },
                set: { if !$0 { form.pendingRevoke = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = form.pendingRevoke {
                Button("Revoke \(target)", role: .destructive) {
                    form.pendingRevoke = nil
                    Task { await admin.removeDevice(name: target) }
                }
            }
            Button("Cancel", role: .cancel) { form.pendingRevoke = nil }
        } message: {
            Text("This signs a new roster removing the device’s WireGuard/QUIC access immediately.")
        }
    }
}

// MARK: - Members & Invites Management

@MainActor
private final class InviteFormState: ObservableObject {
    @Published var name = ""
    @Published var tags = ""
    @Published var roles = ""
    @Published var expires = "15m"
    @Published var busy = false
    /// Out-of-band fingerprint confirmation inputs keyed by `AdminPendingRedemption.id`.
    @Published var confirmInputs: [String: String] = [:]
    @Published var pendingRevokeMember: String?

    /// Returns true only when the operator entered either the full fingerprint or its final 2
    /// groups matching the out-of-band device display (DESIGN.md sections 3.4 and 13.1;
    /// `EnrolFingerprint` formats as space-separated base32 groups, and hyphen-separated input
    /// is also accepted).
    static func matchesFingerprint(input: String, expected: String) -> Bool {
        let separators = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "-"))
        let inputGroups = input
            .lowercased()
            .components(separatedBy: separators)
            .filter { !$0.isEmpty }
        let expectedGroups = expected
            .lowercased()
            .components(separatedBy: separators)
            .filter { !$0.isEmpty }
        guard !inputGroups.isEmpty, !expectedGroups.isEmpty else { return false }
        if inputGroups == expectedGroups {
            return true
        }
        if expectedGroups.count >= 2 && inputGroups.count == 2 {
            return Array(expectedGroups.suffix(2)) == inputGroups
        }
        return false
    }
}

struct AdminMembersView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = InviteFormState()

    var body: some View {
        List {
            if admin.has(.invites) {
                Section("Invite Mesh Member") {
                    TextField("Member name (e.g. server-2)", text: $form.name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Tags (comma separated)", text: $form.tags)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Roles (relay, gateway, witness)", text: $form.roles)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Expires (e.g. 15m, 2h)", text: $form.expires)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button {
                        Task {
                            form.busy = true
                            let tagList = form.tags.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                            let roleList = form.roles.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                            await admin.createInvite(
                                name: form.name.trimmingCharacters(in: .whitespaces),
                                tags: tagList,
                                roles: roleList,
                                expires: form.expires.trimmingCharacters(in: .whitespaces).isEmpty ? "15m" : form.expires
                            )
                            form.name = ""
                            form.busy = false
                        }
                    } label: {
                        Label("Create Join Invite", systemImage: "person.badge.plus")
                    }
                    .disabled(form.name.trimmingCharacters(in: .whitespaces).isEmpty || form.busy)
                }
            }

            if !admin.pendingInvites.isEmpty {
                Section("Pending Enrolments") {
                    ForEach(admin.pendingInvites) { red in
                        let entered = form.confirmInputs[red.id] ?? ""
                        let matched = InviteFormState.matchesFingerprint(
                            input: entered,
                            expected: red.fingerprint
                        )
                        VStack(alignment: .leading, spacing: 6) {
                            Text(red.name).font(.headline)
                            Text("Verify the fingerprint shown on the enrolling device out-of-band before confirming.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if admin.has(.invites) {
                                TextField(
                                    "Enter last 2 groups or full fingerprint from device",
                                    text: Binding(
                                        get: { form.confirmInputs[red.id] ?? "" },
                                        set: { form.confirmInputs[red.id] = $0 }
                                    )
                                )
                                .font(.system(.caption, design: .monospaced))
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                Button("Confirm Fingerprint") {
                                    Task {
                                        await admin.confirmInvite(name: red.name, fingerprint: red.fingerprint)
                                        form.confirmInputs.removeValue(forKey: red.id)
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(Color.wgAccentFill)
                                .controlSize(.small)
                                .disabled(!matched)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            Section("Mesh Members") {
                if let snap = admin.snapshot {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(snap.hubName).font(.headline)
                            Text("Hub").font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(Color.wgAccent.opacity(0.2), in: Capsule())
                        }
                        Text(snap.hubApp4).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    }
                    ForEach(snap.peers) { peer in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(peer.name).font(.headline)
                                Text(peer.app4).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if admin.has(.nodes) {
                                Button("Revoke", role: .destructive) {
                                    form.pendingRevokeMember = peer.name
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("Members & Invites")
        .refreshable { await admin.refreshAll() }
        .confirmationDialog(
            "Revoke mesh member \(form.pendingRevokeMember ?? "")?",
            isPresented: Binding(
                get: { form.pendingRevokeMember != nil },
                set: { if !$0 { form.pendingRevokeMember = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = form.pendingRevokeMember {
                Button("Revoke \(target)", role: .destructive) {
                    form.pendingRevokeMember = nil
                    Task { await admin.revokeEntity(name: target) }
                }
            }
            Button("Cancel", role: .cancel) { form.pendingRevokeMember = nil }
        } message: {
            Text("Revoking a mesh member permanently invalidates its node identity in the signed roster.")
        }
    }
}

// MARK: - Policy Management

@MainActor
private final class PolicyEditorState: ObservableObject {
    @Published var text = ""
    @Published var initialized = false
    @Published var busy = false
}

struct AdminPolicyView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var editor = PolicyEditorState()

    var body: some View {
        List {
            Section("Policy TOML (Roster #\(admin.policyDoc?.roster_serial ?? 0))") {
                TextEditor(text: $editor.text)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 220)
                    .disabled(!admin.has(.policy))
            }

            if admin.has(.policy) {
                Section("Validation & Apply") {
                    Button("Run Policy Tests (Check)") {
                        Task {
                            editor.busy = true
                            await admin.checkPolicy(toml: editor.text)
                            editor.busy = false
                        }
                    }
                    .disabled(editor.busy)

                    Button("Preview Impact (Plan)") {
                        Task {
                            editor.busy = true
                            await admin.planPolicy(toml: editor.text)
                            editor.busy = false
                        }
                    }
                    .disabled(editor.busy)

                    if let plan = admin.policyPlan, plan.ok {
                        Button("Sign & Apply Planned Policy") {
                            Task {
                                editor.busy = true
                                await admin.applyPolicy(toml: editor.text, planHash: plan.plan_hash)
                                editor.busy = false
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Color.wgAccentFill)
                        .disabled(editor.busy)
                    }
                }
            }

            if let check = admin.policyCheck {
                Section("Check Result") {
                    Text(check.ok ? "Passed (\(check.tests_passed)/\(check.tests_run))" : "Failed")
                        .foregroundStyle(check.ok ? .green : .red)
                        .font(.headline)
                    ForEach(check.lines, id: \.self) { line in
                        Text(line).font(.system(.caption, design: .monospaced))
                    }
                }
            }

            if let plan = admin.policyPlan {
                Section("Plan Diff (\(plan.plan_hash.prefix(12)))") {
                    if plan.added.isEmpty && plan.removed.isEmpty {
                        Text("No reachability changes.").foregroundStyle(.secondary)
                    }
                    ForEach(plan.added, id: \.self) { line in
                        Text("+ \(line)").font(.system(.caption, design: .monospaced)).foregroundStyle(.green)
                    }
                    ForEach(plan.removed, id: \.self) { line in
                        Text("- \(line)").font(.system(.caption, design: .monospaced)).foregroundStyle(.red)
                    }
                    ForEach(plan.warnings, id: \.self) { warn in
                        Text(warn).font(.caption).foregroundStyle(.orange)
                    }
                }
            }
        }
        .navigationTitle("Access Policy")
        .onAppear {
            if !editor.initialized, let toml = admin.policyDoc?.toml {
                editor.text = toml
                editor.initialized = true
            }
        }
    }
}

// MARK: - UDP Port Defense Management

@MainActor
private final class DefenseFormState: ObservableObject {
    @Published var target = ""
    @Published var ttl = "1h"
    @Published var reason = ""
    @Published var busy = false
}

struct AdminDefenseView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = DefenseFormState()

    var body: some View {
        List {
            if let def = admin.defense {
                Section("Defense Posture") {
                    KeyValueRow("Mode", def.mode)
                    KeyValueRow("Active Bans", "\(def.activeBans)")
                    KeyValueRow("Total Drops", "\(def.totalDrops)")
                    if !def.floodPorts.isEmpty {
                        KeyValueRow("Flood Mode Ports", def.floodPorts.map(String.init).joined(separator: ", "))
                    }
                }
            }

            if admin.has(.defense) {
                Section("Manual Ban") {
                    TextField("IPv4, IPv6, or IPv6 /64 CIDR", text: $form.target)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("TTL (e.g. 10m, 1h, 1d)", text: $form.ttl)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Reason (optional)", text: $form.reason)
                    Button("Ban Target", role: .destructive) {
                        Task {
                            form.busy = true
                            await admin.banTarget(
                                target: form.target.trimmingCharacters(in: .whitespaces),
                                ttl: form.ttl.trimmingCharacters(in: .whitespaces).isEmpty ? nil : form.ttl,
                                reason: form.reason.trimmingCharacters(in: .whitespaces).isEmpty ? nil : form.reason
                            )
                            form.target = ""
                            form.busy = false
                        }
                    }
                    .disabled(form.target.trimmingCharacters(in: .whitespaces).isEmpty || form.busy)
                }
            }

            Section("Active Bans") {
                let bans = admin.defense?.bans ?? []
                if bans.isEmpty {
                    Text("No active bans.").foregroundStyle(.secondary)
                } else {
                    ForEach(bans) { ban in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(ban.target).font(.system(.subheadline, design: .monospaced))
                                Text("\(ban.origin) · \(ban.remainingSecs.map { "\($0)s left" } ?? "-")")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if admin.has(.defense) {
                                Button("Unban") {
                                    Task { await admin.unbanTarget(target: ban.target) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("UDP Port Defense")
        .refreshable { await admin.refreshAll() }
    }
}

// MARK: - Issued Admin Certificates Management

@MainActor
private final class CertIssueFormState: ObservableObject {
    @Published var name = ""
    @Published var spoke = ""
    @Published var days = "90"
    @Published var selected: Set<AdminPermission> = [.read, .devices, .defense]
    @Published var busy = false
    @Published var pendingRevokeCertID: String?
}

struct AdminCertsView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = CertIssueFormState()

    var body: some View {
        List {
            Section("Issue iOS Spoke Admin Certificate") {
                TextField("Device label (e.g. backup-iphone)", text: $form.name)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Spoke name (optional)", text: $form.spoke)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Validity days (1-365)", text: $form.days)
                    .keyboardType(.numberPad)

                ForEach(AdminPermission.allCases) { perm in
                    Toggle(isOn: Binding(
                        get: { form.selected.contains(perm) },
                        set: { on in
                            if on { form.selected.insert(perm) } else { form.selected.remove(perm) }
                        }
                    )) {
                        Label(perm.title, systemImage: perm.symbol)
                    }
                }

                Button("Issue Certificate & Bundle") {
                    Task {
                        form.busy = true
                        let perms = AdminPermission.allCases.filter { form.selected.contains($0) }
                        let sp = form.spoke.trimmingCharacters(in: .whitespaces)
                        await admin.issueCert(
                            name: form.name.trimmingCharacters(in: .whitespaces),
                            spokeName: sp.isEmpty ? nil : sp,
                            permissions: perms,
                            days: Int(form.days) ?? 90
                        )
                        form.name = ""
                        form.spoke = ""
                        form.busy = false
                    }
                }
                .disabled(form.name.trimmingCharacters(in: .whitespaces).isEmpty || form.selected.isEmpty || form.busy)
            }

            Section("Issued Admin Certificates") {
                if admin.certs.isEmpty {
                    Text("No certificates found.").foregroundStyle(.secondary)
                } else {
                    ForEach(admin.certs) { cert in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(cert.name).font(.headline)
                                Spacer()
                                Text(cert.revoked_at == nil ? "Active" : "Revoked")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(cert.revoked_at == nil ? .green : .red)
                            }
                            Text(cert.cert_id).font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary)
                            Text("Permissions: \(cert.permissions.map(\.rawValue).joined(separator: ", "))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if cert.revoked_at == nil {
                                Button("Revoke Immediately", role: .destructive) {
                                    form.pendingRevokeCertID = cert.cert_id
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .navigationTitle("Admin Certificates")
        .refreshable { await admin.refreshAll() }
        .confirmationDialog(
            "Revoke admin certificate?",
            isPresented: Binding(
                get: { form.pendingRevokeCertID != nil },
                set: { if !$0 { form.pendingRevokeCertID = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let certID = form.pendingRevokeCertID {
                Button("Revoke Certificate", role: .destructive) {
                    form.pendingRevokeCertID = nil
                    Task { await admin.revokeCert(certID: certID) }
                }
            }
            Button("Cancel", role: .cancel) { form.pendingRevokeCertID = nil }
        } message: {
            Text("Active mTLS sessions using this certificate will be terminated immediately.")
        }
    }
}
