import CoreImage
import HopakShared
import SwiftUI
import UIKit
import Vision
import VisionKit

// MARK: - QR Scanner for Admin Bundle

/// VisionKit QR code scanner that delivers scanned `hpkadm2.` or `hpkadm1.` strings.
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

// MARK: - Custody-Aware Authority Unlock Sheet

@MainActor
private final class UnlockFormState: ObservableObject {
    @Published var passphrase = ""
    @Published var busy = false
}

struct AdminUnlockSheet: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = UnlockFormState()
    @Environment(\.dismiss) private var dismiss

    private var custody: AdminAuthorityCustodyView {
        admin.authority?.custodyView ?? AdminAuthorityCustodyView.derive(
            custodyMode: nil, algorithm: nil, viaSignerd: nil, requiresSecret: true
        )
    }

    private var canSubmit: Bool {
        guard !form.busy else { return false }
        if !custody.requires_secret { return true }
        return form.passphrase.count >= max(1, custody.min_secret_len)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    KeyValueRow("Custody", custody.custody_badge)
                    Text(custody.custody_summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if custody.requires_secret {
                        SecureField(custody.secret_label ?? "Authority key passphrase", text: $form.passphrase)
                            .textContentType(.password)
                            .autocorrectionDisabled()
                    }
                } header: {
                    Text(custody.unlock_title)
                } footer: {
                    Text(custody.unlock_description)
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
                            let secret = custody.requires_secret ? form.passphrase : ""
                            let ok = await admin.unlockAuthority(passphrase: secret)
                            form.passphrase = ""
                            form.busy = false
                            if ok { dismiss() }
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if form.busy { ProgressView() } else { Text(custody.submit_label) }
                            Spacer()
                        }
                    }
                    .disabled(!canSubmit)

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

// MARK: - One-Time Secret Sheet (Supports Optional Secondary LAN QR)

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
                secretBlock(
                    qrHeader: "Scan QR Code",
                    subtitle: secret.subtitle,
                    payload: secret.payload,
                    label: secret.title
                )

                if let secPayload = secret.secondaryPayload, !secPayload.isEmpty {
                    secretBlock(
                        qrHeader: secret.secondaryTitle ?? "Secondary Profile",
                        subtitle: "Local LAN profile for Home Wi-Fi without hair-pinning through WAN.",
                        payload: secPayload,
                        label: secret.secondaryTitle ?? "LAN Profile"
                    )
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

    @ViewBuilder
    private func secretBlock(qrHeader: String, subtitle: String, payload: String, label: String) -> some View {
        if let qrImage = Self.makeQRImage(from: payload) {
            Section(qrHeader) {
                HStack {
                    Spacer()
                    Image(uiImage: qrImage)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: 220, maxHeight: 220)
                        .padding(12)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .accessibilityLabel("QR code for \(label)")
                    Spacer()
                }
                .padding(.vertical, 4)
            }
        }
        Section {
            Text(subtitle)
                .font(.footnote)
                .foregroundStyle(.secondary)
            Text(payload)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
            Button {
                // Local-only + 60s expiry prevents Universal Clipboard sync of raw keys/tokens.
                UIPasteboard.general.setItems(
                    [[UIPasteboard.typeAutomatic: payload]],
                    options: [
                        .localOnly: true,
                        .expirationDate: Date().addingTimeInterval(60),
                    ]
                )
            } label: {
                Label("Copy to Clipboard (Local, 60s)", systemImage: "doc.on.doc")
            }
            ShareLink(item: payload) {
                Label("Share", systemImage: "square.and.arrow.up")
            }
        }
    }
}

// MARK: - Section 4: Devices / Spokes Management

@MainActor
private final class DeviceFormState: ObservableObject {
    @Published var name = ""
    @Published var tags = ""
    @Published var days = "180"
    @Published var gateway = ""
    @Published var lanEndpoint = ""
    @Published var exitEnabled = false
    @Published var dns = "1.1.1.1"
    @Published var busy = false
    @Published var pendingRevoke: String?
    @Published var renewTarget: String?
    @Published var renewDays = "180"
}

struct AdminDevicesView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = DeviceFormState()

    var body: some View {
        List {
            if admin.has(.devices) {
                Section("Add WireGuard / Mobile Spoke") {
                    TextField("Device name (e.g. ipad-pro)", text: $form.name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Tags (comma separated)", text: $form.tags)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Validity days", text: $form.days)
                        .keyboardType(.numberPad)
                    TextField("Gateway hub (optional)", text: $form.gateway)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Home Wi-Fi LAN endpoint (optional host:port)", text: $form.lanEndpoint)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Toggle("Allow IPv4 Internet Exit", isOn: $form.exitEnabled)
                    if form.exitEnabled {
                        TextField("Exit DNS IPv4 (comma separated)", text: $form.dns)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    Button {
                        Task {
                            form.busy = true
                            let tagList = AdminContractHelpers.parseCSV(form.tags)
                            let dnsList = form.exitEnabled ? AdminContractHelpers.parseCSV(form.dns) : []
                            let gw = form.gateway.trimmingCharacters(in: .whitespaces)
                            let lan = form.lanEndpoint.trimmingCharacters(in: .whitespaces)
                            await admin.addDevice(
                                name: form.name.trimmingCharacters(in: .whitespaces),
                                tags: tagList,
                                days: Int(form.days) ?? 180,
                                exit: form.exitEnabled,
                                dns: dnsList,
                                lanEndpoint: lan.isEmpty ? nil : lan,
                                gateway: gw.isEmpty ? nil : gw
                            )
                            form.name = ""
                            form.busy = false
                        }
                    } label: {
                        Label("Add Device & Generate QR", systemImage: "plus.circle.fill")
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
                                if let daysLeft = spoke.daysLeft {
                                    Text("\(daysLeft)d left")
                                        .font(.caption)
                                        .foregroundStyle(daysLeft < 14 ? .orange : .secondary)
                                }
                                if spoke.exitEnabled {
                                    Text("Exit ON")
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.green.opacity(0.18), in: Capsule())
                                }
                            }
                            if admin.has(.devices) {
                                HStack(spacing: 10) {
                                    Button("Renew") {
                                        form.renewDays = "180"
                                        form.renewTarget = spoke.name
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
        .navigationTitle("Phones & Laptops")
        .refreshable { await admin.refreshAll() }
        .sheet(isPresented: Binding(
            get: { form.renewTarget != nil },
            set: { if !$0 { form.renewTarget = nil } }
        )) {
            if let target = form.renewTarget {
                NavigationStack {
                    Form {
                        Section("Extend Lease for \(target)") {
                            TextField("Days to extend", text: $form.renewDays)
                                .keyboardType(.numberPad)
                            Button("Sign & Renew Device") {
                                let days = Int(form.renewDays) ?? 180
                                form.renewTarget = nil
                                Task { await admin.renewDevice(name: target, days: days) }
                            }
                        }
                    }
                    .navigationTitle("Renew Device")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { form.renewTarget = nil }
                        }
                    }
                }
            }
        }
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

// MARK: - Section 5: Members & Invites Management

@MainActor
private final class InviteFormState: ObservableObject {
    @Published var name = ""
    @Published var tags = ""
    @Published var selectedRoles: Set<String> = []
    @Published var expires = "15m"
    @Published var busy = false
    /// Out-of-band fingerprint confirmation inputs keyed by `AdminPendingRedemption.id`.
    @Published var confirmInputs: [String: String] = [:]
    @Published var pendingRevokeMember: String?
    @Published var editingMember: AdminHubMemberConfig?
}

struct AdminMembersView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = InviteFormState()

    private let inviteRoles = ["relay", "gateway", "witness", "exit", "edge"]

    var body: some View {
        List {
            if admin.has(.invites) {
                Section("Invite Mesh Server") {
                    TextField("Member name (e.g. server-2)", text: $form.name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Tags (comma separated)", text: $form.tags)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Expires (e.g. 15m, 2h)", text: $form.expires)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    ForEach(inviteRoles, id: \.self) { role in
                        Toggle("Role: \(role)", isOn: Binding(
                            get: { form.selectedRoles.contains(role) },
                            set: { on in
                                if on { form.selectedRoles.insert(role) } else { form.selectedRoles.remove(role) }
                            }
                        ))
                    }

                    Button {
                        Task {
                            form.busy = true
                            let tagList = AdminContractHelpers.parseCSV(form.tags)
                            let roleList = inviteRoles.filter { form.selectedRoles.contains($0) }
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
                        let matched = AdminContractHelpers.matchesFingerprint(
                            input: entered,
                            expected: red.fingerprint
                        )
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(red.name).font(.headline)
                                Spacer()
                                if red.lapsed {
                                    Text("Lapsed").font(.caption2).foregroundStyle(.red)
                                }
                            }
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

            if let invites = admin.snapshot?.invites, !invites.isEmpty {
                Section("Open Invites") {
                    ForEach(invites) { inv in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(inv.name).font(.headline)
                                if let exp = inv.notAfter {
                                    Text("Expires \(AdminContractHelpers.formatUnixTime(exp))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if admin.has(.nodes) || admin.has(.invites) {
                                Button("Withdraw", role: .destructive) {
                                    form.pendingRevokeMember = inv.name
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }

            Section("Mesh Members") {
                if let snap = admin.snapshot {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(snap.hubName).font(.headline)
                            Text("Hub").font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(Color.wgAccent.opacity(0.2), in: Capsule())
                            Spacer()
                            if admin.has(.nodes),
                               let selfMember = admin.hubConfig?.members.first(where: { $0.is_self || $0.name == snap.hubName }) {
                                Button("Edit") {
                                    form.editingMember = selfMember
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                        Text(snap.hubApp4).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    }
                    ForEach(snap.peers) { peer in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(peer.name).font(.headline)
                                    Text("\(peer.app4) · \(peer.endpoint)")
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                            if !peer.roles.isEmpty {
                                Text("Roles: \(peer.roles.joined(separator: ", "))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            if admin.has(.nodes) {
                                HStack(spacing: 10) {
                                    if let full = admin.hubConfig?.members.first(where: { $0.name == peer.name }) {
                                        Button("Edit") {
                                            form.editingMember = full
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                    Button("Revoke", role: .destructive) {
                                        form.pendingRevokeMember = peer.name
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .navigationTitle("Linux Servers")
        .refreshable { await admin.refreshAll() }
        .sheet(item: $form.editingMember) { member in
            AdminMemberEditorSheet(member: member).environmentObject(admin)
        }
        .confirmationDialog(
            "Revoke \(form.pendingRevokeMember ?? "")?",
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
            Text("Revoking a mesh member or open invite permanently invalidates it in the signed roster.")
        }
    }
}

// MARK: - Section 6: Policy Management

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

// MARK: - Section 7: UDP Port Defense Management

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
        .navigationTitle("UDP Flood Shield")
        .refreshable { await admin.refreshAll() }
    }
}
