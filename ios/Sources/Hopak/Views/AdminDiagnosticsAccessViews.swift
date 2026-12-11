import HopakShared
import SwiftUI

// MARK: - Section 8: Diagnostics & Updates

@MainActor
private final class DiagnosticsUIState: ObservableObject {
    @Published var busy = false
    @Published var confirmApplyUpdate = false
    @Published var confirmRollback = false
}

struct AdminDiagnosticsView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var ui = DiagnosticsUIState()

    var body: some View {
        List {
            updatesSection
            doctorSection
            rosterLogSection
            auditLogSection
        }
        .navigationTitle("Diagnostics & Updates")
        .refreshable { await admin.refreshAll() }
        .confirmationDialog(
            "Install verified PQC software update on hub?",
            isPresented: $ui.confirmApplyUpdate,
            titleVisibility: .visible
        ) {
            Button("Install Update", role: .destructive) {
                Task {
                    ui.busy = true
                    await admin.applyUpdate(dryRun: false)
                    ui.busy = false
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Verifies ML-DSA-87 + Ed25519 signatures and restarts the hub daemon onto the new release.")
        }
        .confirmationDialog(
            "Rollback hub to previous version?",
            isPresented: $ui.confirmRollback,
            titleVisibility: .visible
        ) {
            Button("Rollback Now", role: .destructive) {
                Task {
                    ui.busy = true
                    await admin.rollbackUpdate()
                    ui.busy = false
                }
            }
            Button("Cancel", role: .cancel) {}
        }
    }

    private var updatesSection: some View {
        Section("Software Updates (PQC Signed)") {
            if let upd = admin.updateStatus {
                KeyValueRow("Current Version", upd.current_version, mono: true)
                KeyValueRow("Latest Release", upd.latest_version ?? "-", mono: true)
                KeyValueRow("Status", upd.update_available ? "Update Available" : "Up to Date")
                KeyValueRow("PQC Suite", upd.pqc_suite, mono: true)
                KeyValueRow("Install Method", upd.install_method)
                if let sig = upd.signature_status, !sig.isEmpty {
                    KeyValueRow("Signature", sig)
                }
                if let checked = upd.last_checked_at {
                    KeyValueRow("Last Checked", AdminContractHelpers.formatUnixTime(checked))
                }
                if let outcome = upd.last_outcome, !outcome.isEmpty {
                    KeyValueRow("Last Outcome", outcome)
                }
            } else {
                Text("Update status unavailable.").foregroundStyle(.secondary)
            }

            if admin.has(.updates) {
                Button("Check Releases") {
                    Task {
                        ui.busy = true
                        await admin.checkUpdates()
                        ui.busy = false
                    }
                }
                .disabled(ui.busy)

                Button("Dry-Run Verify Signature") {
                    Task {
                        ui.busy = true
                        await admin.applyUpdate(dryRun: true)
                        ui.busy = false
                    }
                }
                .disabled(ui.busy)

                if admin.updateStatus?.update_available == true {
                    Button("Install Update", role: .destructive) {
                        ui.confirmApplyUpdate = true
                    }
                    .disabled(ui.busy)
                }

                if let rb = admin.updateStatus?.rollback_version, !rb.isEmpty {
                    Button("Rollback to \(rb)", role: .destructive) {
                        ui.confirmRollback = true
                    }
                    .disabled(ui.busy)
                }
            }
        }
    }

    private var doctorSection: some View {
        Section("Host Doctor Checks") {
            if let doc = admin.doctor {
                KeyValueRow("Summary", "\(doc.pass) pass · \(doc.warn) warn · \(doc.fail) fail")
                ForEach(doc.checks) { check in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: doctorIcon(check.status))
                            .foregroundStyle(doctorColor(check.status))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(check.message).font(.subheadline)
                            if let advice = check.advice, !advice.isEmpty {
                                Text(advice).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }
            } else {
                Text("No doctor report available.").foregroundStyle(.secondary)
            }
        }
    }

    private var rosterLogSection: some View {
        Section("Verified Roster History") {
            if admin.rosterLog.isEmpty {
                Text("No roster history entries.").foregroundStyle(.secondary)
            } else {
                ForEach(admin.rosterLog.prefix(25)) { entry in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text("Serial #\(entry.serial)").font(.headline)
                            Spacer()
                            Text(AdminContractHelpers.formatUnixTime(entry.issued_at))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Text("\(entry.members) members · \(entry.spokes) spokes · \(entry.invites) invites · writer: \(entry.writer)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(String(entry.hash.prefix(24)))
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }
            }
        }
    }

    private var auditLogSection: some View {
        Section("Admin Audit Log") {
            if admin.auditLog.isEmpty {
                Text("No audit entries recorded.").foregroundStyle(.secondary)
            } else {
                ForEach(admin.auditLog.prefix(40)) { entry in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(entry.action).font(.subheadline.weight(.semibold))
                            Spacer()
                            Text(entry.outcome)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(entry.outcome == "ok" ? .green : .red)
                        }
                        Text("\(entry.actor) (\(entry.auth_kind)) → \(entry.target)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if !entry.detail.isEmpty {
                            Text(entry.detail)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        Text(AdminContractHelpers.formatUnixTime(entry.ts))
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    .padding(.vertical, 2)
                }
            }
        }
    }

    private func doctorIcon(_ status: String) -> String {
        switch status.lowercased() {
        case "pass", "ok": "checkmark.circle.fill"
        case "warn", "warning": "exclamationmark.triangle.fill"
        default: "xmark.octagon.fill"
        }
    }

    private func doctorColor(_ status: String) -> Color {
        switch status.lowercased() {
        case "pass", "ok": .green
        case "warn", "warning": .orange
        default: .red
        }
    }
}

// MARK: - Section 9: Admin & Mobile Certs + Web Users + CRL

@MainActor
private final class AccessUIState: ObservableObject {
    // Issue cert / CSR invite
    @Published var certName = ""
    @Published var certSpoke = ""
    @Published var certDays = "90"
    @Published var certPerms: Set<AdminPermission> = AdminPermission.operatorPreset

    // Edit cert perms
    @Published var editingCert: AdminClientCertRecord?
    @Published var editCertPerms: Set<AdminPermission> = []

    // Web user create / reset password
    @Published var newUsername = ""
    @Published var newPassword = ""
    @Published var newUserPerms: Set<AdminPermission> = AdminPermission.viewerPreset
    @Published var resetPasswordUser: String?
    @Published var resetPasswordValue = ""

    // Confirmations
    @Published var pendingRevokeCertID: String?
    @Published var pendingRotateCertID: String?
    @Published var pendingDeleteUser: String?
    @Published var busy = false
}

struct AdminAccessView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var ui = AccessUIState()

    var body: some View {
        List {
            issueCertSection
            issuedCertsSection
            crlSection
            createUserSection
            usersListSection
        }
        .navigationTitle("Admin & Mobile Certs")
        .refreshable { await admin.refreshAll() }
        .sheet(item: $ui.editingCert) { cert in
            NavigationStack {
                Form {
                    Section("Permissions for \(cert.name)") {
                        presetBar(selection: $ui.editCertPerms)
                        ForEach(AdminPermission.allCases) { perm in
                            Toggle(isOn: binding(for: perm, in: $ui.editCertPerms)) {
                                Label(perm.title, systemImage: perm.symbol)
                            }
                        }
                    }
                    Section {
                        Button("Save Permissions") {
                            let perms = AdminPermission.allCases.filter { ui.editCertPerms.contains($0) }
                            ui.editingCert = nil
                            Task { await admin.updateCertPerms(certID: cert.cert_id, permissions: perms) }
                        }
                        .disabled(ui.editCertPerms.isEmpty)
                    }
                }
                .navigationTitle("Edit Cert Permissions")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { ui.editingCert = nil }
                    }
                }
            }
        }
        .sheet(isPresented: Binding(
            get: { ui.resetPasswordUser != nil },
            set: { if !$0 { ui.resetPasswordUser = nil } }
        )) {
            if let user = ui.resetPasswordUser {
                NavigationStack {
                    Form {
                        Section("Reset Password for \(user)") {
                            SecureField("New password (min 12 chars)", text: $ui.resetPasswordValue)
                            Button("Update Password") {
                                let pw = ui.resetPasswordValue
                                ui.resetPasswordValue = ""
                                ui.resetPasswordUser = nil
                                Task { await admin.setUserPassword(username: user, password: pw) }
                            }
                            .disabled(ui.resetPasswordValue.count < 12)
                        }
                    }
                    .navigationTitle("Reset Password")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { ui.resetPasswordUser = nil }
                        }
                    }
                }
            }
        }
        .confirmationDialog(
            "Revoke admin certificate?",
            isPresented: Binding(
                get: { ui.pendingRevokeCertID != nil },
                set: { if !$0 { ui.pendingRevokeCertID = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let certID = ui.pendingRevokeCertID {
                Button("Revoke Certificate", role: .destructive) {
                    ui.pendingRevokeCertID = nil
                    Task { await admin.revokeCert(certID: certID) }
                }
            }
            Button("Cancel", role: .cancel) { ui.pendingRevokeCertID = nil }
        }
        .confirmationDialog(
            "Rotate admin certificate? The old certificate will be revoked immediately.",
            isPresented: Binding(
                get: { ui.pendingRotateCertID != nil },
                set: { if !$0 { ui.pendingRotateCertID = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let certID = ui.pendingRotateCertID {
                Button("Rotate Certificate", role: .destructive) {
                    ui.pendingRotateCertID = nil
                    Task { await admin.rotateCert(certID: certID) }
                }
            }
            Button("Cancel", role: .cancel) { ui.pendingRotateCertID = nil }
        }
        .confirmationDialog(
            "Delete web admin user \(ui.pendingDeleteUser ?? "")?",
            isPresented: Binding(
                get: { ui.pendingDeleteUser != nil },
                set: { if !$0 { ui.pendingDeleteUser = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let user = ui.pendingDeleteUser {
                Button("Delete \(user)", role: .destructive) {
                    ui.pendingDeleteUser = nil
                    Task { await admin.deleteUser(username: user) }
                }
            }
            Button("Cancel", role: .cancel) { ui.pendingDeleteUser = nil }
        }
    }

    private var issueCertSection: some View {
        Section("Enroll Mobile Admin Device") {
            TextField("Device label (e.g. backup-iphone)", text: $ui.certName)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            TextField("Spoke name (optional)", text: $ui.certSpoke)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            TextField("Validity days (1-365)", text: $ui.certDays)
                .keyboardType(.numberPad)

            presetBar(selection: $ui.certPerms)

            ForEach(AdminPermission.allCases) { perm in
                Toggle(isOn: binding(for: perm, in: $ui.certPerms)) {
                    Label(perm.title, systemImage: perm.symbol)
                }
            }

            Button {
                Task {
                    ui.busy = true
                    let perms = AdminPermission.allCases.filter { ui.certPerms.contains($0) }
                    let sp = ui.certSpoke.trimmingCharacters(in: .whitespaces)
                    await admin.createCertInvite(
                        name: ui.certName.trimmingCharacters(in: .whitespaces),
                        spokeName: sp.isEmpty ? nil : sp,
                        permissions: perms,
                        days: Int(ui.certDays) ?? 90
                    )
                    ui.certName = ""
                    ui.certSpoke = ""
                    ui.busy = false
                }
            } label: {
                Label("Create CSR Enrollment QR (hpkadm2 — Recommended)", systemImage: "qrcode")
            }
            .buttonStyle(.borderedProminent)
            .tint(Color.wgAccentFill)
            .disabled(ui.certName.trimmingCharacters(in: .whitespaces).isEmpty || ui.certPerms.isEmpty || ui.busy)

            Button("Issue Offline Bundle (hpkadm1)") {
                Task {
                    ui.busy = true
                    let perms = AdminPermission.allCases.filter { ui.certPerms.contains($0) }
                    let sp = ui.certSpoke.trimmingCharacters(in: .whitespaces)
                    await admin.issueCert(
                        name: ui.certName.trimmingCharacters(in: .whitespaces),
                        spokeName: sp.isEmpty ? nil : sp,
                        permissions: perms,
                        days: Int(ui.certDays) ?? 90
                    )
                    ui.certName = ""
                    ui.certSpoke = ""
                    ui.busy = false
                }
            }
            .disabled(ui.certName.trimmingCharacters(in: .whitespaces).isEmpty || ui.certPerms.isEmpty || ui.busy)
        }
    }

    private var issuedCertsSection: some View {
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
                        Text("Expires: \(AdminContractHelpers.formatUnixTime(cert.not_after))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        if cert.revoked_at == nil {
                            HStack(spacing: 8) {
                                Button("Perms") {
                                    ui.editCertPerms = Set(cert.permissions)
                                    ui.editingCert = cert
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)

                                Button("Rotate") {
                                    ui.pendingRotateCertID = cert.cert_id
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)

                                Button("Revoke", role: .destructive) {
                                    ui.pendingRevokeCertID = cert.cert_id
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

    private var crlSection: some View {
        Section("Certificate Revocation List (CRL)") {
            if let crl = admin.crlSummary {
                KeyValueRow("CRL Number", "#\(crl.crl_number)", mono: true)
                KeyValueRow("Revoked Entries", "\(crl.entries_count)")
                KeyValueRow("This Update", AdminContractHelpers.formatUnixTime(crl.this_update))
                KeyValueRow("Next Update", AdminContractHelpers.formatUnixTime(crl.next_update))
            } else {
                Text("No CRL summary returned.").foregroundStyle(.secondary)
            }
            Button("Refresh & Re-Sign CRL") {
                Task { await admin.refreshCrl() }
            }
        }
    }

    private var createUserSection: some View {
        Section("Create Web Admin User") {
            TextField("Username", text: $ui.newUsername)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            SecureField("Password (min 12 chars)", text: $ui.newPassword)
            presetBar(selection: $ui.newUserPerms)
            ForEach(AdminPermission.allCases) { perm in
                Toggle(isOn: binding(for: perm, in: $ui.newUserPerms)) {
                    Label(perm.title, systemImage: perm.symbol)
                }
            }
            Button("Create Web User") {
                Task {
                    ui.busy = true
                    let perms = AdminPermission.allCases.filter { ui.newUserPerms.contains($0) }
                    await admin.createUser(
                        username: ui.newUsername.trimmingCharacters(in: .whitespaces),
                        password: ui.newPassword,
                        permissions: perms
                    )
                    ui.newUsername = ""
                    ui.newPassword = ""
                    ui.busy = false
                }
            }
            .disabled(ui.newUsername.trimmingCharacters(in: .whitespaces).isEmpty || ui.newPassword.count < 12 || ui.newUserPerms.isEmpty || ui.busy)
        }
    }

    private var usersListSection: some View {
        Section("Web Admin Users") {
            if admin.users.isEmpty {
                Text("No web admin users.").foregroundStyle(.secondary)
            } else {
                ForEach(admin.users) { user in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(user.username).font(.headline)
                            Spacer()
                            Text(user.disabled ? "Disabled" : "Enabled")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(user.disabled ? .orange : .green)
                        }
                        Text("Permissions: \(user.permissions.map(\.rawValue).joined(separator: ", "))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            Button(user.disabled ? "Enable" : "Disable") {
                                Task { await admin.toggleUserDisabled(username: user.username, disabled: !user.disabled) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)

                            Button("Reset PW") {
                                ui.resetPasswordValue = ""
                                ui.resetPasswordUser = user.username
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)

                            Button("Delete", role: .destructive) {
                                ui.pendingDeleteUser = user.username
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

    private func presetBar(selection: Binding<Set<AdminPermission>>) -> some View {
        HStack(spacing: 8) {
            Button("Viewer") { selection.wrappedValue = AdminPermission.viewerPreset }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            Button("Operator") { selection.wrappedValue = AdminPermission.operatorPreset }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            Button("Full Admin") { selection.wrappedValue = AdminPermission.fullPreset }
                .buttonStyle(.bordered)
                .controlSize(.mini)
        }
    }

    private func binding(for perm: AdminPermission, in set: Binding<Set<AdminPermission>>) -> Binding<Bool> {
        Binding(
            get: { set.wrappedValue.contains(perm) },
            set: { on in
                if on { set.wrappedValue.insert(perm) } else { set.wrappedValue.remove(perm) }
            }
        )
    }
}
