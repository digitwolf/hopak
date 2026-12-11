import HopakShared
import SwiftUI

@MainActor
private final class HubViewUIState: ObservableObject {
    // Init / Join
    @Published var initName = "hub-1"
    @Published var initEndpoint = ""
    @Published var initCustody = "tpm_pcr_only"
    @Published var initPassphrase = ""
    @Published var joinToken = ""

    // Netcheck
    @Published var netcheckProbes = ""

    // Tunnel / PQC settings
    @Published var tunnelLoaded = false
    @Published var backend = "auto"
    @Published var gwBackend = "auto"
    @Published var protocols = "wg,quic"
    @Published var certMode = "self-signed"
    @Published var quicPort = "443"
    @Published var gwQuicPort = "4433"
    @Published var pqKem = "hybrid"
    @Published var pqSig = "hybrid"
    @Published var congestion = "cubic"
    @Published var tcpFallback = "auto"
    @Published var tcpFallbackPort = "443"
    @Published var tcpListenMode = "direct"
    @Published var tcpSni = ""
    @Published var defenseMode = "enforce"
    @Published var defenseNotrack = "auto"
    @Published var defenseAllowLan = true
    @Published var defenseAllow = ""
    @Published var defenseBanTtlS = "900"
    @Published var defenseBanThreshold = "60"
    @Published var defenseFloodSources = "32"

    @Published var busy = false
    @Published var editingMember: AdminHubMemberConfig?
    @Published var pendingRekeyPhase: String?
}

/// Section 3: Hub & Connections (Init/Join, Hub Identity & Peer Member Editor, UDP Netcheck,
/// Data-Plane & PQC Settings, Mesh Key Rotation, and Home Edge Shield link).
struct AdminHubView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var ui = HubViewUIState()

    var body: some View {
        List {
            if let cfg = admin.hubConfig {
                if !cfg.initialised && admin.has(.nodes) {
                    uninitialisedSections(tpmAvailable: cfg.tpmAvailable)
                }

                Section("Local Hub Identity") {
                    KeyValueRow("Hub Name", cfg.hubName ?? "-")
                    KeyValueRow("Mesh CIDR", cfg.mesh4 ?? "-", mono: true)
                    KeyValueRow("DNS Suffix", cfg.dnsSuffix, mono: true)
                    KeyValueRow("Roster Serial", cfg.rosterSerial.map { "#\($0)" } ?? "-", mono: true)
                    KeyValueRow("Authority Custody", cfg.authorityCustody ?? "-")
                    if let alg = cfg.authorityAlgorithm, !alg.isEmpty {
                        KeyValueRow("Authority Algorithm", alg, mono: true)
                    }
                    KeyValueRow("Compiled Backends", cfg.tunnel.compiled_backends, mono: true)
                }

                Section("Home Edge Shield") {
                    NavigationLink {
                        AdminEdgeView().environmentObject(admin)
                    } label: {
                        HStack {
                            Label("Configure Home Edge Shield", systemImage: "shield.checkered")
                            Spacer()
                            Text(cfg.edgeSettings.mode)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(cfg.edgeSettings.mode == "enabled" ? .green : .secondary)
                        }
                    }
                    if let active = cfg.activeExit, !active.isEmpty {
                        KeyValueRow("Active Exit", active, mono: true)
                    }
                    KeyValueRow("Failover Mode", cfg.edgeSettings.failMode)
                }

                Section("Mesh Nodes & Endpoints") {
                    if cfg.members.isEmpty {
                        Text("No mesh members found.").foregroundStyle(.secondary)
                    } else {
                        ForEach(cfg.members) { member in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(member.name).font(.headline)
                                    if member.is_self {
                                        Text("This Hub")
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color.wgAccent.opacity(0.18), in: Capsule())
                                    }
                                    Spacer()
                                    Text(member.app4 ?? "-")
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                if !member.roles.isEmpty {
                                    Text("Roles: \(member.roles.joined(separator: ", "))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                if !member.tags.isEmpty {
                                    Text("Tags: \(member.tags.joined(separator: ", "))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                if let live = member.live_endpoint {
                                    Text("Live: \(live) (\(member.path ?? "-"))")
                                        .font(.system(.caption2, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                if admin.has(.nodes) {
                                    Button("Edit Roles, Tags & Endpoints") {
                                        ui.editingMember = member
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                Section("UDP Netcheck (NAT & Reachability)") {
                    TextField("Optional probes (comma-separated host:port)", text: $ui.netcheckProbes)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button {
                        Task {
                            ui.busy = true
                            await admin.runNetcheck(probes: AdminContractHelpers.parseCSV(ui.netcheckProbes))
                            ui.busy = false
                        }
                    } label: {
                        Label("Run UDP Netcheck", systemImage: "antenna.radiowaves.left.and.right")
                    }
                    .disabled(ui.busy)

                    if let out = admin.netcheckOutput, !out.isEmpty {
                        Text(out)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }

                tunnelSettingsSection(cfg.tunnel)
                rekeySection(cfg.tunnel)
            } else {
                Section {
                    Text("Hub configuration not loaded yet. Pull to refresh.")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("Hub & Connections")
        .refreshable {
            await admin.refreshAll()
            hydrateTunnelForm()
        }
        .onAppear { hydrateTunnelForm() }
        .sheet(item: $ui.editingMember) { member in
            AdminMemberEditorSheet(member: member).environmentObject(admin)
        }
        .confirmationDialog(
            "Execute mesh key \(ui.pendingRekeyPhase ?? "")?",
            isPresented: Binding(
                get: { ui.pendingRekeyPhase != nil },
                set: { if !$0 { ui.pendingRekeyPhase = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let phase = ui.pendingRekeyPhase {
                Button("Run Rekey: \(phase)", role: .destructive) {
                    ui.pendingRekeyPhase = nil
                    Task { await admin.hubRekey(phase: phase, force: false) }
                }
            }
            Button("Cancel", role: .cancel) { ui.pendingRekeyPhase = nil }
        } message: {
            Text("Mesh key rotation updates the shared tunnel key across all peers in the roster.")
        }
    }

    @ViewBuilder
    private func uninitialisedSections(tpmAvailable: Bool) -> some View {
        Section("Initialize New Mesh Hub") {
            TextField("Hub name", text: $ui.initName)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            TextField("Public endpoint (host:port)", text: $ui.initEndpoint)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Picker("Authority Custody", selection: $ui.initCustody) {
                if tpmAvailable {
                    Text("TPM 2.0 PCR-only").tag("tpm_pcr_only")
                    Text("TPM 2.0 + PIN").tag("tpm_pin")
                }
                Text("Software Passphrase (hpkseal v2)").tag("software")
            }
            if ui.initCustody != "tpm_pcr_only" {
                SecureField(
                    ui.initCustody == "tpm_pin" ? "TPM Owner PIN (min 8 chars)" : "Authority Passphrase",
                    text: $ui.initPassphrase
                )
            }
            Button("Initialize Hub") {
                Task {
                    ui.busy = true
                    await admin.hubInit(
                        name: ui.initName.trimmingCharacters(in: .whitespaces),
                        endpoint: ui.initEndpoint.trimmingCharacters(in: .whitespaces),
                        custody: ui.initCustody,
                        passphrase: ui.initPassphrase
                    )
                    ui.initPassphrase = ""
                    ui.busy = false
                }
            }
            .disabled(ui.initName.isEmpty || ui.initEndpoint.isEmpty || ui.busy)
        }

        Section("Or Join Existing Mesh") {
            TextField("Join token (hpk1. / hpk2.)", text: $ui.joinToken)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("Start Hub Join") {
                Task {
                    ui.busy = true
                    await admin.hubJoin(token: ui.joinToken.trimmingCharacters(in: .whitespacesAndNewlines))
                    ui.joinToken = ""
                    ui.busy = false
                }
            }
            .disabled(ui.joinToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || ui.busy)
        }
    }

    private func tunnelSettingsSection(_ tunnel: AdminHubTunnelConfig) -> some View {
        Section("Data-Plane, PQC & Persistent Defense") {
            let editable = admin.has(.nodes)
            Picker("Mesh Backend", selection: $ui.backend) {
                Text("auto").tag("auto")
                Text("kernel").tag("kernel")
                Text("userspace").tag("userspace")
            }
            .disabled(!editable)

            Picker("Gateway Backend", selection: $ui.gwBackend) {
                Text("auto").tag("auto")
                Text("kernel").tag("kernel")
                Text("userspace").tag("userspace")
            }
            .disabled(!editable)

            TextField("Protocols (wg,quic)", text: $ui.protocols)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!editable)

            Picker("QUIC Cert Mode", selection: $ui.certMode) {
                Text("self-signed").tag("self-signed")
                Text("owner-ca").tag("owner-ca")
            }
            .disabled(!editable)

            TextField("Mesh QUIC Port", text: $ui.quicPort)
                .keyboardType(.numberPad)
                .disabled(!editable)
            TextField("Gateway QUIC Port", text: $ui.gwQuicPort)
                .keyboardType(.numberPad)
                .disabled(!editable)

            Picker("PQ KEM", selection: $ui.pqKem) {
                Text("hybrid").tag("hybrid")
                Text("classical").tag("classical")
            }
            .disabled(!editable)

            Picker("PQ Signature", selection: $ui.pqSig) {
                Text("hybrid").tag("hybrid")
                Text("classical").tag("classical")
            }
            .disabled(!editable)

            Picker("Congestion Control", selection: $ui.congestion) {
                Text("cubic").tag("cubic")
                Text("bbr").tag("bbr")
                Text("newreno").tag("newreno")
            }
            .disabled(!editable)

            Picker("TCP/443 Fallback", selection: $ui.tcpFallback) {
                Text("auto").tag("auto")
                Text("on").tag("on")
                Text("off").tag("off")
            }
            .disabled(!editable)

            TextField("TCP Fallback Port", text: $ui.tcpFallbackPort)
                .keyboardType(.numberPad)
                .disabled(!editable)

            Picker("TCP Listen Mode", selection: $ui.tcpListenMode) {
                Text("direct").tag("direct")
                Text("proxy").tag("proxy")
            }
            .disabled(!editable)

            TextField("TCP SNI (optional)", text: $ui.tcpSni)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!editable)

            Picker("Persistent Defense Mode", selection: $ui.defenseMode) {
                Text("enforce").tag("enforce")
                Text("monitor").tag("monitor")
                Text("off").tag("off")
            }
            .disabled(!editable)

            Picker("Conntrack Notrack", selection: $ui.defenseNotrack) {
                Text("auto").tag("auto")
                Text("on").tag("on")
                Text("off").tag("off")
            }
            .disabled(!editable)

            Toggle("Defense Allow Private LAN", isOn: $ui.defenseAllowLan)
                .disabled(!editable)

            TextField("Defense Allowlist CIDRs (CSV)", text: $ui.defenseAllow)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!editable)

            TextField("Ban TTL (seconds)", text: $ui.defenseBanTtlS)
                .keyboardType(.numberPad)
                .disabled(!editable)
            TextField("Ban Threshold", text: $ui.defenseBanThreshold)
                .keyboardType(.numberPad)
                .disabled(!editable)
            TextField("Flood Sources Threshold", text: $ui.defenseFloodSources)
                .keyboardType(.numberPad)
                .disabled(!editable)

            if editable {
                Button("Save Tunnel & Defense Config") {
                    Task {
                        ui.busy = true
                        await admin.saveTunnelConfig(
                            backend: ui.backend,
                            gwBackend: ui.gwBackend,
                            protocols: ui.protocols,
                            certMode: ui.certMode,
                            quicPort: UInt16(ui.quicPort) ?? tunnel.quic_port,
                            gwQuicPort: UInt16(ui.gwQuicPort) ?? tunnel.gw_quic_port,
                            pqKem: ui.pqKem,
                            pqSig: ui.pqSig,
                            congestion: ui.congestion,
                            tcpFallback: ui.tcpFallback,
                            tcpFallbackPort: UInt16(ui.tcpFallbackPort) ?? tunnel.tcp_fallback_port,
                            tcpListenMode: ui.tcpListenMode,
                            tcpSni: ui.tcpSni,
                            defenseMode: ui.defenseMode,
                            defenseNotrack: ui.defenseNotrack,
                            defenseAllowLan: ui.defenseAllowLan,
                            defenseAllow: AdminContractHelpers.parseCSV(ui.defenseAllow),
                            defenseBanTtlS: UInt32(ui.defenseBanTtlS) ?? tunnel.defense_ban_ttl_s,
                            defenseBanThreshold: UInt32(ui.defenseBanThreshold) ?? tunnel.defense_ban_threshold,
                            defenseFloodSources: UInt32(ui.defenseFloodSources) ?? tunnel.defense_flood_sources
                        )
                        ui.busy = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.wgAccentFill)
                .disabled(ui.busy)
            }
        }
    }

    private func rekeySection(_ tunnel: AdminHubTunnelConfig) -> some View {
        Section("Mesh Key Lifecycle & Rekey") {
            KeyValueRow("Lifecycle", tunnel.mesh_key_lifecycle ?? "-")
            KeyValueRow("Active Key", tunnel.mesh_key ?? "-", mono: true)
            if let next = tunnel.next_mesh_key, !next.isEmpty {
                KeyValueRow("Next Key", next, mono: true)
            }
            if let due = tunnel.mesh_key_rotation_due_at {
                KeyValueRow("Rotation Due", AdminContractHelpers.formatUnixTime(due))
            }
            if let exp = tunnel.mesh_key_expires_at {
                KeyValueRow("Expires", AdminContractHelpers.formatUnixTime(exp))
            }
            if admin.has(.nodes) {
                Button("Announce Next Key") { ui.pendingRekeyPhase = "announce" }
                Button("Commit Next Key") { ui.pendingRekeyPhase = "commit" }
                Button("One-Step Rotate Now", role: .destructive) { ui.pendingRekeyPhase = "rotate" }
            }
        }
    }

    private func hydrateTunnelForm() {
        guard let t = admin.hubConfig?.tunnel else { return }
        if !ui.tunnelLoaded {
            ui.backend = t.backend
            ui.gwBackend = t.gw_backend
            ui.protocols = t.protocols
            ui.certMode = t.cert_mode
            ui.quicPort = "\(t.quic_port)"
            ui.gwQuicPort = "\(t.gw_quic_port)"
            ui.pqKem = t.pq_kem
            ui.pqSig = t.pq_sig
            ui.congestion = t.congestion
            ui.tcpFallback = t.tcp_fallback
            ui.tcpFallbackPort = "\(t.tcp_fallback_port)"
            ui.tcpListenMode = t.tcp_fallback_listen_mode
            ui.tcpSni = t.tcp_fallback_sni
            ui.defenseMode = t.defense_mode
            ui.defenseNotrack = t.defense_notrack
            ui.defenseAllowLan = t.defense_allow_lan
            ui.defenseAllow = t.defense_allow.joined(separator: ", ")
            ui.defenseBanTtlS = "\(t.defense_ban_ttl_s)"
            ui.defenseBanThreshold = "\(t.defense_ban_threshold)"
            ui.defenseFloodSources = "\(t.defense_flood_sources)"
            ui.tunnelLoaded = true
        }
    }
}

// MARK: - Reusable Member Editor Sheet (shared by Hub, Members, and Graph)

@MainActor
private final class MemberEditorFormState: ObservableObject {
    @Published var roles: Set<String> = []
    @Published var tagsText = ""
    @Published var staticEndpointsText = ""
    @Published var spokeEndpoint = ""
    @Published var allowExitsText = ""
    @Published var force = false
    @Published var busy = false
}

struct AdminMemberEditorSheet: View {
    let member: AdminHubMemberConfig
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var form = MemberEditorFormState()
    @Environment(\.dismiss) private var dismiss

    private let allRoles = ["coordinator", "relay", "gateway", "witness", "exit", "edge"]

    var body: some View {
        NavigationStack {
            Form {
                Section("Member") {
                    KeyValueRow("Name", member.name)
                    KeyValueRow("Node ID", "#\(member.node_id)", mono: true)
                    KeyValueRow("Mesh IPv4", member.app4 ?? "-", mono: true)
                }

                Section("Roles") {
                    ForEach(allRoles, id: \.self) { role in
                        Toggle(role.capitalized, isOn: Binding(
                            get: { form.roles.contains(role) },
                            set: { on in
                                if on { form.roles.insert(role) } else { form.roles.remove(role) }
                            }
                        ))
                    }
                }

                Section("Tags & Endpoints") {
                    TextField("Tags (comma separated)", text: $form.tagsText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Static endpoints (CSV host:port)", text: $form.staticEndpointsText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Spoke gateway endpoint (host:port)", text: $form.spokeEndpoint)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Allowed exits (CSV)", text: $form.allowExitsText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Toggle("Force role change (bypass safety checks)", isOn: $form.force)
                }

                Section {
                    Button {
                        Task {
                            form.busy = true
                            let nextRoles = allRoles.filter { form.roles.contains($0) }
                            let roleDiff = AdminContractHelpers.computeDiff(previous: member.roles, next: nextRoles)
                            let nextTags = AdminContractHelpers.parseCSV(form.tagsText)
                            let tagDiff = AdminContractHelpers.computeDiff(previous: member.tags, next: nextTags)
                            let staticEps = AdminContractHelpers.parseCSV(form.staticEndpointsText)
                            let allowExits = AdminContractHelpers.parseCSV(form.allowExitsText)
                            let spEp = form.spokeEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)

                            await admin.updateMember(
                                name: member.name,
                                addRoles: roleDiff.added,
                                rmRoles: roleDiff.removed,
                                addTags: tagDiff.added,
                                rmTags: tagDiff.removed,
                                staticEndpoints: staticEps,
                                spokeEndpoint: spEp,
                                allowExits: allowExits,
                                force: form.force
                            )
                            form.busy = false
                            dismiss()
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if form.busy { ProgressView() } else { Text("Sign & Save Member") }
                            Spacer()
                        }
                    }
                    .disabled(form.busy)
                }
            }
            .navigationTitle("Edit \(member.name)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .onAppear {
                form.roles = Set(member.roles)
                form.tagsText = member.tags.joined(separator: ", ")
                form.staticEndpointsText = member.static_endpoints.joined(separator: ", ")
                form.spokeEndpoint = member.spoke_endpoint ?? ""
                form.allowExitsText = member.allowed_exits.joined(separator: ", ")
            }
        }
    }
}
