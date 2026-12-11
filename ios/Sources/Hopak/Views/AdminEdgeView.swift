import HopakShared
import SwiftUI

@MainActor
private final class EdgeViewUIState: ObservableObject {
    @Published var loaded = false
    @Published var mode = "off"
    @Published var wanIf = ""
    @Published var lanIf = ""
    @Published var lanCidr = "192.168.50.0/24"
    @Published var lanGwIp = "192.168.50.1"
    @Published var lanTopology = "router"
    @Published var ipv6Mode = "drop"
    @Published var upstreamDns = "1.1.1.1, 9.9.9.9"
    @Published var enforceDns = true
    @Published var allowLanToMesh = false

    @Published var selectedExit = "auto"
    @Published var failMode = "closed"
    @Published var failTtl = "15m"

    @Published var extName = ""
    @Published var extConfig = ""

    @Published var dnsDomain = ""
    @Published var bypassTarget = ""
    @Published var busy = false
}

/// Home Edge Shield subview covering edge.json setup, active exit selection, outage failover mode,
/// external WireGuard trunks, Edge DNS filtering, LAN split-tunnel bypass, and threat-IP feeds.
struct AdminEdgeView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var ui = EdgeViewUIState()

    private var canEditStructural: Bool { admin.has(.nodes) }
    private var canEditRuntime: Bool { admin.effectivePermissions.canManageRuntimeEdge }

    var body: some View {
        List {
            if let cfg = admin.hubConfig {
                edgeSetupSection
                activeExitAndFailoverSection(cfg)
                externalTrunksSection(cfg)
                edgeDnsSection
                lanBypassSection(cfg)
                threatFeedsSection(cfg)
            } else {
                Section {
                    Text("Hub configuration not loaded. Pull to refresh.").foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("Home Edge Shield")
        .refreshable {
            await admin.refreshAll()
            hydrate()
        }
        .onAppear { hydrate() }
    }

    private var edgeSetupSection: some View {
        Section("Edge Gateway Setup (edge.json)") {
            Picker("Mode", selection: $ui.mode) {
                Text("off").tag("off")
                Text("enabled").tag("enabled")
            }
            .disabled(!canEditStructural)

            TextField("WAN interface (e.g. eth0)", text: $ui.wanIf)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!canEditStructural)

            TextField("LAN interface (e.g. eth1)", text: $ui.lanIf)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!canEditStructural)

            TextField("LAN CIDR (e.g. 192.168.50.0/24)", text: $ui.lanCidr)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!canEditStructural)

            TextField("LAN Gateway IP", text: $ui.lanGwIp)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!canEditStructural)

            Picker("LAN Topology", selection: $ui.lanTopology) {
                Text("router").tag("router")
                Text("transparent").tag("transparent")
            }
            .disabled(!canEditStructural)

            Picker("IPv6 Mode", selection: $ui.ipv6Mode) {
                Text("drop").tag("drop")
                Text("tunnel").tag("tunnel")
                Text("passthrough").tag("passthrough")
            }
            .disabled(!canEditStructural)

            TextField("Upstream DNS (CSV)", text: $ui.upstreamDns)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(!canEditStructural)

            Toggle("Enforce Edge DNS (Intercept TCP/UDP 53)", isOn: $ui.enforceDns)
                .disabled(!canEditStructural)
            Toggle("Allow LAN Clients to Reach Mesh", isOn: $ui.allowLanToMesh)
                .disabled(!canEditStructural)

            if canEditStructural {
                Button("Save Edge Setup") {
                    Task {
                        ui.busy = true
                        await admin.saveEdgeSetup(
                            mode: ui.mode,
                            wanIf: ui.wanIf.trimmingCharacters(in: .whitespaces),
                            lanIf: ui.lanIf.trimmingCharacters(in: .whitespaces),
                            lanCidr: ui.lanCidr.trimmingCharacters(in: .whitespaces),
                            lanGwIp: ui.lanGwIp.trimmingCharacters(in: .whitespaces),
                            lanTopology: ui.lanTopology,
                            ipv6Mode: ui.ipv6Mode,
                            enforceDns: ui.enforceDns,
                            allowLanToMesh: ui.allowLanToMesh,
                            upstreamDns: AdminContractHelpers.parseCSV(ui.upstreamDns)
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

    private func activeExitAndFailoverSection(_ cfg: AdminHubConfigSnapshot) -> some View {
        let exitTargets: [String] = {
            var targets = ["auto"]
            for m in cfg.members where m.roles.contains("exit") {
                targets.append("hopak:\(m.name)")
            }
            for ext in cfg.edgeSettings.extExits {
                targets.append("ext:\(ext)")
            }
            if !targets.contains(ui.selectedExit) {
                targets.append(ui.selectedExit)
            }
            return targets
        }()

        return Section("Active Encrypted Exit & Failover") {
            KeyValueRow("Current Active Exit", cfg.activeExit ?? "auto", mono: true)
            Picker("Exit Target", selection: $ui.selectedExit) {
                ForEach(exitTargets, id: \.self) { t in
                    Text(t).tag(t)
                }
            }
            .disabled(!canEditRuntime)

            if canEditRuntime {
                Button("Apply Active Exit") {
                    Task {
                        ui.busy = true
                        await admin.selectEdgeExit(target: ui.selectedExit)
                        ui.busy = false
                    }
                }
                .disabled(ui.busy)
            }

            Picker("Outage Failover Mode", selection: $ui.failMode) {
                Text("closed (fail-closed kill switch)").tag("closed")
                Text("open (direct WAN)").tag("open")
                Text("emergency_open (timed bypass)").tag("emergency_open")
            }
            .disabled(!canEditRuntime)

            if ui.failMode == "emergency_open" {
                TextField("Emergency TTL (e.g. 15m, 1h)", text: $ui.failTtl)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(!canEditRuntime)
            }

            if canEditRuntime {
                Button("Set Failover Mode") {
                    Task {
                        ui.busy = true
                        let ttl = ui.failMode == "emergency_open" ? ui.failTtl.trimmingCharacters(in: .whitespaces) : nil
                        await admin.setEdgeFailMode(mode: ui.failMode, ttl: ttl)
                        ui.busy = false
                    }
                }
                .disabled(ui.busy)
            }
        }
    }

    private func externalTrunksSection(_ cfg: AdminHubConfigSnapshot) -> some View {
        Section("External WireGuard Trunks") {
            if cfg.edgeSettings.extExits.isEmpty {
                Text("No external WireGuard exit trunks configured.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(cfg.edgeSettings.extExits, id: \.self) { name in
                    HStack {
                        Text(name).font(.system(.subheadline, design: .monospaced))
                        Spacer()
                        if canEditStructural {
                            Button("Remove", role: .destructive) {
                                Task { await admin.removeEdgeExtTrunk(name: name) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
            }

            if canEditStructural {
                TextField("Trunk profile name (e.g. mullvad-us)", text: $ui.extName)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextEditor(text: $ui.extConfig)
                    .font(.system(.caption2, design: .monospaced))
                    .frame(minHeight: 90)
                Button("Add External WireGuard Trunk") {
                    Task {
                        ui.busy = true
                        await admin.addEdgeExtTrunk(
                            name: ui.extName.trimmingCharacters(in: .whitespaces),
                            config: ui.extConfig
                        )
                        ui.extName = ""
                        ui.extConfig = ""
                        ui.busy = false
                    }
                }
                .disabled(ui.extName.trimmingCharacters(in: .whitespaces).isEmpty || ui.extConfig.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || ui.busy)
            }
        }
    }

    private var edgeDnsSection: some View {
        Section("Edge DNS Filtering") {
            if canEditRuntime {
                HStack(spacing: 10) {
                    Button("Pause 10m") {
                        Task { await admin.runEdgeDns(action: "pause", ttl: "10m") }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Resume Filtering") {
                        Task { await admin.runEdgeDns(action: "resume") }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                TextField("Domain (e.g. example.com)", text: $ui.dnsDomain)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()

                let domain = ui.dnsDomain.trimmingCharacters(in: .whitespacesAndNewlines)
                HStack(spacing: 8) {
                    Button("Allow") {
                        Task {
                            await admin.runEdgeDns(action: "allow", domain: domain)
                            ui.dnsDomain = ""
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(domain.isEmpty)

                    Button("Block", role: .destructive) {
                        Task {
                            await admin.runEdgeDns(action: "block", domain: domain)
                            ui.dnsDomain = ""
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(domain.isEmpty)

                    Button("Unallow") {
                        Task {
                            await admin.runEdgeDns(action: "unallow", domain: domain)
                            ui.dnsDomain = ""
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(domain.isEmpty)

                    Button("Unblock") {
                        Task {
                            await admin.runEdgeDns(action: "unblock", domain: domain)
                            ui.dnsDomain = ""
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(domain.isEmpty)
                }
            } else {
                Text("Requires `nodes` or `defense` permission to modify Edge DNS.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func lanBypassSection(_ cfg: AdminHubConfigSnapshot) -> some View {
        Section("LAN Split-Tunnel Exit Bypass") {
            if cfg.edgeSettings.bypassTargets.isEmpty {
                Text("No LAN bypass targets configured.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(cfg.edgeSettings.bypassTargets, id: \.self) { target in
                    HStack {
                        Text(target).font(.system(.subheadline, design: .monospaced))
                        Spacer()
                        if canEditRuntime {
                            Button("Remove", role: .destructive) {
                                Task { await admin.runEdgeBypass(action: "rm", target: target) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
            }

            if canEditRuntime {
                TextField("LAN IP, CIDR, or MAC", text: $ui.bypassTarget)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Add Bypass Target") {
                    Task {
                        let t = ui.bypassTarget.trimmingCharacters(in: .whitespacesAndNewlines)
                        await admin.runEdgeBypass(action: "add", target: t)
                        ui.bypassTarget = ""
                    }
                }
                .disabled(ui.bypassTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
    }

    private func threatFeedsSection(_ cfg: AdminHubConfigSnapshot) -> some View {
        Section("Curated Threat-IP CIDR Feeds") {
            if canEditRuntime {
                HStack(spacing: 8) {
                    Button("Enable Tier-1") {
                        Task { await admin.runEdgeFeeds(action: "enable_tier1") }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Update") {
                        Task { await admin.runEdgeFeeds(action: "update") }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Reload") {
                        Task { await admin.runEdgeFeeds(action: "reload") }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            if cfg.feedPresets.isEmpty {
                Text("No threat-IP feed presets reported by hub.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(cfg.feedPresets) { preset in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(preset.name).font(.subheadline.weight(.medium))
                            Text("\(preset.tier) · \(preset.entries) entries")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if canEditRuntime {
                            Button(preset.enabled ? "Disable" : "Enable") {
                                Task {
                                    await admin.runEdgeFeeds(
                                        action: preset.enabled ? "disable" : "enable",
                                        preset: preset.id
                                    )
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        } else {
                            Text(preset.enabled ? "On" : "Off")
                                .font(.caption)
                                .foregroundStyle(preset.enabled ? .green : .secondary)
                        }
                    }
                }
            }
        }
    }

    private func hydrate() {
        guard let cfg = admin.hubConfig, !ui.loaded else { return }
        let e = cfg.edgeSettings
        ui.mode = e.mode
        ui.wanIf = e.wanIf
        ui.lanIf = e.lanIf
        ui.lanCidr = e.lanCidr
        ui.lanGwIp = e.lanGwIp
        ui.lanTopology = e.lanTopology
        ui.ipv6Mode = e.ipv6Mode
        ui.upstreamDns = e.upstreamDns.joined(separator: ", ")
        ui.enforceDns = e.enforceDns
        ui.allowLanToMesh = e.allowLanToMesh
        ui.selectedExit = cfg.activeExit ?? "auto"
        ui.failMode = e.failMode
        ui.loaded = true
    }
}
