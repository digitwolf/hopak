import HopakShared
import SwiftUI

@MainActor
private final class AdminGraphUIState: ObservableObject {
    @Published var selectedNodeKey: String?
    @Published var livePolling = true
    @Published var showDetails = true
    @Published var pendingRevokeTarget: String?
    @Published var pendingRevokeIsDevice = false
    @Published var editingMember: AdminHubMemberConfig?
    @Published var showAddDevice = false
    @Published var showInviteMember = false
}

/// Live 3-layer mesh topology graph backed by `GET /api/v1/admin/graph` (`hopak_admin::graph`).
struct AdminGraphView: View {
    @EnvironmentObject private var admin: AdminModel
    @StateObject private var ui = AdminGraphUIState()

    private var nodes: [AdminGraphNode] { admin.graph.nodes }

    private var selectedNode: AdminGraphNode? {
        if let key = ui.selectedNodeKey, let found = nodes.first(where: { $0.key == key }) {
            return found
        }
        return nodes.first
    }

    var body: some View {
        ScrollView {
            VStack(spacing: Theme.cardSpacing) {
                controlsBar
                if nodes.isEmpty {
                    Card(title: "Topology Unavailable") {
                        Text("No mesh topology nodes were returned by the hub. Pull to refresh or check your read permission.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    topologyCanvasCard
                    if let node = selectedNode {
                        selectedNodeCard(node)
                    }
                }
            }
            .padding(Theme.pagePadding)
            .frame(maxWidth: Theme.maxContentWidth)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Network Graph")
        .refreshable { await admin.refreshGraph() }
        .task(id: ui.livePolling) {
            await admin.refreshGraph()
            while ui.livePolling && !Task.isCancelled {
                try? await Task.sleep(for: .seconds(3))
                if !Task.isCancelled && ui.livePolling {
                    await admin.refreshGraph()
                }
            }
        }
        .sheet(item: $ui.editingMember) { member in
            AdminMemberEditorSheet(member: member).environmentObject(admin)
        }
        .navigationDestination(isPresented: $ui.showAddDevice) {
            AdminDevicesView().environmentObject(admin)
        }
        .navigationDestination(isPresented: $ui.showInviteMember) {
            AdminMembersView().environmentObject(admin)
        }
        .confirmationDialog(
            "Revoke \(ui.pendingRevokeTarget ?? "")?",
            isPresented: Binding(
                get: { ui.pendingRevokeTarget != nil },
                set: { if !$0 { ui.pendingRevokeTarget = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = ui.pendingRevokeTarget {
                Button("Revoke \(target)", role: .destructive) {
                    let isDevice = ui.pendingRevokeIsDevice
                    ui.pendingRevokeTarget = nil
                    Task {
                        if isDevice {
                            await admin.removeDevice(name: target)
                        } else {
                            await admin.revokeEntity(name: target)
                        }
                        await admin.refreshGraph()
                    }
                }
            }
            Button("Cancel", role: .cancel) { ui.pendingRevokeTarget = nil }
        }
    }

    private var controlsBar: some View {
        Card {
            HStack(spacing: 12) {
                Toggle("Live (3s)", isOn: $ui.livePolling)
                    .toggleStyle(.switch)
                    .labelsHidden()
                VStack(alignment: .leading, spacing: 2) {
                    Text(ui.livePolling ? "Live Polling (3s)" : "Polling Paused")
                        .font(.subheadline.weight(.semibold))
                    Text("\(nodes.count) nodes across 3 layers")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    ui.showDetails.toggle()
                } label: {
                    Image(systemName: ui.showDetails ? "rectangle.compress.vertical" : "rectangle.expand.vertical")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .accessibilityLabel("Toggle node details")

                Button {
                    Task { await admin.refreshGraph() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .accessibilityLabel("Refresh graph")
            }

            HStack(spacing: 12) {
                legendDot("Fresh", color: .green)
                legendDot("Stale", color: .orange)
                legendDot("Down", color: .red)
                legendDot("Roster", color: .gray)
            }
            .font(.caption2)
            .foregroundStyle(.secondary)
        }
    }

    private func legendDot(_ title: String, color: Color) -> some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(title)
        }
    }

    private var topologyCanvasCard: some View {
        let layer0 = nodes.filter { $0.layer == 0 }
        let layer1 = nodes.filter { $0.layer == 1 }
        let layer2 = nodes.filter { $0.layer == 2 }
        let maxCols = max(1, max(layer0.count, max(layer1.count, layer2.count)))
        let nodeWidth: CGFloat = 132
        let nodeHeight: CGFloat = ui.showDetails ? 68 : 48
        let colGap: CGFloat = 16
        let rowGap: CGFloat = 52
        let canvasWidth = max(320, CGFloat(maxCols) * (nodeWidth + colGap) + 24)
        let activeLayers = [layer0, layer1, layer2].filter { !$0.isEmpty }
        let canvasHeight = max(180, CGFloat(activeLayers.count) * (nodeHeight + rowGap) + 20)

        var centers: [Int: CGPoint] = [:]
        for (rowIdx, layerNodes) in activeLayers.enumerated() {
            let totalW = CGFloat(layerNodes.count) * nodeWidth + CGFloat(max(0, layerNodes.count - 1)) * colGap
            let startX = (canvasWidth - totalW) / 2.0 + nodeWidth / 2.0
            let y = 20 + CGFloat(rowIdx) * (nodeHeight + rowGap) + nodeHeight / 2.0
            for (colIdx, node) in layerNodes.enumerated() {
                let x = startX + CGFloat(colIdx) * (nodeWidth + colGap)
                centers[node.index] = CGPoint(x: x, y: y)
            }
        }

        return Card(title: "Mesh Topology") {
            ScrollView(.horizontal, showsIndicators: true) {
                ZStack {
                    Canvas { ctx, _ in
                        for node in nodes {
                            guard let parentIdx = node.parent,
                                  let pPos = centers[parentIdx],
                                  let cPos = centers[node.index] else { continue }
                            var path = Path()
                            path.move(to: pPos)
                            let midY = (pPos.y + cPos.y) / 2.0
                            path.addCurve(
                                to: cPos,
                                control1: CGPoint(x: pPos.x, y: midY),
                                control2: CGPoint(x: cPos.x, y: midY)
                            )
                            let style: StrokeStyle = node.state == "roster"
                                ? StrokeStyle(lineWidth: 1.5, dash: [5, 4])
                                : StrokeStyle(lineWidth: 2.2)
                            ctx.stroke(path, with: .color(stateColor(node.state).opacity(0.75)), style: style)
                        }
                    }

                    ForEach(nodes) { node in
                        if let pos = centers[node.index] {
                            let isSelected = selectedNode?.key == node.key
                            Button {
                                ui.selectedNodeKey = node.key
                            } label: {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 5) {
                                        Circle()
                                            .fill(stateColor(node.state))
                                            .frame(width: 8, height: 8)
                                        Text(node.label)
                                            .font(.caption.weight(.semibold))
                                            .lineLimit(1)
                                            .foregroundStyle(.primary)
                                        Spacer(minLength: 2)
                                        if node.coordinator {
                                            Image(systemName: "crown.fill")
                                                .font(.caption2)
                                                .foregroundStyle(.orange)
                                        }
                                    }
                                    if ui.showDetails {
                                        Text(node.v4 ?? node.kind)
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                        Text(node.caption.text)
                                            .font(.caption2)
                                            .foregroundStyle(toneColor(node.caption.tone))
                                            .lineLimit(1)
                                    }
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 7)
                                .frame(width: nodeWidth, height: nodeHeight, alignment: .leading)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(Color(.tertiarySystemBackground))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .stroke(
                                            isSelected ? Color.wgAccent : stateColor(node.state).opacity(0.45),
                                            lineWidth: isSelected ? 2.2 : 1
                                        )
                                )
                            }
                            .buttonStyle(.plain)
                            .position(pos)
                        }
                    }
                }
                .frame(width: canvasWidth, height: canvasHeight)
            }
        }
    }

    private func selectedNodeCard(_ node: AdminGraphNode) -> some View {
        Card(title: "\(node.label) (\(node.kind))") {
            if !node.summary.isEmpty {
                HStack(spacing: 8) {
                    ForEach(node.summary) { seg in
                        Text(seg.text)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(toneColor(seg.tone).opacity(0.16), in: Capsule())
                            .foregroundStyle(toneColor(seg.tone))
                    }
                }
            }

            if !node.roles.isEmpty {
                KeyValueRow("Roles", node.roles.joined(separator: ", "), mono: true)
            }

            ForEach(node.fields) { field in
                KeyValueRow(field.label, field.value, mono: field.mono)
            }

            let permittedActions = node.actions.filter { admin.has($0.required_permission) }
            if !permittedActions.isEmpty {
                Divider()
                Text("Contextual Actions")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                VStack(spacing: 8) {
                    ForEach(permittedActions) { action in
                        Button(role: action.destructive ? .destructive : nil) {
                            handleNodeAction(action, node: node)
                        } label: {
                            Text(action.label)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
        }
    }

    private func handleNodeAction(_ action: AdminNodeAction, node: AdminGraphNode) {
        let target = action.target ?? node.name ?? node.label
        switch action.kind {
        case "add_device":
            ui.showAddDevice = true
        case "invite_member":
            ui.showInviteMember = true
        case "edit_member":
            if let member = admin.hubConfig?.members.first(where: { $0.name == target }) {
                ui.editingMember = member
            }
        case "renew_device":
            Task {
                await admin.renewDevice(name: target)
                await admin.refreshGraph()
            }
        case "toggle_device_exit":
            let current = admin.snapshot?.spokes.first(where: { $0.name == target })?.exitEnabled ?? false
            Task {
                await admin.toggleDeviceExit(name: target, enabled: !current)
                await admin.refreshGraph()
            }
        case "revoke_device":
            ui.pendingRevokeTarget = target
            ui.pendingRevokeIsDevice = true
        case "revoke_member":
            ui.pendingRevokeTarget = target
            ui.pendingRevokeIsDevice = false
        default:
            break
        }
    }

    private func stateColor(_ state: String) -> Color {
        switch state {
        case "fresh", "ok", "self": .green
        case "stale", "warn": .orange
        case "never", "down", "bad": .red
        default: .gray
        }
    }

    private func toneColor(_ tone: String) -> Color {
        switch tone {
        case "ok": .green
        case "warn": .orange
        case "bad": .red
        case "info": Color.wgAccent
        default: .secondary
        }
    }
}
