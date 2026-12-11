package org.hopak.app.ui.admin

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.hopak.app.model.AdminController
import org.hopak.app.model.AdminGraphNode
import org.hopak.app.model.AdminHubMemberConfig
import org.hopak.app.model.AdminNodeAction
import org.hopak.app.model.AdminSection
import org.hopak.app.model.AdminUiState
import org.hopak.app.ui.KeyValueRow
import org.hopak.app.ui.SectionCard
import org.hopak.app.ui.TagBadge
import org.hopak.app.ui.theme.HopakColors

// MARK: - Section 1: Overview

@Composable
fun AdminOverviewSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    val snap = admin.snapshot
    val clipboard = LocalClipboardManager.current

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        if (snap?.enrolment != null) {
            val enrol = snap.enrolment
            SectionCard(
                title = "Hub Enrolment Pending",
                trailingBadge = { TagBadge(enrol.state, HopakColors.CautionFill) },
            ) {
                enrol.fingerprint?.takeIf { it.isNotBlank() }?.let { fp ->
                    Text(
                        text = "Confirm this 26-character out-of-band fingerprint on the primary hub:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = fp,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    OutlinedButton(onClick = { clipboard.setText(AnnotatedString(fp)) }) {
                        Text("Copy Fingerprint")
                    }
                }
                enrol.lastError?.takeIf { it.isNotBlank() }?.let { err ->
                    Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        } else if (snap != null && !snap.initialised) {
            SectionCard(
                title = "Hub Not Initialised",
                subtitle = "Initialize a new mesh or join an existing hub in Hub & Connections.",
            ) {
                Button(onClick = { ctrl.selectSection(AdminSection.HUB) }) {
                    Text("Open Hub & Connections")
                }
            }
        }

        SectionCard(
            title = "Mesh Overview",
            subtitle = snap?.let { "Hub ${it.hubName} (${it.hubApp4}) · Roster #${it.rosterSerial}" }
                ?: "Tap Refresh to load hub telemetry",
            trailingBadge = {
                OutlinedButton(onClick = ctrl::refreshAll, enabled = !admin.isLoading) {
                    Text(if (admin.isLoading) "Syncing…" else "Refresh")
                }
            },
        ) {
            if (snap != null) {
                KeyValueRow("Hub Name", snap.hubName)
                KeyValueRow("Mesh IPv4", snap.hubApp4, mono = true)
                KeyValueRow("Roster Serial", "#${snap.rosterSerial}", mono = true)
                KeyValueRow("Coordinator", if (snap.coordinatorConnected) "Connected" else "Disconnected")
                KeyValueRow("Mesh Peers", "${snap.peers.size}")
                KeyValueRow("Phones & Laptops", "${snap.spokes.size}")
                KeyValueRow("Pending Enrolments", "${admin.pendingInvites.size}")
                admin.defense?.let { def ->
                    KeyValueRow("UDP Flood Shield", "${def.mode} · ${def.activeBans} bans · ${def.totalDrops} drops")
                }
                admin.doctor?.let { doc ->
                    KeyValueRow("Host Doctor", "${doc.pass} pass · ${doc.warn} warn · ${doc.fail} fail")
                }
                admin.updateStatus?.let { upd ->
                    KeyValueRow(
                        label = "Version",
                        value = upd.currentVersion,
                        mono = true,
                        secondary = if (upd.updateAvailable) "Update ${upd.latestVersion.orEmpty()} available" else "Up to date",
                    )
                }
            } else {
                Text(
                    text = "No hub snapshot fetched yet. Ensure the VPN is connected on Status and tap Refresh.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        if (snap != null && snap.peers.isNotEmpty()) {
            SectionCard(title = "Peer Hubs (${snap.peers.size})") {
                snap.peers.forEach { peer ->
                    KeyValueRow(
                        label = peer.name,
                        value = peer.app4,
                        mono = true,
                        secondary = "${peer.endpoint}${if (peer.roles.isNotEmpty()) " · ${peer.roles.joinToString(", ")}" else ""}",
                    )
                }
            }
        }
    }
}

// MARK: - Section 2: Network Graph

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminGraphSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    val nodes = admin.graph.nodes
    var livePolling by remember { mutableStateOf(true) }
    var selectedKey by remember { mutableStateOf<String?>(null) }
    var editingMember by remember { mutableStateOf<AdminHubMemberConfig?>(null) }
    var pendingRevoke by remember { mutableStateOf<Pair<String, Boolean>?>(null) }

    LaunchedEffect(livePolling) {
        ctrl.refreshGraphOnly()
        while (livePolling) {
            delay(3_000L)
            ctrl.refreshGraphOnly()
        }
    }

    val selectedNode = remember(nodes, selectedKey) {
        nodes.firstOrNull { it.key == selectedKey } ?: nodes.firstOrNull()
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        SectionCard(
            title = "Live Mesh Topology",
            subtitle = "${nodes.size} nodes across 3 layers",
            trailingBadge = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Live 3s", style = MaterialTheme.typography.labelSmall)
                    Switch(checked = livePolling, onCheckedChange = { livePolling = it })
                }
            },
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                LegendChip("Fresh", HopakColors.PositiveFill)
                LegendChip("Stale", HopakColors.CautionFill)
                LegendChip("Down", HopakColors.DangerFill)
                LegendChip("Roster", Color.Gray)
            }

            if (nodes.isEmpty()) {
                Text(
                    text = "No topology nodes returned by the hub.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                GraphLayeredCanvas(
                    nodes = nodes,
                    selectedKey = selectedNode?.key,
                    onSelect = { selectedKey = it },
                )
            }
        }

        if (selectedNode != null) {
            SectionCard(
                title = "${selectedNode.label} (${selectedNode.kind})",
                subtitle = selectedNode.v4 ?: selectedNode.caption.text,
            ) {
                if (selectedNode.summary.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        selectedNode.summary.forEach { seg ->
                            TagBadge(text = seg.text, containerColor = toneColor(seg.tone))
                        }
                    }
                }
                if (selectedNode.roles.isNotEmpty()) {
                    KeyValueRow("Roles", selectedNode.roles.joinToString(", "), mono = true)
                }
                selectedNode.fields.forEach { field ->
                    KeyValueRow(field.label, field.value, mono = field.mono)
                }

                val allowedActions = selectedNode.actions.filter { admin.has(it.requiredPermission) }
                if (allowedActions.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        allowedActions.forEach { action ->
                            val onClick = {
                                handleGraphAction(
                                    action = action,
                                    node = selectedNode,
                                    admin = admin,
                                    ctrl = ctrl,
                                    onEditMember = { editingMember = it },
                                    onConfirmRevoke = { target, isDev -> pendingRevoke = target to isDev },
                                )
                            }
                            if (action.destructive) {
                                OutlinedButton(
                                    onClick = onClick,
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = HopakColors.DangerFill),
                                ) { Text(action.label) }
                            } else {
                                OutlinedButton(onClick = onClick) { Text(action.label) }
                            }
                        }
                    }
                }
            }
        }
    }

    editingMember?.let { member ->
        AdminMemberEditorDialog(
            member = member,
            onDismiss = { editingMember = null },
            onSave = { addR, rmR, addT, rmT, eps, spEp, exits, force ->
                editingMember = null
                ctrl.updateMember(member.name, addR, rmR, addT, rmT, eps, spEp, exits, force)
            },
        )
    }

    pendingRevoke?.let { (target, isDevice) ->
        AlertDialog(
            onDismissRequest = { pendingRevoke = null },
            title = { Text("Revoke $target?") },
            text = { Text("This signs a new roster removing $target immediately.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = {
                        pendingRevoke = null
                        if (isDevice) ctrl.removeDevice(target) else ctrl.revokeEntity(target)
                    },
                ) { Text("Revoke") }
            },
            dismissButton = {
                TextButton(onClick = { pendingRevoke = null }) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun GraphLayeredCanvas(
    nodes: List<AdminGraphNode>,
    selectedKey: String?,
    onSelect: (String) -> Unit,
) {
    val layers = listOf(0, 1, 2).map { l -> nodes.filter { it.layer == l } }.filter { it.isNotEmpty() }
    val nodeW = 136.dp
    val nodeH = 66.dp
    val colGap = 14.dp
    val rowGap = 44.dp
    val maxCols = layers.maxOfOrNull { it.size }?.coerceAtLeast(1) ?: 1
    val canvasW = (nodeW * maxCols + colGap * (maxCols - 1).coerceAtLeast(0) + 24.dp).coerceAtLeast(310.dp)
    val canvasH = (nodeH * layers.size + rowGap * (layers.size - 1).coerceAtLeast(0) + 24.dp).coerceAtLeast(160.dp)

    // Compute dp top-left positions for each node index
    val positions = remember(nodes) {
        val map = mutableMapOf<Int, Pair<Float, Float>>()
        layers.forEachIndexed { rowIdx, rowNodes ->
            val totalW = rowNodes.size * 136f + (rowNodes.size - 1).coerceAtLeast(0) * 14f
            val canvasWf = canvasW.value
            val startX = (canvasWf - totalW) / 2f
            val topY = 12f + rowIdx * (66f + 44f)
            rowNodes.forEachIndexed { colIdx, node ->
                map[node.index] = (startX + colIdx * (136f + 14f)) to topY
            }
        }
        map
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
    ) {
        Box(modifier = Modifier.width(canvasW).height(canvasH)) {
            Canvas(modifier = Modifier.width(canvasW).height(canvasH)) {
                nodes.forEach { node ->
                    val pIdx = node.parent ?: return@forEach
                    val pTopLeft = positions[pIdx] ?: return@forEach
                    val cTopLeft = positions[node.index] ?: return@forEach
                    val pCenter = Offset(
                        (pTopLeft.first + 68f).dp.toPx(),
                        (pTopLeft.second + 33f).dp.toPx(),
                    )
                    val cCenter = Offset(
                        (cTopLeft.first + 68f).dp.toPx(),
                        (cTopLeft.second + 33f).dp.toPx(),
                    )
                    val midY = (pCenter.y + cCenter.y) / 2f
                    val path = Path().apply {
                        moveTo(pCenter.x, pCenter.y)
                        cubicTo(pCenter.x, midY, cCenter.x, midY, cCenter.x, cCenter.y)
                    }
                    val stroke = if (node.state == "roster") {
                        Stroke(width = 3f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f)))
                    } else {
                        Stroke(width = 4f)
                    }
                    drawPath(path, color = stateColor(node.state).copy(alpha = 0.72f), style = stroke)
                }
            }

            nodes.forEach { node ->
                val pos = positions[node.index] ?: return@forEach
                val isSelected = node.key == selectedKey
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    border = BorderStroke(
                        width = if (isSelected) 2.dp else 1.dp,
                        color = if (isSelected) HopakColors.AccentProminentFill else stateColor(node.state).copy(alpha = 0.5f),
                    ),
                    modifier = Modifier
                        .offset(x = pos.first.dp, y = pos.second.dp)
                        .width(nodeW)
                        .height(nodeH)
                        .clickable { onSelect(node.key) },
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(stateColor(node.state)),
                            )
                            Text(
                                text = node.label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Text(
                            text = node.v4 ?: node.kind,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                        Text(
                            text = node.caption.text,
                            style = MaterialTheme.typography.labelSmall,
                            color = toneColor(node.caption.tone),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}

private fun handleGraphAction(
    action: AdminNodeAction,
    node: AdminGraphNode,
    admin: AdminUiState,
    ctrl: AdminController,
    onEditMember: (AdminHubMemberConfig) -> Unit,
    onConfirmRevoke: (String, Boolean) -> Unit,
) {
    val target = action.target ?: node.name ?: node.label
    when (action.kind) {
        "add_device" -> ctrl.selectSection(AdminSection.DEVICES)
        "invite_member" -> ctrl.selectSection(AdminSection.MEMBERS)
        "edit_member" -> {
            val member = admin.hubConfig?.members?.firstOrNull { it.name == target }
            if (member != null) onEditMember(member)
        }
        "renew_device" -> ctrl.renewDevice(target)
        "toggle_device_exit" -> {
            val current = admin.snapshot?.spokes?.firstOrNull { it.name == target }?.exitEnabled ?: false
            ctrl.toggleDeviceExit(target, !current)
        }
        "revoke_device" -> onConfirmRevoke(target, true)
        "revoke_member" -> onConfirmRevoke(target, false)
    }
}

@Composable
private fun LegendChip(label: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Box(modifier = Modifier.size(8.dp).clip(CircleShape).background(color))
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private fun stateColor(state: String): Color = when (state) {
    "fresh", "ok", "self" -> HopakColors.PositiveFill
    "stale", "warn" -> HopakColors.CautionFill
    "never", "down", "bad" -> HopakColors.DangerFill
    else -> Color.Gray
}

private fun toneColor(tone: String): Color = when (tone) {
    "ok" -> HopakColors.PositiveFill
    "warn" -> HopakColors.CautionFill
    "bad" -> HopakColors.DangerFill
    "info" -> HopakColors.AccentProminentFill
    else -> Color.Gray
}
