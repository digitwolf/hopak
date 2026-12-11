package org.hopak.app.ui.admin

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.hopak.app.model.AdminBridge
import org.hopak.app.model.AdminController
import org.hopak.app.model.AdminHubMemberConfig
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.AdminUiState
import org.hopak.app.ui.SectionCard
import org.hopak.app.ui.TagBadge
import org.hopak.app.ui.theme.HopakColors

// MARK: - Section 4: Phones & Laptops (QR Devices / Spokes)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminDevicesSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    var name by remember { mutableStateOf("") }
    var tags by remember { mutableStateOf("") }
    var days by remember { mutableStateOf("180") }
    var gateway by remember { mutableStateOf("") }
    var lanEndpoint by remember { mutableStateOf("") }
    var exitEnabled by remember { mutableStateOf(false) }
    var dns by remember { mutableStateOf("1.1.1.1, 9.9.9.9") }

    var renewTarget by remember { mutableStateOf<String?>(null) }
    var renewDays by remember { mutableStateOf("180") }
    var pendingRevoke by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        if (admin.has(AdminPermission.DEVICES)) {
            SectionCard(title = "Add WireGuard / Mobile Spoke") {
                OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Device name (e.g. pixel-9)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = tags, onValueChange = { tags = it }, label = { Text("Tags (CSV)") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = days, onValueChange = { days = it }, label = { Text("Days") }, singleLine = true, modifier = Modifier.weight(0.55f))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = gateway, onValueChange = { gateway = it }, label = { Text("Gateway hub (opt)") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = lanEndpoint, onValueChange = { lanEndpoint = it }, label = { Text("LAN endpoint (opt)") }, singleLine = true, modifier = Modifier.weight(1f))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = exitEnabled, onCheckedChange = { exitEnabled = it })
                    Text("Allow IPv4/IPv6 Internet Exit")
                }
                if (exitEnabled) {
                    OutlinedTextField(value = dns, onValueChange = { dns = it }, label = { Text("Exit DNS (CSV)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                }
                Button(
                    enabled = name.isNotBlank() && !admin.isLoading,
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.AccentProminentFill, contentColor = Color.White),
                    onClick = {
                        val n = name.trim()
                        name = ""
                        ctrl.addDevice(
                            name = n,
                            tags = AdminBridge.parseCsv(tags),
                            days = days.toIntOrNull() ?: 180,
                            exit = exitEnabled,
                            dns = if (exitEnabled) AdminBridge.parseCsv(dns) else emptyList(),
                            lanEndpoint = lanEndpoint.trim().takeIf { it.isNotEmpty() },
                            gateway = gateway.trim().takeIf { it.isNotEmpty() },
                        )
                    },
                ) { Text("Add Device & Generate QR") }
            }
        }

        val spokes = admin.snapshot?.spokes.orEmpty()
        SectionCard(title = "Configured Devices (${spokes.size})") {
            if (spokes.isEmpty()) {
                Text("No spoke devices configured.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                spokes.forEach { spoke ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(spoke.name, fontWeight = FontWeight.SemiBold)
                            Text(spoke.app4, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text("GW: ${spoke.gateway}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            spoke.daysLeft?.let { d ->
                                Text("${d}d left", style = MaterialTheme.typography.bodySmall, color = if (d < 14L) HopakColors.CautionFill else MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            if (spoke.exitEnabled) {
                                TagBadge("Exit ON", HopakColors.PositiveFill)
                            }
                        }
                        if (admin.has(AdminPermission.DEVICES)) {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = { renewDays = "180"; renewTarget = spoke.name }) { Text("Renew") }
                                OutlinedButton(onClick = { ctrl.toggleDeviceExit(spoke.name, !spoke.exitEnabled) }) {
                                    Text(if (spoke.exitEnabled) "Disable Exit" else "Enable Exit")
                                }
                                OutlinedButton(
                                    onClick = { pendingRevoke = spoke.name },
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = HopakColors.DangerFill),
                                ) { Text("Revoke") }
                            }
                        }
                    }
                }
            }
        }
    }

    renewTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { renewTarget = null },
            title = { Text("Renew Device: $target") },
            text = {
                OutlinedTextField(
                    value = renewDays,
                    onValueChange = { renewDays = it },
                    label = { Text("Days to extend") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(onClick = {
                    val d = renewDays.toIntOrNull() ?: 180
                    renewTarget = null
                    ctrl.renewDevice(target, d)
                }) { Text("Sign & Renew") }
            },
            dismissButton = { TextButton(onClick = { renewTarget = null }) { Text("Cancel") } },
        )
    }

    pendingRevoke?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingRevoke = null },
            title = { Text("Revoke device $target?") },
            text = { Text("Signs a new roster removing the device's WireGuard and QUIC access immediately.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = {
                        pendingRevoke = null
                        ctrl.removeDevice(target)
                    },
                ) { Text("Revoke") }
            },
            dismissButton = { TextButton(onClick = { pendingRevoke = null }) { Text("Cancel") } },
        )
    }
}

// MARK: - Section 5: Linux Servers (Members & Invites)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminMembersSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    val inviteRoles = listOf("relay", "gateway", "witness", "exit", "edge")
    var name by remember { mutableStateOf("") }
    var tags by remember { mutableStateOf("") }
    var expires by remember { mutableStateOf("15m") }
    var selectedRoles by remember { mutableStateOf<Set<String>>(emptySet()) }
    val confirmInputs = remember { mutableStateMapOf<String, String>() }
    var editingMember by remember { mutableStateOf<AdminHubMemberConfig?>(null) }
    var pendingRevoke by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        if (admin.has(AdminPermission.INVITES)) {
            SectionCard(title = "Invite Linux Mesh Server") {
                OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Server name (e.g. vps-eu-1)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = tags, onValueChange = { tags = it }, label = { Text("Tags (CSV)") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = expires, onValueChange = { expires = it }, label = { Text("Expires") }, singleLine = true, modifier = Modifier.weight(0.55f))
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    inviteRoles.forEach { role ->
                        FilterChip(
                            selected = selectedRoles.contains(role),
                            onClick = { selectedRoles = if (selectedRoles.contains(role)) selectedRoles - role else selectedRoles + role },
                            label = { Text(role) },
                        )
                    }
                }
                Button(
                    enabled = name.isNotBlank() && !admin.isLoading,
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.AccentProminentFill, contentColor = Color.White),
                    onClick = {
                        val n = name.trim()
                        name = ""
                        ctrl.createInvite(
                            name = n,
                            tags = AdminBridge.parseCsv(tags),
                            roles = inviteRoles.filter { selectedRoles.contains(it) },
                            expires = expires.trim().ifBlank { "15m" },
                        )
                    },
                ) { Text("Create Join Invite Token") }
            }
        }

        if (admin.pendingInvites.isNotEmpty()) {
            SectionCard(title = "Pending Enrolments (${admin.pendingInvites.size})") {
                admin.pendingInvites.forEach { red ->
                    val entered = confirmInputs[red.id].orEmpty()
                    val matched = AdminBridge.matchesFingerprint(entered, red.fingerprint)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(red.name, fontWeight = FontWeight.SemiBold)
                            if (red.lapsed) TagBadge("Lapsed", HopakColors.DangerFill)
                        }
                        Text(
                            text = "Verify the fingerprint shown on the enrolling host out-of-band before confirming.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (admin.has(AdminPermission.INVITES)) {
                            OutlinedTextField(
                                value = entered,
                                onValueChange = { confirmInputs[red.id] = it },
                                label = { Text("Last 2 groups or full fingerprint") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(
                                enabled = matched && !admin.isLoading,
                                onClick = {
                                    confirmInputs.remove(red.id)
                                    ctrl.confirmInvite(red.name, red.fingerprint)
                                },
                            ) { Text("Confirm Fingerprint") }
                        }
                    }
                }
            }
        }

        val openInvites = admin.snapshot?.invites.orEmpty()
        if (openInvites.isNotEmpty()) {
            SectionCard(title = "Open Invites (${openInvites.size})") {
                openInvites.forEach { inv ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(inv.name, fontWeight = FontWeight.Medium)
                            inv.notAfter?.let {
                                Text("Expires ${AdminBridge.formatUnixTime(it)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        if (admin.has(AdminPermission.NODES) || admin.has(AdminPermission.INVITES)) {
                            OutlinedButton(
                                onClick = { pendingRevoke = inv.name },
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = HopakColors.DangerFill),
                            ) { Text("Withdraw") }
                        }
                    }
                }
            }
        }

        val snap = admin.snapshot
        SectionCard(title = "Mesh Members") {
            if (snap == null) {
                Text("No mesh snapshot loaded.", style = MaterialTheme.typography.bodySmall)
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(snap.hubName, fontWeight = FontWeight.SemiBold)
                            TagBadge("Hub", HopakColors.AccentProminentFill)
                        }
                        Text(snap.hubApp4, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    if (admin.has(AdminPermission.NODES)) {
                        val selfMember = admin.hubConfig?.members?.firstOrNull { it.isSelf || it.name == snap.hubName }
                        if (selfMember != null) {
                            OutlinedButton(onClick = { editingMember = selfMember }) { Text("Edit") }
                        }
                    }
                }

                snap.peers.forEach { peer ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(peer.name, fontWeight = FontWeight.SemiBold)
                            Text(peer.app4, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                        Text(
                            "${peer.endpoint}${if (peer.roles.isNotEmpty()) " · ${peer.roles.joinToString(", ")}" else ""}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (admin.has(AdminPermission.NODES)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                val full = admin.hubConfig?.members?.firstOrNull { it.name == peer.name }
                                if (full != null) {
                                    OutlinedButton(onClick = { editingMember = full }) { Text("Edit") }
                                }
                                OutlinedButton(
                                    onClick = { pendingRevoke = peer.name },
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = HopakColors.DangerFill),
                                ) { Text("Revoke") }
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

    pendingRevoke?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingRevoke = null },
            title = { Text("Revoke $target?") },
            text = { Text("Permanently invalidates this member or open invite in the signed roster.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = {
                        pendingRevoke = null
                        ctrl.revokeEntity(target)
                    },
                ) { Text("Revoke") }
            },
            dismissButton = { TextButton(onClick = { pendingRevoke = null }) { Text("Cancel") } },
        )
    }
}
