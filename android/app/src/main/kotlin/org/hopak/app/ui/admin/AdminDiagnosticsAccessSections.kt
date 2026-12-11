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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.hopak.app.model.AdminBridge
import org.hopak.app.model.AdminClientCertRecord
import org.hopak.app.model.AdminController
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.AdminPermissionPresets
import org.hopak.app.model.AdminUiState
import org.hopak.app.ui.KeyValueRow
import org.hopak.app.ui.SectionCard
import org.hopak.app.ui.TagBadge
import org.hopak.app.ui.theme.HopakColors

// MARK: - Section 8: Diagnostics & Updates

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminDiagnosticsSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    var confirmApplyUpdate by remember { mutableStateOf(false) }
    var confirmRollback by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        SectionCard(title = "Software Updates (PQC Signed)") {
            val upd = admin.updateStatus
            if (upd != null) {
                KeyValueRow("Current Version", upd.currentVersion, mono = true)
                KeyValueRow("Latest Release", upd.latestVersion ?: "-", mono = true)
                KeyValueRow("Status", if (upd.updateAvailable) "Update Available" else "Up to Date")
                KeyValueRow("PQC Suite", upd.pqcSuite, mono = true)
                KeyValueRow("Install Method", upd.installMethod)
                upd.signatureStatus?.takeIf { it.isNotBlank() }?.let { KeyValueRow("Signature", it) }
                upd.lastCheckedAt?.let { KeyValueRow("Last Checked", AdminBridge.formatUnixTime(it)) }
                upd.lastOutcome?.takeIf { it.isNotBlank() }?.let { KeyValueRow("Last Outcome", it) }
            } else {
                Text("Update status unavailable.", style = MaterialTheme.typography.bodySmall)
            }

            if (admin.has(AdminPermission.UPDATES)) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(enabled = !admin.isLoading, onClick = ctrl::checkUpdates) { Text("Check Releases") }
                    OutlinedButton(enabled = !admin.isLoading, onClick = { ctrl.applyUpdate(dryRun = true) }) { Text("Dry-Run Verify") }
                    if (upd?.updateAvailable == true) {
                        Button(
                            enabled = !admin.isLoading,
                            colors = ButtonDefaults.buttonColors(containerColor = HopakColors.AccentProminentFill, contentColor = Color.White),
                            onClick = { confirmApplyUpdate = true },
                        ) { Text("Install Update") }
                    }
                    if (!upd?.rollbackVersion.isNullOrBlank()) {
                        OutlinedButton(
                            enabled = !admin.isLoading,
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = HopakColors.DangerFill),
                            onClick = { confirmRollback = true },
                        ) { Text("Rollback (${upd?.rollbackVersion})") }
                    }
                }
            }
        }

        SectionCard(title = "Host Doctor Checks") {
            val doc = admin.doctor
            if (doc == null) {
                Text("No doctor report available.", style = MaterialTheme.typography.bodySmall)
            } else {
                KeyValueRow("Summary", "${doc.pass} pass · ${doc.warn} warn · ${doc.fail} fail")
                doc.checks.forEach { check ->
                    val badgeColor = when (check.status.lowercase()) {
                        "pass", "ok" -> HopakColors.PositiveFill
                        "warn", "warning" -> HopakColors.CautionFill
                        else -> HopakColors.DangerFill
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(8.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp),
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            TagBadge(check.status.uppercase(), badgeColor)
                            Text(check.message, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                        }
                        check.advice?.takeIf { it.isNotBlank() }?.let { adv ->
                            Text(adv, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        SectionCard(title = "Verified Roster History (${admin.rosterLog.size})") {
            if (admin.rosterLog.isEmpty()) {
                Text("No roster history entries.", style = MaterialTheme.typography.bodySmall)
            } else {
                admin.rosterLog.take(20).forEach { entry ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("Serial #${entry.serial}", fontWeight = FontWeight.SemiBold)
                            Text(AdminBridge.formatUnixTime(entry.issuedAt), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(
                            "${entry.members} members · ${entry.spokes} spokes · ${entry.invites} invites · ${entry.writer}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(entry.hash.take(24), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }

        SectionCard(title = "Admin Audit Log (${admin.auditLog.size})") {
            if (admin.auditLog.isEmpty()) {
                Text("No audit entries recorded.", style = MaterialTheme.typography.bodySmall)
            } else {
                admin.auditLog.take(30).forEach { entry ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(entry.action, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                            TagBadge(entry.outcome, if (entry.outcome == "ok") HopakColors.PositiveFill else HopakColors.DangerFill)
                        }
                        Text("${entry.actor} (${entry.authKind}) -> ${entry.target}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (entry.detail.isNotBlank()) {
                            Text(entry.detail, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                        }
                        Text(AdminBridge.formatUnixTime(entry.ts), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }

    if (confirmApplyUpdate) {
        AlertDialog(
            onDismissRequest = { confirmApplyUpdate = false },
            title = { Text("Install PQC Software Update?") },
            text = { Text("Verifies ML-DSA-87 + Ed25519 signatures and restarts the hub daemon onto the new release.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = { confirmApplyUpdate = false; ctrl.applyUpdate(dryRun = false) },
                ) { Text("Install") }
            },
            dismissButton = { TextButton(onClick = { confirmApplyUpdate = false }) { Text("Cancel") } },
        )
    }

    if (confirmRollback) {
        AlertDialog(
            onDismissRequest = { confirmRollback = false },
            title = { Text("Rollback Hub Version?") },
            text = { Text("Restores the previous signed hub binary and restarts the daemon.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = { confirmRollback = false; ctrl.rollbackUpdate() },
                ) { Text("Rollback") }
            },
            dismissButton = { TextButton(onClick = { confirmRollback = false }) { Text("Cancel") } },
        )
    }
}

// MARK: - Section 9: Admin & Mobile Certs, CRL & Web Users

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminAccessSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    var certName by remember { mutableStateOf("") }
    var certSpoke by remember { mutableStateOf("") }
    var certDays by remember { mutableStateOf("90") }
    var certPerms by remember { mutableStateOf(AdminPermissionPresets.OPERATOR) }

    var editingCert by remember { mutableStateOf<AdminClientCertRecord?>(null) }
    var editCertPerms by remember { mutableStateOf<Set<AdminPermission>>(emptySet()) }
    var pendingRevokeCertId by remember { mutableStateOf<String?>(null) }
    var pendingRotateCertId by remember { mutableStateOf<String?>(null) }

    var newUsername by remember { mutableStateOf("") }
    var newPassword by remember { mutableStateOf("") }
    var newUserPerms by remember { mutableStateOf(AdminPermissionPresets.VIEWER) }
    var resetPwUser by remember { mutableStateOf<String?>(null) }
    var resetPwValue by remember { mutableStateOf("") }
    var pendingDeleteUser by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        SectionCard(title = "Enroll Mobile Admin Device") {
            OutlinedTextField(value = certName, onValueChange = { certName = it }, label = { Text("Device label (e.g. tablet-admin)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = certSpoke, onValueChange = { certSpoke = it }, label = { Text("Spoke name (opt)") }, singleLine = true, modifier = Modifier.weight(1f))
                OutlinedTextField(value = certDays, onValueChange = { certDays = it }, label = { Text("Days") }, singleLine = true, modifier = Modifier.weight(0.55f))
            }
            PermissionPicker(selected = certPerms, onChange = { certPerms = it })
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = certName.isNotBlank() && certPerms.isNotEmpty() && !admin.isLoading,
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.AccentProminentFill, contentColor = Color.White),
                    onClick = {
                        val n = certName.trim()
                        val sp = certSpoke.trim().takeIf { it.isNotEmpty() }
                        certName = ""
                        certSpoke = ""
                        ctrl.createCertInvite(n, sp, AdminPermission.entries.filter { certPerms.contains(it) }, certDays.toIntOrNull() ?: 90)
                    },
                ) { Text("Create CSR QR (hpkadm2)") }

                OutlinedButton(
                    enabled = certName.isNotBlank() && certPerms.isNotEmpty() && !admin.isLoading,
                    onClick = {
                        val n = certName.trim()
                        val sp = certSpoke.trim().takeIf { it.isNotEmpty() }
                        certName = ""
                        certSpoke = ""
                        ctrl.issueCert(n, sp, AdminPermission.entries.filter { certPerms.contains(it) }, certDays.toIntOrNull() ?: 90)
                    },
                ) { Text("Offline Bundle (hpkadm1)") }
            }
        }

        SectionCard(title = "Issued Admin Certificates (${admin.certs.size})") {
            if (admin.certs.isEmpty()) {
                Text("No certificates found.", style = MaterialTheme.typography.bodySmall)
            } else {
                admin.certs.forEach { cert ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(cert.name, fontWeight = FontWeight.SemiBold)
                            TagBadge(
                                text = if (cert.revokedAt == null) "Active" else "Revoked",
                                containerColor = if (cert.revokedAt == null) HopakColors.PositiveFill else HopakColors.DangerFill,
                            )
                        }
                        Text(cert.certId, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                        Text("Perms: ${cert.permissions.joinToString(", ") { it.wireName }}", style = MaterialTheme.typography.bodySmall)
                        Text("Expires: ${AdminBridge.formatUnixTime(cert.notAfter)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (cert.revokedAt == null) {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { editCertPerms = cert.permissions.toSet(); editingCert = cert }) { Text("Perms") }
                                OutlinedButton(onClick = { pendingRotateCertId = cert.certId }) { Text("Rotate") }
                                OutlinedButton(
                                    onClick = { pendingRevokeCertId = cert.certId },
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = HopakColors.DangerFill),
                                ) { Text("Revoke") }
                            }
                        }
                    }
                }
            }
        }

        SectionCard(title = "Certificate Revocation List (CRL)") {
            val crl = admin.crl
            if (crl != null) {
                KeyValueRow("CRL Number", "#${crl.crlNumber}", mono = true)
                KeyValueRow("Revoked Entries", "${crl.entriesCount}")
                KeyValueRow("This Update", AdminBridge.formatUnixTime(crl.thisUpdate))
                KeyValueRow("Next Update", AdminBridge.formatUnixTime(crl.nextUpdate))
            } else {
                Text("No CRL summary returned.", style = MaterialTheme.typography.bodySmall)
            }
            OutlinedButton(enabled = !admin.isLoading, onClick = ctrl::refreshCrl) { Text("Refresh & Re-Sign CRL") }
        }

        SectionCard(title = "Create Web Admin User") {
            OutlinedTextField(value = newUsername, onValueChange = { newUsername = it }, label = { Text("Username") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = newPassword,
                onValueChange = { newPassword = it },
                label = { Text("Password (min 12 chars)") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            PermissionPicker(selected = newUserPerms, onChange = { newUserPerms = it })
            Button(
                enabled = newUsername.isNotBlank() && newPassword.length >= 12 && newUserPerms.isNotEmpty() && !admin.isLoading,
                onClick = {
                    val u = newUsername.trim()
                    val pw = newPassword
                    newUsername = ""
                    newPassword = ""
                    ctrl.createUser(u, pw, AdminPermission.entries.filter { newUserPerms.contains(it) })
                },
            ) { Text("Create Web User") }
        }

        SectionCard(title = "Web Admin Users (${admin.users.size})") {
            if (admin.users.isEmpty()) {
                Text("No web admin users.", style = MaterialTheme.typography.bodySmall)
            } else {
                admin.users.forEach { user ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(user.username, fontWeight = FontWeight.SemiBold)
                            TagBadge(if (user.disabled) "Disabled" else "Enabled", if (user.disabled) HopakColors.CautionFill else HopakColors.PositiveFill)
                        }
                        Text("Perms: ${user.permissions.joinToString(", ") { it.wireName }}", style = MaterialTheme.typography.bodySmall)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { ctrl.toggleUserDisabled(user.username, !user.disabled) }) {
                                Text(if (user.disabled) "Enable" else "Disable")
                            }
                            OutlinedButton(onClick = { resetPwValue = ""; resetPwUser = user.username }) { Text("Reset PW") }
                            OutlinedButton(
                                onClick = { pendingDeleteUser = user.username },
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = HopakColors.DangerFill),
                            ) { Text("Delete") }
                        }
                    }
                }
            }
        }
    }

    editingCert?.let { cert ->
        AlertDialog(
            onDismissRequest = { editingCert = null },
            title = { Text("Permissions: ${cert.name}") },
            text = { PermissionPicker(selected = editCertPerms, onChange = { editCertPerms = it }) },
            confirmButton = {
                Button(
                    enabled = editCertPerms.isNotEmpty(),
                    onClick = {
                        val perms = AdminPermission.entries.filter { editCertPerms.contains(it) }
                        editingCert = null
                        ctrl.updateCertPerms(cert.certId, perms)
                    },
                ) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { editingCert = null }) { Text("Cancel") } },
        )
    }

    resetPwUser?.let { user ->
        AlertDialog(
            onDismissRequest = { resetPwUser = null },
            title = { Text("Reset Password: $user") },
            text = {
                OutlinedTextField(
                    value = resetPwValue,
                    onValueChange = { resetPwValue = it },
                    label = { Text("New password (min 12 chars)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    enabled = resetPwValue.length >= 12,
                    onClick = {
                        val pw = resetPwValue
                        resetPwValue = ""
                        resetPwUser = null
                        ctrl.setUserPassword(user, pw)
                    },
                ) { Text("Update") }
            },
            dismissButton = { TextButton(onClick = { resetPwUser = null }) { Text("Cancel") } },
        )
    }

    pendingRevokeCertId?.let { certId ->
        AlertDialog(
            onDismissRequest = { pendingRevokeCertId = null },
            title = { Text("Revoke Admin Certificate?") },
            text = { Text("Immediately revokes certificate $certId and adds it to the Hub Admin CRL.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = { pendingRevokeCertId = null; ctrl.revokeCert(certId) },
                ) { Text("Revoke") }
            },
            dismissButton = { TextButton(onClick = { pendingRevokeCertId = null }) { Text("Cancel") } },
        )
    }

    pendingRotateCertId?.let { certId ->
        AlertDialog(
            onDismissRequest = { pendingRotateCertId = null },
            title = { Text("Rotate Admin Certificate?") },
            text = { Text("Revokes $certId immediately and issues a fresh hpkadm1 bundle.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = { pendingRotateCertId = null; ctrl.rotateCert(certId) },
                ) { Text("Rotate") }
            },
            dismissButton = { TextButton(onClick = { pendingRotateCertId = null }) { Text("Cancel") } },
        )
    }

    pendingDeleteUser?.let { user ->
        AlertDialog(
            onDismissRequest = { pendingDeleteUser = null },
            title = { Text("Delete Web User $user?") },
            text = { Text("Permanently removes this web admin login from the hub.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = { pendingDeleteUser = null; ctrl.deleteUser(user) },
                ) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { pendingDeleteUser = null }) { Text("Cancel") } },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PermissionPicker(
    selected: Set<AdminPermission>,
    onChange: (Set<AdminPermission>) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            OutlinedButton(onClick = { onChange(AdminPermissionPresets.VIEWER) }) { Text("Viewer") }
            OutlinedButton(onClick = { onChange(AdminPermissionPresets.OPERATOR) }) { Text("Operator") }
            OutlinedButton(onClick = { onChange(AdminPermissionPresets.FULL) }) { Text("Full Admin") }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            AdminPermission.entries.forEach { perm ->
                FilterChip(
                    selected = selected.contains(perm),
                    onClick = { onChange(if (selected.contains(perm)) selected - perm else selected + perm) },
                    label = { Text(perm.wireName) },
                )
            }
        }
    }
}
