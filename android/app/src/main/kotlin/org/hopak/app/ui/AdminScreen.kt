package org.hopak.app.ui

import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import org.hopak.app.model.AdminAuthorityCustodyView
import org.hopak.app.model.AdminController
import org.hopak.app.model.AdminCredentialMeta
import org.hopak.app.model.AdminSecretDialogState
import org.hopak.app.model.AdminSection
import org.hopak.app.model.AdminUiState
import org.hopak.app.model.AppTab
import org.hopak.app.model.AppUiState
import org.hopak.app.model.HopakViewModel
import org.hopak.app.model.canSignAuthority
import org.hopak.app.ui.admin.AdminAccessSection
import org.hopak.app.ui.admin.AdminDefenseSection
import org.hopak.app.ui.admin.AdminDevicesSection
import org.hopak.app.ui.admin.AdminDiagnosticsSection
import org.hopak.app.ui.admin.AdminGraphSection
import org.hopak.app.ui.admin.AdminHubSection
import org.hopak.app.ui.admin.AdminMembersSection
import org.hopak.app.ui.admin.AdminOverviewSection
import org.hopak.app.ui.admin.AdminPolicySection
import org.hopak.app.ui.theme.HopakColors
import org.hopak.app.vpn.HopakVpnService
import java.text.DateFormat
import java.util.Date

@Composable
fun AdminScreen(
    state: AppUiState,
    isTwoPane: Boolean,
    viewModel: HopakViewModel,
) {
    val admin = state.admin
    val ctrl = viewModel.adminController
    val cred = admin.credential
    var showQrScanner by remember { mutableStateOf(false) }
    var showPasteDialog by remember { mutableStateOf(false) }
    var pasteBuffer by remember { mutableStateOf("") }
    val context = LocalContext.current

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) {
            runCatching {
                context.contentResolver.openInputStream(uri)?.use { stream ->
                    val bytes = stream.readBytes()
                    if (bytes.size <= 131_072) {
                        ctrl.importBundle(bytes.decodeToString())
                    }
                }
            }
        }
    }

    val vpnConnected = state.liveTunnel.phase == HopakVpnService.TunnelPhase.CONNECTED

    if (cred == null) {
        AdminOnboardingContent(
            isTablet = isTwoPane,
            vpnConnected = vpnConnected,
            errorMessage = admin.error,
            onGoToStatus = { viewModel.selectTab(AppTab.STATUS) },
            onScanQr = { showQrScanner = true },
            onPaste = {
                pasteBuffer = ""
                showPasteDialog = true
            },
            onPickFile = { filePicker.launch(arrayOf("*/*")) },
        )
    } else if (isTwoPane) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(20.dp),
            horizontalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            Column(
                modifier = Modifier
                    .width(270.dp)
                    .fillMaxHeight()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (!vpnConnected) {
                    VpnDisconnectedBanner(hubUrl = cred.hubUrl, onGoToStatus = { viewModel.selectTab(AppTab.STATUS) })
                }
                AdminSectionRail(admin = admin, onSelect = ctrl::selectSection)
                AdminAuthorityCard(admin = admin, ctrl = ctrl)
                AdminIdentityCard(cred = cred, admin = admin, ctrl = ctrl)
            }
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                AdminBanners(admin = admin, ctrl = ctrl)
                AdminActiveSectionBody(admin = admin, ctrl = ctrl)
            }
        }
    } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (!vpnConnected) {
                VpnDisconnectedBanner(hubUrl = cred.hubUrl, onGoToStatus = { viewModel.selectTab(AppTab.STATUS) })
            }
            AdminBanners(admin = admin, ctrl = ctrl)
            AdminSectionChipRow(admin = admin, onSelect = ctrl::selectSection)
            AdminAuthorityCard(admin = admin, ctrl = ctrl)
            AdminActiveSectionBody(admin = admin, ctrl = ctrl)
            if (admin.selectedSection == AdminSection.OVERVIEW) {
                AdminIdentityCard(cred = cred, admin = admin, ctrl = ctrl)
            }
        }
    }

    if (showQrScanner) {
        QrScannerDialog(
            title = "Scan Admin QR (hpkadm2 / hpkadm1)",
            onDismiss = { showQrScanner = false },
            onQrDecoded = { text ->
                showQrScanner = false
                ctrl.importBundle(text)
            },
        )
    }

    if (showPasteDialog) {
        AlertDialog(
            onDismissRequest = { showPasteDialog = false },
            title = { Text("Enroll or Import Admin Access") },
            text = {
                OutlinedTextField(
                    value = pasteBuffer,
                    onValueChange = { pasteBuffer = it },
                    label = { Text("hpkadm2.… enrollment token or hpkadm1.… bundle") },
                    minLines = 4,
                    maxLines = 8,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showPasteDialog = false
                        ctrl.importBundle(pasteBuffer)
                    },
                ) { Text("Import") }
            },
            dismissButton = {
                TextButton(onClick = { showPasteDialog = false }) { Text("Cancel") }
            },
        )
    }

    if (admin.showUnlockDialog) {
        AdminUnlockDialog(admin = admin, ctrl = ctrl)
    }

    admin.secretDialog?.let { secret ->
        AdminSecretDialog(secret = secret, onDismiss = ctrl::clearSecretDialog)
    }
}

@Composable
private fun AdminBanners(admin: AdminUiState, ctrl: AdminController) {
    admin.notice?.let { msg ->
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = HopakColors.PositiveFill.copy(alpha = 0.14f),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier.padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = msg,
                    color = HopakColors.PositiveFill,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = ctrl::dismissNotice) { Text("Dismiss") }
            }
        }
    }
    admin.error?.let { err ->
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.errorContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier.padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = ctrl::dismissError) { Text("Dismiss") }
            }
        }
    }
}

@Composable
private fun AdminSectionChipRow(
    admin: AdminUiState,
    onSelect: (AdminSection) -> Unit,
) {
    val sections = admin.accessibleSections
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        sections.forEach { sec ->
            FilterChip(
                selected = admin.selectedSection == sec,
                onClick = { onSelect(sec) },
                label = { Text(sec.shortTitle) },
            )
        }
    }
}

@Composable
private fun AdminSectionRail(
    admin: AdminUiState,
    onSelect: (AdminSection) -> Unit,
) {
    SectionCard(title = "Administration") {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            admin.accessibleSections.forEach { sec ->
                val active = admin.selectedSection == sec
                Surface(
                    onClick = { onSelect(sec) },
                    shape = RoundedCornerShape(10.dp),
                    color = if (active) HopakColors.AccentProminentFill.copy(alpha = 0.16f) else Color.Transparent,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp)) {
                        Text(
                            text = sec.title,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                            color = if (active) HopakColors.AccentProminentFill else MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AdminActiveSectionBody(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    when (admin.selectedSection) {
        AdminSection.OVERVIEW -> AdminOverviewSection(admin = admin, ctrl = ctrl)
        AdminSection.GRAPH -> AdminGraphSection(admin = admin, ctrl = ctrl)
        AdminSection.HUB -> AdminHubSection(admin = admin, ctrl = ctrl)
        AdminSection.DEVICES -> AdminDevicesSection(admin = admin, ctrl = ctrl)
        AdminSection.MEMBERS -> AdminMembersSection(admin = admin, ctrl = ctrl)
        AdminSection.POLICY -> AdminPolicySection(admin = admin, ctrl = ctrl)
        AdminSection.DEFENSE -> AdminDefenseSection(admin = admin, ctrl = ctrl)
        AdminSection.DIAGNOSTICS -> AdminDiagnosticsSection(admin = admin, ctrl = ctrl)
        AdminSection.ACCESS -> AdminAccessSection(admin = admin, ctrl = ctrl)
    }
}

@Composable
private fun AdminUnlockDialog(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    val custody = admin.authority?.custodyView ?: AdminAuthorityCustodyView.derive(null, null, null, true)
    var secret by remember { mutableStateOf("") }
    val canSubmit = !admin.isLoading && (!custody.requiresSecret || secret.length >= custody.minSecretLen.coerceAtLeast(1))

    AlertDialog(
        onDismissRequest = { ctrl.setUnlockDialogVisible(false) },
        title = { Text(custody.unlockTitle) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                TagBadge(text = custody.custodyBadge, containerColor = HopakColors.AccentProminentFill)
                Text(text = custody.custodySummary, style = MaterialTheme.typography.bodySmall)
                Text(
                    text = custody.unlockDescription,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (custody.requiresSecret) {
                    OutlinedTextField(
                        value = secret,
                        onValueChange = { secret = it },
                        label = { Text(custody.secretLabel ?: "Authority Passphrase") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = canSubmit,
                onClick = {
                    val s = if (custody.requiresSecret) secret else ""
                    secret = ""
                    ctrl.unlockAuthority(s)
                },
            ) { Text(custody.submitLabel) }
        },
        dismissButton = {
            TextButton(onClick = { ctrl.setUnlockDialogVisible(false) }) { Text("Cancel") }
        },
    )
}

@Composable
private fun AdminSecretDialog(
    secret: AdminSecretDialogState,
    onDismiss: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val primaryQr = remember(secret.payload) { makeQrImageBitmap(secret.payload) }
    val secondaryQr = remember(secret.secondaryPayload) {
        secret.secondaryPayload?.let { makeQrImageBitmap(it) }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(secret.title) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(text = secret.subtitle, style = MaterialTheme.typography.bodySmall)
                if (primaryQr != null) {
                    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        Image(
                            bitmap = primaryQr,
                            contentDescription = "QR code for ${secret.title}",
                            modifier = Modifier
                                .size(210.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(Color.White)
                                .padding(8.dp),
                        )
                    }
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(10.dp),
                ) {
                    Text(
                        text = secret.payload,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (!secret.secondaryPayload.isNullOrBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = secret.secondaryTitle ?: "Home Wi-Fi LAN Profile",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (secondaryQr != null) {
                        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            Image(
                                bitmap = secondaryQr,
                                contentDescription = "Secondary LAN QR code",
                                modifier = Modifier
                                    .size(200.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(Color.White)
                                    .padding(8.dp),
                            )
                        }
                    }
                    OutlinedButton(
                        onClick = { clipboard.setText(AnnotatedString(secret.secondaryPayload)) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text("Copy LAN Profile")
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    clipboard.setText(AnnotatedString(secret.payload))
                    onDismiss()
                },
            ) {
                Icon(Icons.Filled.ContentCopy, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Copy & Close")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        },
    )
}

@Composable
private fun VpnDisconnectedBanner(hubUrl: String?, onGoToStatus: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(14.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Filled.Warning,
            contentDescription = null,
            tint = HopakColors.CautionFill,
        )
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = "VPN Tunnel Disconnected",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = "Connect the VPN on the Status tab first so ${hubUrl ?: "your hub's mesh IP (https://100.x.y.1:8443)"} is reachable.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        OutlinedButton(onClick = onGoToStatus) {
            Text("Status")
        }
    }
}

@Composable
private fun AdminOnboardingContent(
    isTablet: Boolean,
    vpnConnected: Boolean,
    errorMessage: String?,
    onGoToStatus: () -> Unit,
    onScanQr: () -> Unit,
    onPaste: () -> Unit,
    onPickFile: () -> Unit,
) {
    val deviceNoun = if (isTablet) "tablet" else "phone"
    Box(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(if (isTablet) 24.dp else 16.dp),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(if (isTablet) 0.85f else 1f),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (!vpnConnected) {
                VpnDisconnectedBanner(hubUrl = null, onGoToStatus = onGoToStatus)
            }
            SectionCard(
                title = "Hub Administration (Optional · Mutual TLS)",
                subtitle = "Manage hubs, live topology, devices, servers, policy, Edge Shield, updates & certs",
            ) {
                Text(
                    text = "Scan a compact Hub enrollment QR code (`hpkadm2.…`) or import an offline bundle (`hpkadm1.…`) to administer your Hopak mesh directly from this $deviceNoun over pinned mutual TLS.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(12.dp),
                ) {
                    Text(
                        text = "sudo hopak web cert invite my-$deviceNoun --perms read,devices,defense --qr",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (errorMessage != null) {
                    Text(
                        text = errorMessage,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (isTablet) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Button(
                            onClick = onScanQr,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = HopakColors.AccentProminentFill,
                                contentColor = Color.White,
                            ),
                            modifier = Modifier.weight(1f).height(50.dp),
                        ) {
                            Icon(Icons.Filled.QrCodeScanner, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Scan QR")
                        }
                        OutlinedButton(
                            onClick = onPaste,
                            modifier = Modifier.weight(1f).height(50.dp),
                        ) {
                            Icon(Icons.Filled.ContentPaste, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Paste Bundle")
                        }
                        OutlinedButton(
                            onClick = onPickFile,
                            modifier = Modifier.weight(1f).height(50.dp),
                        ) {
                            Icon(Icons.Filled.FolderOpen, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Import File")
                        }
                    }
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = onScanQr,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = HopakColors.AccentProminentFill,
                                contentColor = Color.White,
                            ),
                            modifier = Modifier.fillMaxWidth().height(48.dp),
                        ) {
                            Icon(Icons.Filled.QrCodeScanner, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Scan Admin QR")
                        }
                        OutlinedButton(
                            onClick = onPaste,
                            modifier = Modifier.fillMaxWidth().height(48.dp),
                        ) {
                            Icon(Icons.Filled.ContentPaste, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Paste Enrollment Token or Bundle")
                        }
                        OutlinedButton(
                            onClick = onPickFile,
                            modifier = Modifier.fillMaxWidth().height(48.dp),
                        ) {
                            Icon(Icons.Filled.FolderOpen, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Import .hopak-admin File")
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AdminIdentityCard(
    cred: AdminCredentialMeta,
    admin: AdminUiState,
    ctrl: AdminController,
) {
    var editingUrl by remember { mutableStateOf(false) }
    var urlText by remember(cred.hubUrl) { mutableStateOf(cred.hubUrl) }
    var confirmRemoveCert by remember { mutableStateOf(false) }

    SectionCard(
        title = "Admin mTLS Identity",
        subtitle = "Pinned Hub CA ${cred.caFingerprint.take(16)}…",
    ) {
        KeyValueRow("Certificate Name", cred.name)
        cred.spokeName?.let { KeyValueRow("Bound Spoke", it, mono = true) }
        KeyValueRow("Certificate ID", cred.certId, mono = true)
        KeyValueRow("Hub URL", cred.hubUrl, mono = true)
        KeyValueRow(
            label = "Expires",
            value = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                .format(Date(cred.notAfterEpochSec * 1000L)),
            secondary = if (cred.isExpired) "Expired" else null,
        )

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            val perms = admin.effectivePermissions.sortedBy { it.ordinal }
            if (perms.isEmpty()) {
                Text("None", style = MaterialTheme.typography.bodySmall)
            } else {
                perms.forEach { perm ->
                    AssistChip(onClick = {}, label = { Text(perm.wireName) })
                }
            }
        }

        if (editingUrl) {
            OutlinedTextField(
                value = urlText,
                onValueChange = { urlText = it },
                label = { Text("Hub Admin HTTPS URL") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(onClick = {
                    editingUrl = false
                    ctrl.updateHubUrl(urlText)
                }) { Text("Save URL") }
                TextButton(onClick = { editingUrl = false }) { Text("Cancel") }
            }
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = ctrl::refreshAll,
                    enabled = !admin.isLoading,
                    modifier = Modifier.weight(1f),
                ) {
                    if (admin.isLoading) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Filled.Refresh, contentDescription = null)
                    }
                    Spacer(Modifier.width(6.dp))
                    Text("Refresh")
                }
                OutlinedButton(onClick = { editingUrl = true }) { Text("URL") }
                OutlinedButton(onClick = { confirmRemoveCert = true }) {
                    Icon(Icons.Filled.DeleteOutline, contentDescription = "Remove", tint = MaterialTheme.colorScheme.error)
                }
            }
        }
    }

    if (confirmRemoveCert) {
        AlertDialog(
            onDismissRequest = { confirmRemoveCert = false },
            title = { Text("Remove Admin Certificate?") },
            text = {
                Text("This removes the stored mTLS admin certificate and private key from AndroidKeyStore on this device.")
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = {
                        confirmRemoveCert = false
                        ctrl.removeCredential()
                    },
                ) { Text("Remove Certificate") }
            },
            dismissButton = {
                TextButton(onClick = { confirmRemoveCert = false }) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun AdminAuthorityCard(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    val unlocked = admin.authority?.unlocked == true
    val custody = admin.authority?.custodyView

    SectionCard(
        title = "Hub Authority Signing Key",
        subtitle = custody?.custodySummary,
        trailingBadge = {
            TagBadge(
                text = if (unlocked) "Unlocked" else "Locked",
                containerColor = if (unlocked) HopakColors.PositiveFill else HopakColors.CautionFill,
            )
        },
    ) {
        if (unlocked) {
            val mins = ((admin.authority?.remainingSecs ?: 0L) / 60L).coerceAtLeast(1L)
            KeyValueRow("Session remaining", "${mins}m")
            if (admin.effectivePermissions.canSignAuthority) {
                OutlinedButton(
                    onClick = ctrl::lockAuthority,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Filled.Lock, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Lock Authority Key Now")
                }
            }
        } else if (admin.effectivePermissions.canSignAuthority) {
            OutlinedButton(
                onClick = { ctrl.setUnlockDialogVisible(true) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Filled.LockOpen, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(custody?.submitLabel ?: "Unlock Authority Signing Session")
            }
        } else {
            Text(
                text = "Read-only session — authority signing not required.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun makeQrImageBitmap(payload: String, sizePx: Int = 512): ImageBitmap? {
    if (payload.isBlank() || payload.length > 2900) return null
    return runCatching {
        val matrix = QRCodeWriter().encode(
            payload,
            BarcodeFormat.QR_CODE,
            sizePx,
            sizePx,
            mapOf(EncodeHintType.MARGIN to 1, EncodeHintType.CHARACTER_SET to "UTF-8"),
        )
        val pixels = IntArray(sizePx * sizePx)
        for (y in 0 until sizePx) {
            val offset = y * sizePx
            for (x in 0 until sizePx) {
                pixels[offset + x] = if (matrix.get(x, y)) android.graphics.Color.BLACK else android.graphics.Color.WHITE
            }
        }
        Bitmap.createBitmap(pixels, sizePx, sizePx, Bitmap.Config.ARGB_8888).asImageBitmap()
    }.getOrNull()
}
