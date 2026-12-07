package org.hopak.app.ui

import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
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
import org.hopak.app.model.AdminCredentialMeta
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.AppTab
import org.hopak.app.model.AppUiState
import org.hopak.app.model.HopakViewModel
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
    val cred = state.admin.credential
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
                        viewModel.importAdminBundle(bytes.decodeToString())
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
            errorMessage = state.admin.error,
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
                .padding(24.dp),
            horizontalArrangement = Arrangement.spacedBy(24.dp),
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                if (!vpnConnected) {
                    VpnDisconnectedBanner(hubUrl = cred.hubUrl, onGoToStatus = { viewModel.selectTab(AppTab.STATUS) })
                }
                AdminIdentityCard(cred = cred, state = state, viewModel = viewModel)
                AdminAuthorityCard(state = state, viewModel = viewModel)
            }
            Column(
                modifier = Modifier
                    .weight(1.15f)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                AdminMeshWorkspaceCard(cred = cred, state = state, viewModel = viewModel)
            }
        }
    } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            if (!vpnConnected) {
                VpnDisconnectedBanner(hubUrl = cred.hubUrl, onGoToStatus = { viewModel.selectTab(AppTab.STATUS) })
            }
            AdminIdentityCard(cred = cred, state = state, viewModel = viewModel)
            AdminAuthorityCard(state = state, viewModel = viewModel)
            AdminMeshWorkspaceCard(cred = cred, state = state, viewModel = viewModel)
        }
    }

    if (showQrScanner) {
        QrScannerDialog(
            title = "Scan Admin Bundle QR (hpkadm1)",
            onDismiss = { showQrScanner = false },
            onQrDecoded = { text ->
                showQrScanner = false
                viewModel.importAdminBundle(text)
            },
        )
    }

    if (showPasteDialog) {
        AlertDialog(
            onDismissRequest = { showPasteDialog = false },
            title = { Text("Import Admin Bundle (hpkadm1)") },
            text = {
                OutlinedTextField(
                    value = pasteBuffer,
                    onValueChange = { pasteBuffer = it },
                    label = { Text("hpkadm1.… or .hopak-admin JSON") },
                    minLines = 4,
                    maxLines = 8,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showPasteDialog = false
                        viewModel.importAdminBundle(pasteBuffer)
                    },
                ) { Text("Import") }
            },
            dismissButton = {
                TextButton(onClick = { showPasteDialog = false }) { Text("Cancel") }
            },
        )
    }

    state.admin.issuedConfigSecret?.let { issuedCfg ->
        val clipboard = LocalClipboardManager.current
        val qrBitmap = remember(issuedCfg) { makeQrImageBitmap(issuedCfg) }
        AlertDialog(
            onDismissRequest = viewModel::clearIssuedAdminSecret,
            title = { Text("Issued Spoke Configuration") },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Shown once from the hub — scan the QR code or copy onto the target device now:",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (qrBitmap != null) {
                        Box(
                            modifier = Modifier.fillMaxWidth(),
                            contentAlignment = Alignment.Center,
                        ) {
                            Image(
                                bitmap = qrBitmap,
                                contentDescription = "Issued spoke QR code",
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
                            text = issuedCfg,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        clipboard.setText(AnnotatedString(issuedCfg))
                        viewModel.clearIssuedAdminSecret()
                    },
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Copy & Close")
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::clearIssuedAdminSecret) { Text("Close") }
            },
        )
    }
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
                subtitle = "Manage spokes, invites, policy, and UDP defense over the mesh",
            ) {
                Text(
                    text = "Import a Hub-issued admin certificate bundle (`hpkadm1.…`) to administer your Hopak mesh directly from this $deviceNoun using ECDSA P-256 mutual TLS pinned to your Hub Admin CA.",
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
                        text = "sudo hopak web cert issue my-$deviceNoun --perms read,devices,defense --qr",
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
                            Text("Scan Admin Certificate QR")
                        }
                        OutlinedButton(
                            onClick = onPaste,
                            modifier = Modifier.fillMaxWidth().height(48.dp),
                        ) {
                            Icon(Icons.Filled.ContentPaste, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Paste Admin Bundle (hpkadm1)")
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
    state: AppUiState,
    viewModel: HopakViewModel,
) {
    var editingUrl by remember { mutableStateOf(false) }
    var urlText by remember(cred.hubUrl) { mutableStateOf(cred.hubUrl) }
    var confirmRemoveCert by remember { mutableStateOf(false) }

    SectionCard(
        title = "Admin mTLS Identity",
        subtitle = "Pinned Hub CA ${cred.caFingerprint.take(16)}…",
    ) {
        state.admin.notice?.let { msg ->
            Text(text = msg, color = HopakColors.PositiveFill, style = MaterialTheme.typography.bodySmall)
        }
        state.admin.error?.let { err ->
            Text(text = err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }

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

        Text(
            text = "Granted Permissions",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (cred.permissions.isEmpty()) {
                Text("None", style = MaterialTheme.typography.bodySmall)
            } else {
                cred.permissions.forEach { perm ->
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
                    viewModel.updateAdminHubUrl(urlText)
                }) { Text("Save URL") }
                TextButton(onClick = { editingUrl = false }) { Text("Cancel") }
            }
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = viewModel::refreshAdminDashboard,
                    enabled = !state.admin.isLoading,
                    modifier = Modifier.weight(1f),
                ) {
                    if (state.admin.isLoading) {
                        CircularProgressIndicator(modifier = Modifier.height(18.dp).width(18.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Filled.Refresh, contentDescription = null)
                    }
                    Spacer(Modifier.width(6.dp))
                    Text("Refresh Hub")
                }
                OutlinedButton(onClick = { editingUrl = true }) { Text("Edit URL") }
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
                        viewModel.removeAdminCredential()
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
    state: AppUiState,
    viewModel: HopakViewModel,
) {
    val unlocked = state.admin.authority?.unlocked == true
    var passphrase by remember { mutableStateOf("") }
    var showUnlockInput by remember { mutableStateOf(false) }

    SectionCard(
        title = "Hub Authority Signing Key",
        trailingBadge = {
            TagBadge(
                text = if (unlocked) "Unlocked" else "Locked",
                containerColor = if (unlocked) HopakColors.PositiveFill else HopakColors.CautionFill,
            )
        },
    ) {
        if (unlocked) {
            val mins = ((state.admin.authority?.remainingSecs ?: 0L) / 60L).coerceAtLeast(1L)
            KeyValueRow("Session remaining", "${mins}m")
            OutlinedButton(
                onClick = viewModel::lockHubAuthority,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Filled.Lock, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Lock Authority Key Now")
            }
        } else if (showUnlockInput) {
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it },
                label = { Text("Authority Passphrase") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(onClick = {
                    val p = passphrase
                    passphrase = ""
                    showUnlockInput = false
                    viewModel.unlockHubAuthority(p)
                }) { Text("Unlock on Hub") }
                TextButton(onClick = {
                    passphrase = ""
                    showUnlockInput = false
                }) { Text("Cancel") }
            }
        } else {
            OutlinedButton(
                onClick = { showUnlockInput = true },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Filled.LockOpen, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Unlock Authority Signing Session")
            }
        }
    }
}

@Composable
private fun AdminMeshWorkspaceCard(
    cred: AdminCredentialMeta,
    state: AppUiState,
    viewModel: HopakViewModel,
) {
    val snap = state.admin.snapshot
    var newSpokeName by remember { mutableStateOf("") }
    var newSpokeExit by remember { mutableStateOf(false) }

    SectionCard(
        title = "Mesh Roster, Spokes & Defense",
        subtitle = if (snap != null) "Hub ${snap.hubName} (${snap.hubApp4}) · Roster #${snap.rosterSerial}" else "Connect mesh tunnel and tap Refresh Hub",
    ) {
        if (snap != null) {
            KeyValueRow("Coordinator", if (snap.coordinatorConnected) "Connected" else "Disconnected")
            KeyValueRow("Mesh Peers", "${snap.peers.size}")
            KeyValueRow("Gateway Spokes", "${snap.spokes.size}")
            snap.defenseMode?.let { mode ->
                KeyValueRow("UDP Port Defense", "$mode (${snap.activeBans} active bans)")
            }
            state.admin.doctor?.let { doc ->
                KeyValueRow("Hub Doctor", "${doc.pass} pass · ${doc.warn} warn · ${doc.fail} fail")
            }

            if (snap.spokes.isNotEmpty()) {
                Text(
                    text = "Active Spokes",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                )
                snap.spokes.forEach { spoke ->
                    KeyValueRow(
                        label = spoke.name,
                        value = spoke.app4,
                        mono = true,
                        secondary = if (spoke.exitEnabled) "Internet Exit" else "Mesh Only",
                    )
                }
            }
        } else {
            Text(
                text = "No live hub snapshot fetched yet. Ensure the VPN tunnel on the Status tab is connected so ${cred.hubUrl} is reachable inside the mesh.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (cred.has(AdminPermission.DEVICES)) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Issue New Spoke Device",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            OutlinedTextField(
                value = newSpokeName,
                onValueChange = { newSpokeName = it },
                label = { Text("Device name (e.g. phone-backup)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = newSpokeExit, onCheckedChange = { newSpokeExit = it })
                Text("Route all internet traffic through hub (Internet Exit)")
            }
            Button(
                onClick = {
                    val target = newSpokeName
                    newSpokeName = ""
                    viewModel.adminIssueSpokeDevice(target, newSpokeExit)
                },
                enabled = newSpokeName.isNotBlank() && !state.admin.isLoading,
                colors = ButtonDefaults.buttonColors(
                    containerColor = HopakColors.AccentProminentFill,
                    contentColor = Color.White,
                ),
            ) {
                Text("Issue Spoke Config")
            }
        }

        state.admin.policy?.let { pol ->
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Active Policy (Roster #${pol.rosterSerial})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .padding(10.dp),
            ) {
                Text(
                    text = pol.toml.take(800),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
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
