package org.hopak.app.ui

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddCircleOutline
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.hopak.app.BuildConfig
import org.hopak.app.model.AppUiState
import org.hopak.app.model.EndpointInput
import org.hopak.app.model.HopakViewModel
import org.hopak.app.model.TunnelSettings
import org.hopak.app.ui.theme.HopakColors
import org.hopak.app.vpn.HopakVpnService

/**
 * Adaptive two-pane Settings screen (`ios/Sources/Hopak/Views/SettingsView.swift` counterpart):
 * Left pane manages the Spoke Profile, Endpoint Override, and Connect-on-Boot; Right pane configures
 * WireGuard vs Post-Quantum QUIC (`ML-KEM-1024`, `ML-DSA-87`).
 */
@Composable
fun SettingsScreen(
    state: AppUiState,
    isTwoPane: Boolean,
    viewModel: HopakViewModel,
    onReconnect: () -> Unit,
) {
    if (isTwoPane) {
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
                ProfileSettingsCard(state = state, isTablet = true, viewModel = viewModel, onReconnect = onReconnect)
            }
            Column(
                modifier = Modifier
                    .weight(1.12f)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                ProtocolAndPqcCard(state = state, viewModel = viewModel, onReconnect = onReconnect)
                BuildAndHardwareCard(state = state)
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
            ProfileSettingsCard(state = state, isTablet = false, viewModel = viewModel, onReconnect = onReconnect)
            ProtocolAndPqcCard(state = state, viewModel = viewModel, onReconnect = onReconnect)
            BuildAndHardwareCard(state = state)
        }
    }
}

@Composable
private fun ProfileSettingsCard(
    state: AppUiState,
    isTablet: Boolean,
    viewModel: HopakViewModel,
    onReconnect: () -> Unit,
) {
    val profile = state.profile
    val deviceNoun = if (isTablet) "tablet" else "phone"
    var editingEndpoint by remember { mutableStateOf(false) }
    var endpointDraft by remember(state.tunnelSettings.endpointOverride, profile?.endpoint) {
        mutableStateOf(state.tunnelSettings.endpointOverride ?: profile?.endpoint.orEmpty())
    }
    var endpointError by remember { mutableStateOf<String?>(null) }
    var confirmRemove by remember { mutableStateOf(false) }

    SectionCard(
        title = "Spoke Profile & Endpoint",
        footer = "Private keys remain sealed inside AndroidKeyStore and are never displayed.",
    ) {
        if (profile != null) {
            val activeEp = state.tunnelSettings.endpointOverride ?: profile.endpoint
            KeyValueRow(
                label = "Endpoint",
                value = activeEp,
                mono = true,
                secondary = if (state.tunnelSettings.endpointOverride != null) {
                    "Overridden in Hopak (profile default: ${profile.endpoint})"
                } else {
                    "From imported profile"
                },
            )

            if (editingEndpoint) {
                OutlinedTextField(
                    value = endpointDraft,
                    onValueChange = {
                        endpointDraft = it
                        endpointError = null
                    },
                    label = { Text("Hub Endpoint (host:port)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                EndpointInput.meshAddressWarning(endpointDraft, profile)?.let { warn ->
                    Text(warn, style = MaterialTheme.typography.bodySmall, color = HopakColors.CautionFill)
                }
                endpointError?.let { err ->
                    Text(err, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(onClick = {
                        EndpointInput.validate(endpointDraft).fold(
                            onSuccess = { normalized ->
                                val overrideVal = if (normalized.equals(profile.endpoint, ignoreCase = true)) {
                                    null
                                } else {
                                    normalized
                                }
                                viewModel.updateTunnelSettings { it.copy(endpointOverride = overrideVal) }
                                editingEndpoint = false
                                endpointError = null
                            },
                            onFailure = { err ->
                                endpointError = err.message
                            },
                        )
                    }) { Text("Save Endpoint") }
                    if (state.tunnelSettings.endpointOverride != null) {
                        OutlinedButton(onClick = {
                            viewModel.updateTunnelSettings { it.copy(endpointOverride = null) }
                            editingEndpoint = false
                        }) { Text("Use Profile Default") }
                    }
                    TextButton(onClick = { editingEndpoint = false }) { Text("Cancel") }
                }
            } else {
                OutlinedButton(onClick = {
                    endpointDraft = activeEp
                    editingEndpoint = true
                }) {
                    Text("Change Hub Endpoint")
                }
            }

            KeyValueRow("Addresses", profile.addressesWithoutPrefix.joinToString("\n"), mono = true)
            KeyValueRow("Mesh Prefixes", profile.meshPrefixes.joinToString("\n"), mono = true)
            profile.hubAddress?.let { KeyValueRow("Hub Mesh IP", it, mono = true) }
            KeyValueRow("Hub Public Key", profile.peerPublicKey, mono = true, stacked = true)
            profile.devicePublicKey?.let {
                KeyValueRow("This Device's Public Key", it, mono = true, stacked = true)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Connect on $deviceNoun boot", fontWeight = FontWeight.Medium)
                    Text(
                        text = "Starts the tunnel automatically after restart once unlocked.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.tunnelSettings.connectOnBoot,
                    onCheckedChange = { enabled ->
                        viewModel.updateTunnelSettings { it.copy(connectOnBoot = enabled) }
                        if (enabled && state.liveTunnel.phase == HopakVpnService.TunnelPhase.DISCONNECTED) {
                            onReconnect()
                        }
                    },
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = { viewModel.openProfileImport(replacing = true) },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Filled.SwapHoriz, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Replace")
                }
                OutlinedButton(
                    onClick = { confirmRemove = true },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Filled.DeleteOutline, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                    Spacer(Modifier.width(6.dp))
                    Text("Remove", color = MaterialTheme.colorScheme.error)
                }
            }
        } else {
            Button(
                onClick = { viewModel.openProfileImport(replacing = false) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = HopakColors.AccentProminentFill,
                    contentColor = Color.White,
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().height(50.dp),
            ) {
                Icon(Icons.Filled.AddCircleOutline, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Add Spoke Profile")
            }
        }
    }

    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text("Remove Spoke Profile?") },
            text = {
                Text("Hopak will disconnect the active VPN session and erase the sealed profile from AndroidKeyStore storage.")
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = {
                        confirmRemove = false
                        viewModel.removeSpokeProfile()
                    },
                ) { Text("Remove") }
            },
            dismissButton = {
                TextButton(onClick = { confirmRemove = false }) { Text("Cancel") }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProtocolAndPqcCard(
    state: AppUiState,
    viewModel: HopakViewModel,
    onReconnect: () -> Unit,
) {
    val s = state.tunnelSettings
    var portDraft by remember(s.quicPort) { mutableStateOf(s.quicPort.toString()) }

    SectionCard(
        title = "Tunnel Protocol, PQC & Certificate Identity",
        subtitle = "Primary: CNSA 2.0 QUIC PQC + X.509 ML-DSA mTLS (`hopak-quinn`). WireGuard (`GotaTun`) remains available as fallback.",
    ) {
        Text("Active Data-Plane Backend", style = MaterialTheme.typography.labelLarge)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            if (s.protocols != TunnelSettings.PROTOCOLS_WIREGUARD) {
                FilterChip(
                    selected = s.backend == TunnelSettings.BACKEND_QUINN,
                    onClick = { viewModel.updateTunnelSettings { it.copy(backend = TunnelSettings.BACKEND_QUINN) } },
                    label = { Text("QUIC PQC · X.509 (Primary)") },
                )
            }
            if (s.protocols != TunnelSettings.PROTOCOLS_QUINN) {
                FilterChip(
                    selected = s.backend == TunnelSettings.BACKEND_WIREGUARD,
                    onClick = { viewModel.updateTunnelSettings { it.copy(backend = TunnelSettings.BACKEND_WIREGUARD) } },
                    label = { Text("WireGuard (Fallback)") },
                )
            }
        }

        Text("Supported Protocols", style = MaterialTheme.typography.labelLarge)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            FilterChip(
                selected = s.protocols == TunnelSettings.PROTOCOLS_BOTH,
                onClick = { viewModel.updateTunnelSettings { it.copy(protocols = TunnelSettings.PROTOCOLS_BOTH) } },
                label = { Text("QUIC PQC + WireGuard") },
            )
            FilterChip(
                selected = s.protocols == TunnelSettings.PROTOCOLS_QUINN,
                onClick = {
                    viewModel.updateTunnelSettings {
                        it.copy(
                            protocols = TunnelSettings.PROTOCOLS_QUINN,
                            backend = TunnelSettings.BACKEND_QUINN,
                        )
                    }
                },
                label = { Text("QUIC PQC only") },
            )
            FilterChip(
                selected = s.protocols == TunnelSettings.PROTOCOLS_WIREGUARD,
                onClick = {
                    viewModel.updateTunnelSettings {
                        it.copy(
                            protocols = TunnelSettings.PROTOCOLS_WIREGUARD,
                            backend = TunnelSettings.BACKEND_WIREGUARD,
                        )
                    }
                },
                label = { Text("WireGuard fallback only") },
            )
        }

        if (s.isQuinn) {
            Text("Certificate Identity Mode (X.509 ML-DSA)", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                FilterChip(
                    selected = s.certMode == TunnelSettings.CERT_SELF_ISSUED,
                    onClick = { viewModel.updateTunnelSettings { it.copy(certMode = TunnelSettings.CERT_SELF_ISSUED) } },
                    label = { Text("Self-issued X.509 (Roster SPKI)") },
                )
                FilterChip(
                    selected = s.certMode == TunnelSettings.CERT_OWNER_CA,
                    onClick = { viewModel.updateTunnelSettings { it.copy(certMode = TunnelSettings.CERT_OWNER_CA) } },
                    label = { Text("Owner CA X.509 (ML-DSA Chain)") },
                )
            }

            OutlinedTextField(
                value = portDraft,
                onValueChange = { raw ->
                    portDraft = raw
                    raw.toIntOrNull()?.takeIf { it in 1..65535 }?.let { validPort ->
                        viewModel.updateTunnelSettings { it.copy(quicPort = validPort) }
                    }
                },
                label = { Text("QUIC Gateway UDP Port") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            Text("Post-Quantum Key Exchange (KEM)", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                FilterChip(
                    selected = s.pqKem == TunnelSettings.KEM_MLKEM1024,
                    onClick = { viewModel.updateTunnelSettings { it.copy(pqKem = TunnelSettings.KEM_MLKEM1024) } },
                    label = { Text("ML-KEM-1024 (CNSA 2.0)") },
                )
                FilterChip(
                    selected = s.pqKem == TunnelSettings.KEM_X25519_MLKEM768,
                    onClick = { viewModel.updateTunnelSettings { it.copy(pqKem = TunnelSettings.KEM_X25519_MLKEM768) } },
                    label = { Text("X25519 + ML-KEM-768") },
                )
            }

            Text("Post-Quantum Signatures", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                FilterChip(
                    selected = s.pqSig == TunnelSettings.SIG_MLDSA87,
                    onClick = { viewModel.updateTunnelSettings { it.copy(pqSig = TunnelSettings.SIG_MLDSA87) } },
                    label = { Text("ML-DSA-87 (CNSA 2.0)") },
                )
                FilterChip(
                    selected = s.pqSig == TunnelSettings.SIG_MLDSA65,
                    onClick = { viewModel.updateTunnelSettings { it.copy(pqSig = TunnelSettings.SIG_MLDSA65) } },
                    label = { Text("ML-DSA-65") },
                )
            }

            Text("Congestion Control", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                FilterChip(
                    selected = s.congestion == TunnelSettings.CONGESTION_UNCONSTRAINED,
                    onClick = { viewModel.updateTunnelSettings { it.copy(congestion = TunnelSettings.CONGESTION_UNCONSTRAINED) } },
                    label = { Text("Unconstrained") },
                )
                FilterChip(
                    selected = s.congestion == TunnelSettings.CONGESTION_BBR,
                    onClick = { viewModel.updateTunnelSettings { it.copy(congestion = TunnelSettings.CONGESTION_BBR) } },
                    label = { Text("BBR") },
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Require Hardware RoT (SPV)", fontWeight = FontWeight.Medium)
                    Text(
                        text = "Reject gateways without a hardware Root of Trust (TPM 2.0, Secure Enclave, StrongBox, or HSM).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = s.spvRequireHardwareRot,
                    onCheckedChange = { enabled ->
                        viewModel.updateTunnelSettings { it.copy(spvRequireHardwareRot = enabled) }
                    },
                )
            }
        }

        if (state.liveTunnel.phase == HopakVpnService.TunnelPhase.CONNECTED) {
            OutlinedButton(
                onClick = onReconnect,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Filled.Refresh, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Reconnect Tunnel with Updated Protocol Settings")
            }
        }
    }
}

@Composable
private fun BuildAndHardwareCard(state: AppUiState) {
    SectionCard(title = "Build & Hardware Environment") {
        KeyValueRow("Application ID", BuildConfig.APPLICATION_ID, mono = true)
        KeyValueRow("Version", "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", mono = true)
        KeyValueRow("Android Platform", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
        KeyValueRow("Native ABI", Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a", mono = true)
        KeyValueRow("Keystore Security", state.keystoreTier.label)
    }
}
