package org.hopak.app.ui

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.hopak.app.model.AppUiState
import org.hopak.app.model.DiagnosticCheck
import org.hopak.app.model.HopakViewModel
import org.hopak.app.model.JoinTokenCheckResult
import org.hopak.app.ui.theme.HopakColors
import java.util.Locale

/**
 * Adaptive two-pane Diagnostics screen (`ios/Sources/Hopak/Views/DiagnosticsView.swift` counterpart):
 * displays platform & Hardware Keystore checks, native/JVM memory headroom, Rust engine drop/error
 * counters, and zero-secret report sharing.
 */
@Composable
fun DiagnosticsScreen(
    state: AppUiState,
    isTwoPane: Boolean,
    viewModel: HopakViewModel,
) {
    val context = LocalContext.current
    val shareReport: () -> Unit = {
        val text = viewModel.buildDiagnosticsShareText(state)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Hopak Android Diagnostics")
            putExtra(Intent.EXTRA_TEXT, text)
        }
        context.startActivity(Intent.createChooser(send, "Share Hopak Diagnostics"))
    }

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
                DiagnosticsChecksCard(
                    checks = state.diagnosticsChecks,
                    lastFailure = state.liveTunnel.lastFailure,
                    onRefresh = viewModel::refreshDiagnostics,
                )
                MemoryBudgetCard(state = state)
            }
            Column(
                modifier = Modifier
                    .weight(1.1f)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                RustEngineTelemetryCard(state = state)
                JoinTokenInspectorCard(state = state, viewModel = viewModel)
                ShareDiagnosticsCard(onShare = shareReport)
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
            DiagnosticsChecksCard(
                checks = state.diagnosticsChecks,
                lastFailure = state.liveTunnel.lastFailure,
                onRefresh = viewModel::refreshDiagnostics,
            )
            MemoryBudgetCard(state = state)
            RustEngineTelemetryCard(state = state)
            JoinTokenInspectorCard(state = state, viewModel = viewModel)
            ShareDiagnosticsCard(onShare = shareReport)
        }
    }
}

@Composable
private fun DiagnosticsChecksCard(
    checks: List<DiagnosticCheck>,
    lastFailure: String?,
    onRefresh: () -> Unit,
) {
    SectionCard(
        title = "Platform & Security Self-Checks",
        subtitle = "JNI, Hardware Keystore, VpnService & kernel route loop guard",
        trailingBadge = {
            OutlinedButton(onClick = onRefresh) {
                Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Re-check")
            }
        },
    ) {
        if (lastFailure != null) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Icon(Icons.Filled.Warning, contentDescription = null, tint = HopakColors.CautionFill)
                Column {
                    Text("Last Failure", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
                    Text(lastFailure, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        checks.forEach { check ->
            val (icon, tint) = when {
                check.passed && !check.warning -> Icons.Filled.CheckCircle to HopakColors.PositiveFill
                check.warning -> Icons.Filled.Warning to HopakColors.CautionFill
                else -> Icons.Filled.Error to HopakColors.DangerFill
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = tint,
                    modifier = Modifier.padding(top = 2.dp).size(20.dp),
                )
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = check.title,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = check.detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun MemoryBudgetCard(state: AppUiState) {
    val mem = state.memory
    SectionCard(
        title = "Process & Native Engine Memory",
        footer = "Hopak's Rust spoke engine copies received datagrams into exact-size buffers rather than 4 KiB pools so sustained floods stay compact.",
    ) {
        if (mem != null) {
            val budgetRatio = (mem.nativeHeapMiB / 64.0).toFloat().coerceIn(0.02f, 1f)
            LinearProgressIndicator(
                progress = { budgetRatio },
                color = if (mem.nativeHeapMiB < 40.0) HopakColors.PositiveFill else HopakColors.CautionFill,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(10.dp)
                    .clip(RoundedCornerShape(999.dp)),
            )
            KeyValueRow("Native Heap (Rust + NDK)", String.format(Locale.US, "%.1f MiB", mem.nativeHeapMiB), mono = true)
            KeyValueRow("Managed JVM Heap", String.format(Locale.US, "%.1f MiB", mem.jvmUsedMiB), mono = true)
            KeyValueRow("Total Proportional Set (PSS)", String.format(Locale.US, "%.1f MiB", mem.totalPssMiB), mono = true)
        } else {
            Text("Sampling memory…", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun RustEngineTelemetryCard(state: AppUiState) {
    val engine = state.liveTunnel.engine ?: state.idleEngineStatus
    SectionCard(
        title = "Rust Tunnel Engine Counters",
        subtitle = "Direct snapshot from `hpk_spoke_status()`",
    ) {
        if (engine != null) {
            KeyValueRow("Engine State", engine.state.replaceFirstChar { it.uppercase() })
            KeyValueRow("Compiled Backends", engine.compiledBackends ?: "both", mono = true)
            engine.backend?.let {
                KeyValueRow("Active Backend", if (it == "quinn") "QUIC PQC · X.509 mTLS (Primary)" else "WireGuard · GotaTun (Fallback)")
            }
            engine.certMode?.let { KeyValueRow("Certificate Mode", it, mono = true) }
            engine.pqKem?.let { KeyValueRow("Post-Quantum KEM", it, mono = true) }
            engine.pqSig?.let { KeyValueRow("Post-Quantum Signature", it, mono = true) }
            engine.localPort?.let { KeyValueRow("Local UDP Port", it.toString(), mono = true) }
            engine.lastError?.let { KeyValueRow("Last Engine Error", it, stacked = true) }

            val drops = engine.drops
            if (drops != null) {
                KeyValueRow("TUN write drops", drops.tunWrite.toString(), mono = true)
                KeyValueRow("UDP send drops", drops.udpSend.toString(), mono = true)
                KeyValueRow("Invalid UDP datagrams dropped", drops.udpRecvInvalid.toString(), mono = true)
            }
            val errors = engine.errors
            if (errors != null) {
                KeyValueRow("TUN errors", errors.tun.toString(), mono = true)
                KeyValueRow("Malformed IP packets", errors.tunMalformed.toString(), mono = true)
                KeyValueRow("UDP socket errors", errors.udp.toString(), mono = true)
            }
        } else {
            Text("Native Rust status unavailable.", color = MaterialTheme.colorScheme.error)
        }
    }
}

@Composable
private fun JoinTokenInspectorCard(
    state: AppUiState,
    viewModel: HopakViewModel,
) {
    SectionCard(
        title = "Server Join Token Inspector (`hopak-ffi`)",
        subtitle = "Inspects `hpk1.…` Linux server join tokens (`sudo hopak join`) without redeeming them",
        footer = "Note: `hpk1` tokens enroll full Linux mesh servers. To connect an Android phone or tablet, run `sudo hopak admin device add <name>` on your hub.",
    ) {
        OutlinedTextField(
            value = state.joinTokenInput,
            onValueChange = viewModel::updateJoinTokenInput,
            label = { Text("Paste hpk1.… server join token") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedButton(
            onClick = viewModel::inspectJoinToken,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Inspect Token via Rust Core")
        }
        when (val res = state.joinTokenResult) {
            is JoinTokenCheckResult.Valid -> {
                val dto = res.summary
                KeyValueRow("Validation", "Valid Hopak Enrolment Token")
                dto.nodeId?.let { KeyValueRow("Assigned Node ID", it.toString(), mono = true) }
                dto.rosterSerial?.let { KeyValueRow("Roster Serial", "#$it", mono = true) }
                dto.meshId?.let { KeyValueRow("Mesh ID", it.take(24) + "…", mono = true) }
            }
            is JoinTokenCheckResult.Rejected -> {
                Text(
                    text = res.reason,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            null -> Unit
        }
    }
}

@Composable
private fun ShareDiagnosticsCard(onShare: () -> Unit) {
    SectionCard(
        title = "Export Diagnostics Report",
        footer = "Contains zero private keys, preshared keys, or join tokens.",
    ) {
        Button(
            onClick = onShare,
            colors = ButtonDefaults.buttonColors(
                containerColor = HopakColors.AccentProminentFill,
                contentColor = Color.White,
            ),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp),
        ) {
            Icon(Icons.Filled.Share, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("Share Diagnostics Report")
        }
    }
}
