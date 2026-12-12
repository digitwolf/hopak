package org.hopak.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddLink
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.hopak.app.model.AppUiState
import org.hopak.app.model.SpokeProfile
import org.hopak.app.ui.theme.HopakColors
import org.hopak.app.vpn.HopakVpnService

/**
 * Adaptive Status screen (`ios/Sources/Hopak/Views/StatusView.swift` counterpart):
 * renders a balanced two-pane tablet dashboard on `width >= 600dp` (`800dp x 1280dp` on SM-T638U)
 * and a single scrollable column on compact phones.
 */
@Composable
fun StatusScreen(
    state: AppUiState,
    isTwoPane: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenImport: () -> Unit,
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
                StatusHeroCard(
                    state = state,
                    onConnect = onConnect,
                    onDisconnect = onDisconnect,
                    onOpenImport = onOpenImport,
                )
                HubSummaryCard(state = state, isTablet = true)
            }
            Column(
                modifier = Modifier
                    .weight(1.12f)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                val profile = state.profile
                if (profile != null) {
                    LiveConnectionCard(state = state, profile = profile, isTablet = true)
                } else {
                    OnboardingQuickStartCard(state = state, isTablet = true, onOpenImport = onOpenImport)
                }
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
            StatusHeroCard(
                state = state,
                onConnect = onConnect,
                onDisconnect = onDisconnect,
                onOpenImport = onOpenImport,
            )
            val profile = state.profile
            if (profile != null) {
                LiveConnectionCard(state = state, profile = profile, isTablet = false)
            } else {
                OnboardingQuickStartCard(state = state, isTablet = false, onOpenImport = onOpenImport)
            }
            HubSummaryCard(state = state, isTablet = false)
        }
    }
}

@Composable
private fun StatusHeroCard(
    state: AppUiState,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenImport: () -> Unit,
) {
    val phase = state.liveTunnel.phase
    val hasProfile = state.profile != null

    val (circleColor, icon, headline, subtitle) = when {
        !hasProfile -> HeroVisual(
            color = HopakColors.AccentProminentFill,
            icon = Icons.Filled.Shield,
            headline = "Welcome to Hopak",
            subtitle = "Private WireGuard & Post-Quantum QUIC mesh VPN—no cloud account and zero vendor key custody.",
        )
        phase == HopakVpnService.TunnelPhase.CONNECTED -> {
            val eng = state.liveTunnel.engine
            val proto = if ((eng?.backend ?: state.tunnelSettings.backend) == "quinn") {
                "Post-Quantum QUIC (ML-KEM-1024 · ML-DSA-87)"
            } else {
                "WireGuard (GotaTun Userspace)"
            }
            HeroVisual(
                color = HopakColors.PositiveFill,
                icon = Icons.Filled.CheckCircle,
                headline = "Connected to Mesh",
                subtitle = proto,
            )
        }
        phase == HopakVpnService.TunnelPhase.CONNECTING -> HeroVisual(
            color = HopakColors.CautionFill,
            icon = Icons.Filled.Sync,
            headline = "Establishing Tunnel…",
            subtitle = "Resolving hub endpoint and starting Rust engine…",
        )
        phase == HopakVpnService.TunnelPhase.DISCONNECTING -> HeroVisual(
            color = HopakColors.CautionFill,
            icon = Icons.Filled.Sync,
            headline = "Disconnecting…",
            subtitle = "Stopping engine and closing TUN interface…",
        )
        else -> HeroVisual(
            color = MaterialTheme.colorScheme.secondary,
            icon = Icons.Filled.PowerSettingsNew,
            headline = "Disconnected",
            subtitle = if (state.profile.isFullTunnel) {
                "Ready · Full-tunnel internet exit & mesh routes configured"
            } else {
                "Ready · Split-tunnel mesh routes (${state.profile.meshPrefixes.joinToString(", ")})"
            },
        )
    }

    Card(
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(CircleShape)
                        .background(circleColor),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(30.dp),
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = headline,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            state.liveTunnel.lastFailure?.let { err ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.errorContainer)
                        .padding(12.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Filled.Warning,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                    )
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }

            if (!hasProfile) {
                Button(
                    onClick = onOpenImport,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = HopakColors.AccentProminentFill,
                        contentColor = Color.White,
                    ),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(54.dp),
                ) {
                    Icon(Icons.Filled.QrCodeScanner, contentDescription = null)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "Add Spoke Profile",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            } else if (phase == HopakVpnService.TunnelPhase.CONNECTED || phase == HopakVpnService.TunnelPhase.CONNECTING) {
                OutlinedButton(
                    onClick = onDisconnect,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(54.dp),
                ) {
                    Icon(Icons.Filled.PowerSettingsNew, contentDescription = null)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "Disconnect Tunnel",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            } else {
                Button(
                    onClick = onConnect,
                    enabled = phase != HopakVpnService.TunnelPhase.DISCONNECTING,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = HopakColors.AccentProminentFill,
                        contentColor = Color.White,
                    ),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(54.dp),
                ) {
                    Icon(Icons.Filled.PowerSettingsNew, contentDescription = null)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "Connect to Mesh",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
private fun LiveConnectionCard(state: AppUiState, profile: SpokeProfile, isTablet: Boolean) {
    val live = state.liveTunnel
    val eng = live.engine
    val effectiveEndpoint = state.tunnelSettings.endpointOverride ?: profile.endpoint
    val deviceNoun = if (isTablet) "tablet" else "phone"

    SectionCard(
        title = "Connection & Mesh Topology",
        subtitle = if (live.phase == HopakVpnService.TunnelPhase.CONNECTED) {
            "Live telemetry polled from Rust spoke engine every 2 seconds"
        } else {
            "Configured spoke parameters from sealed profile"
        },
    ) {
        if (live.phase == HopakVpnService.TunnelPhase.CONNECTED && eng != null) {
            val protoValue = if (eng.backend == "quinn") "QUIC PQC" else "WireGuard (Fallback)"
            val protoSecondary = if (eng.backend == "quinn") {
                val kem = if (eng.pqKem == "x25519-mlkem768") "X25519+ML-KEM-768" else "ML-KEM-1024"
                val sig = if (eng.pqSig == "mldsa65") "ML-DSA-65" else "ML-DSA-87"
                val mode = if (eng.certMode == "owner-ca") "Owner CA X.509" else "Self-issued X.509"
                "$kem · $sig · $mode"
            } else {
                null
            }
            KeyValueRow("Protocol", protoValue, secondary = protoSecondary)

            val carrierLabel = when (eng.peerCarrier?.lowercase()) {
                "tcp" -> "TCP/443 Stealth Fallback"
                "udp" -> "UDP Direct"
                else -> if (eng.backend == "wireguard") "UDP Direct" else "UDP (Auto TCP/443 Fallback)"
            }
            KeyValueRow("Transport carrier", carrierLabel)

            if (eng.peerRot != null || eng.peerOs != null || eng.peerAttestation != null || eng.peerEpoch != null) {
                val rotText = eng.peerRot?.uppercase() ?: "unknown"
                val osText = eng.peerOs ?: "unknown OS"
                val detailParts = buildList {
                    eng.peerAttestation?.let { add(it) }
                    eng.peerEpoch?.let { add("epoch $it") }
                    if (eng.spvRequireHardwareRot) add("Hardware RoT required")
                }
                KeyValueRow(
                    label = "Gateway SPV posture",
                    value = "$rotText · $osText",
                    secondary = detailParts.takeIf { it.isNotEmpty() }?.joinToString(" · "),
                )
            } else if (eng.spvRequireHardwareRot) {
                KeyValueRow(
                    label = "SPV posture policy",
                    value = "Hardware RoT required",
                )
            }

            eng.lastPostureRejection?.let { rej ->
                val reported = listOfNotNull(
                    rej.peerRot?.let { "RoT: $it" },
                    rej.peerOs?.let { "OS: $it" },
                ).joinToString(" · ")
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.errorContainer)
                        .padding(10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Icon(
                        imageVector = Icons.Filled.Warning,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(18.dp).padding(top = 2.dp),
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Gateway rejected by Security Posture Policy (SPV)",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                        Text(
                            text = buildString {
                                append(rej.violation)
                                if (reported.isNotEmpty()) {
                                    append(" ($reported).")
                                }
                                append(" Adjust \"Require Hardware RoT\" in Settings or enroll the hub with a hardware-backed certificate.")
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
            }

            live.connectedSinceEpochMs?.let { sinceMs ->
                val uptimeSecs = (System.currentTimeMillis() - sinceMs) / 1000L
                KeyValueRow("Session uptime", Formatters.durationShort(uptimeSecs), mono = true)
            }

            val handshakeText = when {
                eng.handshakeAgeSeconds != null -> Formatters.ageShort(eng.handshakeAgeSeconds)
                live.hadSessionThisConnection -> "Session lapsed, re-initiating…"
                else -> "Awaiting hub response…"
            }
            KeyValueRow("Latest handshake", handshakeText)

            val stalledNoHandshake = eng.handshakeAgeSeconds == null &&
                eng.lastPostureRejection == null &&
                !live.hadSessionThisConnection &&
                live.connectedSinceEpochMs != null &&
                (System.currentTimeMillis() - live.connectedSinceEpochMs) > 15_000L
            if (stalledNoHandshake) {
                val activePort = if (eng.backend == "quinn") {
                    state.tunnelSettings.quicPort.toString()
                } else {
                    effectiveEndpoint.substringAfterLast(':', "51820")
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Icon(
                        imageVector = Icons.Filled.Warning,
                        contentDescription = null,
                        tint = HopakColors.CautionFill,
                        modifier = Modifier.size(18.dp).padding(top = 2.dp),
                    )
                    Text(
                        text = "No handshake yet over $protoValue. Verify the hub endpoint, confirm your router forwards UDP port $activePort to the hub, or issue a profile with --lan-endpoint when on the same home Wi-Fi.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            KeyValueRow("Received", Formatters.bytesBinary(eng.rxBytes), mono = true)
            KeyValueRow("Sent", Formatters.bytesBinary(eng.txBytes), mono = true)
            eng.localPort?.let { port ->
                KeyValueRow("Local UDP port", port.toString(), mono = true)
            }
        } else {
            Text(
                text = "Connect to view live handshake age and encrypted packet counters.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        val resolvedNote = live.resolvedEndpoint?.takeIf { it != effectiveEndpoint }?.let { "Resolved to $it" }
        KeyValueRow(
            label = "Endpoint",
            value = effectiveEndpoint,
            mono = true,
            secondary = resolvedNote,
        )
        profile.lanEndpoint?.let { lanEp ->
            KeyValueRow(
                label = "Home Wi-Fi LAN endpoint",
                value = lanEp,
                mono = true,
                secondary = "Preferred automatically on Wi-Fi with WAN fallback",
            )
        }
        KeyValueRow(
            label = if (profile.addressesWithoutPrefix.size == 1) "This $deviceNoun" else "This ${deviceNoun}'s addresses",
            value = profile.addressesWithoutPrefix.joinToString("\n"),
            mono = true,
        )
        KeyValueRow(
            label = "Mesh prefixes",
            value = profile.meshPrefixes.joinToString("\n"),
            mono = true,
        )
        KeyValueRow(
            label = "Traffic mode",
            value = if (profile.isFullTunnel) "Full tunnel (Internet exit via hub)" else "Split tunnel (Mesh prefixes only)",
        )
        KeyValueRow("MTU", "${profile.mtu} bytes", mono = true)
    }
}

@Composable
private fun OnboardingQuickStartCard(
    state: AppUiState,
    isTablet: Boolean,
    onOpenImport: () -> Unit,
) {
    val eng = state.idleEngineStatus
    val deviceNoun = if (isTablet) "tablet" else "phone"
    SectionCard(
        title = "Get Started in 2 Steps",
        subtitle = "Shared Rust core + Android Hardware Keystore",
        footer = "Scanning QR is safest: the profile holds this ${deviceNoun}'s private key and is sealed immediately inside AndroidKeyStore.",
    ) {
        Text(
            text = "1. Already have a Linux Hopak hub? Issue a profile for this $deviceNoun:",
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant)
                .padding(12.dp),
        ) {
            Text(
                text = "sudo hopak admin device add my-$deviceNoun",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
            )
        }
        Text(
            text = "2. Scan the QR code printed in your terminal (or paste/import the `.conf` file). Don't have a hub yet? Create one on Ubuntu/Debian in three commands:",
            style = MaterialTheme.typography.bodySmall,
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
                text = "sudo hopak admin init --name hub --endpoint vpn.example.net\nsudo hopak setup --ufw\nsudo hopak admin device add my-$deviceNoun",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
            )
        }

        KeyValueRow(
            label = "Native Rust Core",
            value = if (eng != null) "Ready (${eng.compiledBackends ?: "both"}: WireGuard + QUIC PQC)" else "Checking…",
        )
        KeyValueRow(
            label = "Keystore Backing",
            value = state.keystoreTier.label,
        )

        OutlinedButton(
            onClick = onOpenImport,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
        ) {
            Icon(Icons.Filled.AddLink, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("Scan QR, Paste Text, or Import .conf")
        }
    }
}

@Composable
private fun HubSummaryCard(state: AppUiState, isTablet: Boolean) {
    val profile = state.profile
    val hubIp = profile?.hubAddress
    val deviceNoun = if (isTablet) "tablet" else "phone"
    val headline = when {
        profile == null -> "No hub configured yet"
        hubIp == null -> "Hub mesh IPv4 not derived"
        else -> "Your hub is $hubIp"
    }
    val detail = when {
        profile == null -> "Once you import a spoke profile, your hub's mesh address and internet-exit mode appear here."
        hubIp == null -> "This profile routes IPv6 mesh prefixes only."
        state.liveTunnel.phase == HopakVpnService.TunnelPhase.CONNECTED &&
            state.liveTunnel.engine?.handshakeAgeSeconds != null ->
            "Handshake active — SSH, mTLS Admin (`https://$hubIp:8443`), and mesh services are reachable."
        state.liveTunnel.phase == HopakVpnService.TunnelPhase.CONNECTED ->
            "Tunnel interface is up; awaiting first handshake with $hubIp."
        else -> "Connect above, then SSH or open the Admin tab to manage $hubIp."
    }

    SectionCard(
        title = "Hub Gateway",
        footer = if (profile?.isFullTunnel == true) {
            "Internet exit is enabled: all $deviceNoun IPv4 & IPv6 traffic routes through your hub while outer hub datagrams bypass tun0 via kernel route exclusion."
        } else {
            "Spoke mode connects to your hub's gateway (`hpk-gw0`), keeping local LAN and internet traffic direct unless routed into the mesh."
        },
    ) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = Icons.Filled.Dns,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(top = 2.dp),
            )
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = headline,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

private data class HeroVisual(
    val color: Color,
    val icon: androidx.compose.ui.graphics.vector.ImageVector,
    val headline: String,
    val subtitle: String,
)
