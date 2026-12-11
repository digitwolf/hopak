package org.hopak.app.ui.admin

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.hopak.app.model.AdminBridge
import org.hopak.app.model.AdminController
import org.hopak.app.model.AdminHubConfigSnapshot
import org.hopak.app.model.AdminHubMemberConfig
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.AdminUiState
import org.hopak.app.model.canManageRuntimeEdge
import org.hopak.app.ui.KeyValueRow
import org.hopak.app.ui.SectionCard
import org.hopak.app.ui.TagBadge
import org.hopak.app.ui.theme.HopakColors

// MARK: - Section 3: Hub & Connections + Home Edge Shield

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminHubSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    val cfg = admin.hubConfig
    var editingMember by remember { mutableStateOf<AdminHubMemberConfig?>(null) }
    var pendingRekeyPhase by remember { mutableStateOf<String?>(null) }
    var showEdgePanel by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        if (cfg == null) {
            SectionCard(title = "Hub & Connections") {
                Text(
                    text = "Hub configuration not loaded yet. Pull/tap Refresh from Overview.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            return
        }

        // Toggle between Hub Settings and Home Edge Shield sub-workspace
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = !showEdgePanel,
                onClick = { showEdgePanel = false },
                label = { Text("Hub, Tunnel & Rekey") },
            )
            FilterChip(
                selected = showEdgePanel,
                onClick = { showEdgePanel = true },
                label = { Text("Home Edge Shield (${cfg.edgeSettings.mode})") },
            )
        }

        if (showEdgePanel) {
            AdminEdgeSubPanel(admin = admin, cfg = cfg, ctrl = ctrl)
        } else {
            if (!cfg.initialised && admin.has(AdminPermission.NODES)) {
                HubInitJoinCards(tpmAvailable = cfg.tpmAvailable, busy = admin.isLoading, ctrl = ctrl)
            }

            SectionCard(title = "Local Hub Identity") {
                KeyValueRow("Hub Name", cfg.hubName ?: "-")
                KeyValueRow("Mesh CIDR", cfg.mesh4 ?: "-", mono = true)
                KeyValueRow("DNS Suffix", cfg.dnsSuffix, mono = true)
                KeyValueRow("Roster Serial", cfg.rosterSerial?.let { "#$it" } ?: "-", mono = true)
                KeyValueRow("Authority Custody", cfg.authorityCustody ?: "-")
                cfg.authorityAlgorithm?.takeIf { it.isNotBlank() }?.let {
                    KeyValueRow("Authority Algorithm", it, mono = true)
                }
                KeyValueRow("Compiled Backends", cfg.tunnel.compiledBackends, mono = true)
            }

            SectionCard(title = "Mesh Nodes & Endpoints (${cfg.members.size})") {
                if (cfg.members.isEmpty()) {
                    Text("No mesh members found.", style = MaterialTheme.typography.bodySmall)
                } else {
                    cfg.members.forEach { member ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Text(member.name, fontWeight = FontWeight.SemiBold)
                                    if (member.isSelf) {
                                        TagBadge("This Hub", HopakColors.AccentProminentFill)
                                    }
                                }
                                Text(
                                    member.app4 ?: "-",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            if (member.roles.isNotEmpty()) {
                                Text(
                                    "Roles: ${member.roles.joinToString(", ")}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (member.tags.isNotEmpty()) {
                                Text(
                                    "Tags: ${member.tags.joinToString(", ")}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            member.liveEndpoint?.let { ep ->
                                Text(
                                    "Live: $ep (${member.path ?: "-"})",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                            if (admin.has(AdminPermission.NODES)) {
                                OutlinedButton(onClick = { editingMember = member }) {
                                    Text("Edit Roles, Tags & Endpoints")
                                }
                            }
                        }
                    }
                }
            }

            HubNetcheckCard(admin = admin, ctrl = ctrl)
            HubTunnelConfigCard(admin = admin, cfg = cfg, ctrl = ctrl)
            HubRekeyCard(admin = admin, cfg = cfg, onRequestRekey = { pendingRekeyPhase = it })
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

    pendingRekeyPhase?.let { phase ->
        AlertDialog(
            onDismissRequest = { pendingRekeyPhase = null },
            title = { Text("Run Mesh Key Rekey: $phase?") },
            text = { Text("Updates the shared tunnel key across all mesh peers in the signed roster.") },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = {
                        pendingRekeyPhase = null
                        ctrl.hubRekey(phase, force = false)
                    },
                ) { Text("Run $phase") }
            },
            dismissButton = {
                TextButton(onClick = { pendingRekeyPhase = null }) { Text("Cancel") }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HubInitJoinCards(
    tpmAvailable: Boolean,
    busy: Boolean,
    ctrl: AdminController,
) {
    var name by remember { mutableStateOf("hub-1") }
    var endpoint by remember { mutableStateOf("") }
    var custody by remember { mutableStateOf(if (tpmAvailable) "tpm_pcr_only" else "software") }
    var passphrase by remember { mutableStateOf("") }
    var joinToken by remember { mutableStateOf("") }

    SectionCard(title = "Initialize New Mesh Hub") {
        OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Hub name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = endpoint, onValueChange = { endpoint = it }, label = { Text("Public endpoint (host:port)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (tpmAvailable) {
                FilterChip(selected = custody == "tpm_pcr_only", onClick = { custody = "tpm_pcr_only" }, label = { Text("TPM PCR-only") })
                FilterChip(selected = custody == "tpm_pin", onClick = { custody = "tpm_pin" }, label = { Text("TPM + PIN") })
            }
            FilterChip(selected = custody == "software", onClick = { custody = "software" }, label = { Text("Software v2") })
        }
        if (custody != "tpm_pcr_only") {
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it },
                label = { Text(if (custody == "tpm_pin") "TPM PIN (min 8 chars)" else "Authority Passphrase") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        Button(
            enabled = name.isNotBlank() && endpoint.isNotBlank() && !busy,
            onClick = {
                val p = passphrase
                passphrase = ""
                ctrl.hubInit(name.trim(), endpoint.trim(), custody, p)
            },
        ) { Text("Initialize Hub") }
    }

    SectionCard(title = "Or Join Existing Mesh") {
        OutlinedTextField(value = joinToken, onValueChange = { joinToken = it }, label = { Text("Join token (hpk1. / hpk2.)") }, modifier = Modifier.fillMaxWidth())
        Button(
            enabled = joinToken.isNotBlank() && !busy,
            onClick = {
                val t = joinToken.trim()
                joinToken = ""
                ctrl.hubJoin(t)
            },
        ) { Text("Start Hub Join") }
    }
}

@Composable
private fun HubNetcheckCard(admin: AdminUiState, ctrl: AdminController) {
    var probes by remember { mutableStateOf("") }
    SectionCard(title = "UDP Netcheck (NAT & Reachability)") {
        OutlinedTextField(
            value = probes,
            onValueChange = { probes = it },
            label = { Text("Optional probes (CSV host:port)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedButton(
            enabled = !admin.isLoading,
            onClick = { ctrl.runNetcheck(AdminBridge.parseCsv(probes)) },
        ) { Text("Run UDP Netcheck") }
        admin.netcheckOutput?.takeIf { it.isNotBlank() }?.let { out ->
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .padding(10.dp),
            ) {
                Text(out, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HubTunnelConfigCard(
    admin: AdminUiState,
    cfg: AdminHubConfigSnapshot,
    ctrl: AdminController,
) {
    val t = cfg.tunnel
    val editable = admin.has(AdminPermission.NODES)
    var backend by remember(t) { mutableStateOf(t.backend) }
    var gwBackend by remember(t) { mutableStateOf(t.gwBackend) }
    var protocols by remember(t) { mutableStateOf(t.protocols) }
    var certMode by remember(t) { mutableStateOf(t.certMode) }
    var quicPort by remember(t) { mutableStateOf(t.quicPort.toString()) }
    var gwQuicPort by remember(t) { mutableStateOf(t.gwQuicPort.toString()) }
    var pqKem by remember(t) { mutableStateOf(t.pqKem) }
    var pqSig by remember(t) { mutableStateOf(t.pqSig) }
    var congestion by remember(t) { mutableStateOf(t.congestion) }
    var tcpFallback by remember(t) { mutableStateOf(t.tcpFallback) }
    var tcpFallbackPort by remember(t) { mutableStateOf(t.tcpFallbackPort.toString()) }
    var tcpListenMode by remember(t) { mutableStateOf(t.tcpFallbackListenMode) }
    var tcpSni by remember(t) { mutableStateOf(t.tcpFallbackSni) }
    var defenseMode by remember(t) { mutableStateOf(t.defenseMode) }
    var defenseNotrack by remember(t) { mutableStateOf(t.defenseNotrack) }
    var defenseAllowLan by remember(t) { mutableStateOf(t.defenseAllowLan) }
    var defenseAllow by remember(t) { mutableStateOf(t.defenseAllow.joinToString(", ")) }
    var defenseBanTtl by remember(t) { mutableStateOf(t.defenseBanTtlS.toString()) }
    var defenseThreshold by remember(t) { mutableStateOf(t.defenseBanThreshold.toString()) }
    var defenseFlood by remember(t) { mutableStateOf(t.defenseFloodSources.toString()) }

    SectionCard(title = "Data-Plane, PQC & Persistent Defense") {
        ChipSelector("Mesh Backend", listOf("auto", "kernel", "userspace"), backend, editable) { backend = it }
        ChipSelector("Gateway Backend", listOf("auto", "kernel", "userspace"), gwBackend, editable) { gwBackend = it }
        OutlinedTextField(value = protocols, onValueChange = { protocols = it }, enabled = editable, label = { Text("Protocols (wg,quic)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        ChipSelector("QUIC Cert Mode", listOf("self-signed", "owner-ca"), certMode, editable) { certMode = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = quicPort, onValueChange = { quicPort = it }, enabled = editable, label = { Text("Mesh QUIC Port") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(value = gwQuicPort, onValueChange = { gwQuicPort = it }, enabled = editable, label = { Text("GW QUIC Port") }, singleLine = true, modifier = Modifier.weight(1f))
        }
        ChipSelector("PQ KEM", listOf("hybrid", "classical"), pqKem, editable) { pqKem = it }
        ChipSelector("PQ Sig", listOf("hybrid", "classical"), pqSig, editable) { pqSig = it }
        ChipSelector("Congestion", listOf("cubic", "bbr", "newreno"), congestion, editable) { congestion = it }
        ChipSelector("TCP/443 Fallback", listOf("auto", "on", "off"), tcpFallback, editable) { tcpFallback = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = tcpFallbackPort, onValueChange = { tcpFallbackPort = it }, enabled = editable, label = { Text("TCP Port") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(value = tcpSni, onValueChange = { tcpSni = it }, enabled = editable, label = { Text("TCP SNI") }, singleLine = true, modifier = Modifier.weight(1f))
        }
        ChipSelector("TCP Listen Mode", listOf("direct", "proxy"), tcpListenMode, editable) { tcpListenMode = it }
        ChipSelector("Persistent Defense", listOf("enforce", "monitor", "off"), defenseMode, editable) { defenseMode = it }
        ChipSelector("Notrack", listOf("auto", "on", "off"), defenseNotrack, editable) { defenseNotrack = it }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = defenseAllowLan, onCheckedChange = { if (editable) defenseAllowLan = it }, enabled = editable)
            Text("Allow private LAN in UDP Defense")
        }
        OutlinedTextField(value = defenseAllow, onValueChange = { defenseAllow = it }, enabled = editable, label = { Text("Defense Allowlist CIDRs (CSV)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = defenseBanTtl, onValueChange = { defenseBanTtl = it }, enabled = editable, label = { Text("Ban TTL (s)") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(value = defenseThreshold, onValueChange = { defenseThreshold = it }, enabled = editable, label = { Text("Threshold") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(value = defenseFlood, onValueChange = { defenseFlood = it }, enabled = editable, label = { Text("Flood Src") }, singleLine = true, modifier = Modifier.weight(1f))
        }

        if (editable) {
            Button(
                enabled = !admin.isLoading,
                colors = ButtonDefaults.buttonColors(containerColor = HopakColors.AccentProminentFill, contentColor = Color.White),
                onClick = {
                    ctrl.saveTunnelConfig(
                        backend = backend,
                        gwBackend = gwBackend,
                        protocols = protocols,
                        certMode = certMode,
                        quicPort = quicPort.toIntOrNull() ?: t.quicPort,
                        gwQuicPort = gwQuicPort.toIntOrNull() ?: t.gwQuicPort,
                        pqKem = pqKem,
                        pqSig = pqSig,
                        congestion = congestion,
                        tcpFallback = tcpFallback,
                        tcpFallbackPort = tcpFallbackPort.toIntOrNull() ?: t.tcpFallbackPort,
                        tcpListenMode = tcpListenMode,
                        tcpSni = tcpSni,
                        defenseMode = defenseMode,
                        defenseNotrack = defenseNotrack,
                        defenseAllowLan = defenseAllowLan,
                        defenseAllow = AdminBridge.parseCsv(defenseAllow),
                        defenseBanTtlS = defenseBanTtl.toLongOrNull() ?: t.defenseBanTtlS,
                        defenseBanThreshold = defenseThreshold.toLongOrNull() ?: t.defenseBanThreshold,
                        defenseFloodSources = defenseFlood.toLongOrNull() ?: t.defenseFloodSources,
                    )
                },
            ) { Text("Save Tunnel & Defense Config") }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HubRekeyCard(
    admin: AdminUiState,
    cfg: AdminHubConfigSnapshot,
    onRequestRekey: (String) -> Unit,
) {
    val t = cfg.tunnel
    SectionCard(title = "Mesh Key Lifecycle & Rekey") {
        KeyValueRow("Lifecycle", t.meshKeyLifecycle ?: "-")
        KeyValueRow("Active Key", t.meshKey ?: "-", mono = true)
        t.nextMeshKey?.takeIf { it.isNotBlank() }?.let { KeyValueRow("Next Key", it, mono = true) }
        t.meshKeyRotationDueAt?.let { KeyValueRow("Rotation Due", AdminBridge.formatUnixTime(it)) }
        t.meshKeyExpiresAt?.let { KeyValueRow("Expires", AdminBridge.formatUnixTime(it)) }
        if (admin.has(AdminPermission.NODES)) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { onRequestRekey("announce") }) { Text("Announce Next") }
                OutlinedButton(onClick = { onRequestRekey("commit") }) { Text("Commit Next") }
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill),
                    onClick = { onRequestRekey("rotate") },
                ) { Text("Rotate Now") }
            }
        }
    }
}

// MARK: - Home Edge Shield Sub-Panel

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AdminEdgeSubPanel(
    admin: AdminUiState,
    cfg: AdminHubConfigSnapshot,
    ctrl: AdminController,
) {
    val e = cfg.edgeSettings
    val canStructural = admin.has(AdminPermission.NODES)
    val canRuntime = admin.effectivePermissions.canManageRuntimeEdge

    var mode by remember(e) { mutableStateOf(e.mode) }
    var wanIf by remember(e) { mutableStateOf(e.wanIf) }
    var lanIf by remember(e) { mutableStateOf(e.lanIf) }
    var lanCidr by remember(e) { mutableStateOf(e.lanCidr) }
    var lanGwIp by remember(e) { mutableStateOf(e.lanGwIp) }
    var lanTopology by remember(e) { mutableStateOf(e.lanTopology) }
    var ipv6Mode by remember(e) { mutableStateOf(e.ipv6Mode) }
    var upstreamDns by remember(e) { mutableStateOf(e.upstreamDns.joinToString(", ")) }
    var enforceDns by remember(e) { mutableStateOf(e.enforceDns) }
    var allowLanToMesh by remember(e) { mutableStateOf(e.allowLanToMesh) }

    var selectedExit by remember(cfg.activeExit) { mutableStateOf(cfg.activeExit ?: "auto") }
    var failMode by remember(e.failMode) { mutableStateOf(e.failMode) }
    var failTtl by remember { mutableStateOf("15m") }

    var extName by remember { mutableStateOf("") }
    var extConfig by remember { mutableStateOf("") }
    var dnsDomain by remember { mutableStateOf("") }
    var bypassTarget by remember { mutableStateOf("") }

    SectionCard(title = "Edge Gateway Setup (edge.json)") {
        ChipSelector("Mode", listOf("off", "enabled"), mode, canStructural) { mode = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = wanIf, onValueChange = { wanIf = it }, enabled = canStructural, label = { Text("WAN If") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(value = lanIf, onValueChange = { lanIf = it }, enabled = canStructural, label = { Text("LAN If") }, singleLine = true, modifier = Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = lanCidr, onValueChange = { lanCidr = it }, enabled = canStructural, label = { Text("LAN CIDR") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(value = lanGwIp, onValueChange = { lanGwIp = it }, enabled = canStructural, label = { Text("LAN GW IP") }, singleLine = true, modifier = Modifier.weight(1f))
        }
        ChipSelector("LAN Topology", listOf("router", "transparent"), lanTopology, canStructural) { lanTopology = it }
        ChipSelector("IPv6 Mode", listOf("drop", "tunnel", "passthrough"), ipv6Mode, canStructural) { ipv6Mode = it }
        OutlinedTextField(value = upstreamDns, onValueChange = { upstreamDns = it }, enabled = canStructural, label = { Text("Upstream DNS (CSV)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = enforceDns, onCheckedChange = { if (canStructural) enforceDns = it }, enabled = canStructural)
            Spacer(Modifier.width(8.dp))
            Text("Enforce Edge DNS (Intercept TCP/UDP 53)")
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = allowLanToMesh, onCheckedChange = { if (canStructural) allowLanToMesh = it }, enabled = canStructural)
            Spacer(Modifier.width(8.dp))
            Text("Allow LAN Clients to Reach Mesh")
        }
        if (canStructural) {
            Button(
                enabled = !admin.isLoading,
                onClick = {
                    ctrl.saveEdgeSetup(
                        mode = mode,
                        wanIf = wanIf.trim(),
                        lanIf = lanIf.trim(),
                        lanCidr = lanCidr.trim(),
                        lanGwIp = lanGwIp.trim(),
                        lanTopology = lanTopology,
                        ipv6Mode = ipv6Mode,
                        enforceDns = enforceDns,
                        allowLanToMesh = allowLanToMesh,
                        upstreamDns = AdminBridge.parseCsv(upstreamDns),
                    )
                },
            ) { Text("Save Edge Setup") }
        }
    }

    val exitChoices = buildList {
        add("auto")
        cfg.members.filter { it.roles.contains("exit") }.forEach { add("hopak:${it.name}") }
        e.extExits.forEach { add("ext:$it") }
        if (!contains(selectedExit)) add(selectedExit)
    }

    SectionCard(title = "Active Encrypted Exit & Failover") {
        KeyValueRow("Active Exit", cfg.activeExit ?: "auto", mono = true)
        ChipSelector("Select Exit", exitChoices, selectedExit, canRuntime) { selectedExit = it }
        if (canRuntime) {
            OutlinedButton(enabled = !admin.isLoading, onClick = { ctrl.selectEdgeExit(selectedExit) }) {
                Text("Apply Active Exit")
            }
        }
        ChipSelector("Failover Mode", listOf("closed", "open", "emergency_open"), failMode, canRuntime) { failMode = it }
        if (failMode == "emergency_open") {
            OutlinedTextField(value = failTtl, onValueChange = { failTtl = it }, enabled = canRuntime, label = { Text("Emergency TTL (e.g. 15m)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        }
        if (canRuntime) {
            OutlinedButton(
                enabled = !admin.isLoading,
                onClick = { ctrl.setEdgeFailMode(failMode, if (failMode == "emergency_open") failTtl.trim() else null) },
            ) { Text("Set Failover Mode") }
        }
    }

    SectionCard(title = "External WireGuard Trunks") {
        if (e.extExits.isEmpty()) {
            Text("No external WireGuard exit trunks configured.", style = MaterialTheme.typography.bodySmall)
        } else {
            e.extExits.forEach { name ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(name, fontFamily = FontFamily.Monospace)
                    if (canStructural) {
                        OutlinedButton(onClick = { ctrl.removeEdgeExtTrunk(name) }) { Text("Remove") }
                    }
                }
            }
        }
        if (canStructural) {
            OutlinedTextField(value = extName, onValueChange = { extName = it }, label = { Text("Profile name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = extConfig, onValueChange = { extConfig = it }, label = { Text("WireGuard .conf contents") }, minLines = 3, maxLines = 6, modifier = Modifier.fillMaxWidth())
            Button(
                enabled = extName.isNotBlank() && extConfig.isNotBlank() && !admin.isLoading,
                onClick = {
                    ctrl.addEdgeExtTrunk(extName.trim(), extConfig)
                    extName = ""
                    extConfig = ""
                },
            ) { Text("Add External Trunk") }
        }
    }

    SectionCard(title = "Edge DNS Filtering") {
        if (canRuntime) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { ctrl.runEdgeDns("pause", ttl = "10m") }) { Text("Pause 10m") }
                OutlinedButton(onClick = { ctrl.runEdgeDns("resume") }) { Text("Resume") }
            }
            OutlinedTextField(value = dnsDomain, onValueChange = { dnsDomain = it }, label = { Text("Domain (e.g. example.com)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            val d = dnsDomain.trim()
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(enabled = d.isNotEmpty(), onClick = { ctrl.runEdgeDns("allow", domain = d); dnsDomain = "" }) { Text("Allow") }
                OutlinedButton(enabled = d.isNotEmpty(), onClick = { ctrl.runEdgeDns("block", domain = d); dnsDomain = "" }) { Text("Block") }
                OutlinedButton(enabled = d.isNotEmpty(), onClick = { ctrl.runEdgeDns("unallow", domain = d); dnsDomain = "" }) { Text("Unallow") }
                OutlinedButton(enabled = d.isNotEmpty(), onClick = { ctrl.runEdgeDns("unblock", domain = d); dnsDomain = "" }) { Text("Unblock") }
            }
        } else {
            Text("Requires `nodes` or `defense` permission.", style = MaterialTheme.typography.bodySmall)
        }
    }

    SectionCard(title = "LAN Split-Tunnel Exit Bypass") {
        if (e.bypassTargets.isEmpty()) {
            Text("No LAN bypass targets configured.", style = MaterialTheme.typography.bodySmall)
        } else {
            e.bypassTargets.forEach { target ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(target, fontFamily = FontFamily.Monospace)
                    if (canRuntime) {
                        OutlinedButton(onClick = { ctrl.runEdgeBypass("rm", target) }) { Text("Remove") }
                    }
                }
            }
        }
        if (canRuntime) {
            OutlinedTextField(value = bypassTarget, onValueChange = { bypassTarget = it }, label = { Text("LAN IP, CIDR, or MAC") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedButton(
                enabled = bypassTarget.isNotBlank(),
                onClick = { ctrl.runEdgeBypass("add", bypassTarget.trim()); bypassTarget = "" },
            ) { Text("Add Bypass Target") }
        }
    }

    SectionCard(title = "Curated Threat-IP CIDR Feeds") {
        if (canRuntime) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { ctrl.runEdgeFeeds("enable_tier1") }) { Text("Enable Tier-1") }
                OutlinedButton(onClick = { ctrl.runEdgeFeeds("update") }) { Text("Update") }
                OutlinedButton(onClick = { ctrl.runEdgeFeeds("reload") }) { Text("Reload") }
            }
        }
        if (cfg.feedPresets.isEmpty()) {
            Text("No feed presets reported.", style = MaterialTheme.typography.bodySmall)
        } else {
            cfg.feedPresets.forEach { preset ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(preset.name, fontWeight = FontWeight.Medium)
                        Text("${preset.tier} · ${preset.entries} entries", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (canRuntime) {
                        OutlinedButton(onClick = {
                            ctrl.runEdgeFeeds(if (preset.enabled) "disable" else "enable", preset = preset.id)
                        }) { Text(if (preset.enabled) "Disable" else "Enable") }
                    }
                }
            }
        }
    }
}

// MARK: - Reusable Member Editor Dialog (shared by Hub, Members, and Graph)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminMemberEditorDialog(
    member: AdminHubMemberConfig,
    onDismiss: () -> Unit,
    onSave: (
        addRoles: List<String>,
        rmRoles: List<String>,
        addTags: List<String>,
        rmTags: List<String>,
        staticEndpoints: List<String>,
        spokeEndpoint: String,
        allowExits: List<String>,
        force: Boolean,
    ) -> Unit,
) {
    val allRoles = listOf("coordinator", "relay", "gateway", "witness", "exit", "edge")
    var roles by remember(member) { mutableStateOf(member.roles.toSet()) }
    var tags by remember(member) { mutableStateOf(member.tags.joinToString(", ")) }
    var staticEps by remember(member) { mutableStateOf(member.staticEndpoints.joinToString(", ")) }
    var spokeEp by remember(member) { mutableStateOf(member.spokeEndpoint.orEmpty()) }
    var allowExits by remember(member) { mutableStateOf(member.allowedExits.joinToString(", ")) }
    var force by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Edit Member: ${member.name}") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Roles", style = MaterialTheme.typography.labelLarge)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    allRoles.forEach { role ->
                        FilterChip(
                            selected = roles.contains(role),
                            onClick = { roles = if (roles.contains(role)) roles - role else roles + role },
                            label = { Text(role) },
                        )
                    }
                }
                OutlinedTextField(value = tags, onValueChange = { tags = it }, label = { Text("Tags (CSV)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = staticEps, onValueChange = { staticEps = it }, label = { Text("Static endpoints (CSV)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = spokeEp, onValueChange = { spokeEp = it }, label = { Text("Spoke gateway endpoint") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = allowExits, onValueChange = { allowExits = it }, label = { Text("Allowed exits (CSV)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = force, onCheckedChange = { force = it })
                    Text("Force role change", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                val nextRoles = allRoles.filter { roles.contains(it) }
                val rDiff = AdminBridge.computeDiff(member.roles, nextRoles)
                val nextTags = AdminBridge.parseCsv(tags)
                val tDiff = AdminBridge.computeDiff(member.tags, nextTags)
                onSave(
                    rDiff.added,
                    rDiff.removed,
                    tDiff.added,
                    tDiff.removed,
                    AdminBridge.parseCsv(staticEps),
                    spokeEp.trim(),
                    AdminBridge.parseCsv(allowExits),
                    force,
                )
            }) { Text("Sign & Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ChipSelector(
    label: String,
    options: List<String>,
    selected: String,
    enabled: Boolean,
    onSelect: (String) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            options.forEach { opt ->
                FilterChip(
                    selected = selected == opt,
                    onClick = { if (enabled) onSelect(opt) },
                    enabled = enabled,
                    label = { Text(opt) },
                )
            }
        }
    }
}
