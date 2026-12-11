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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import androidx.compose.ui.unit.dp
import org.hopak.app.model.AdminController
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.AdminUiState
import org.hopak.app.ui.KeyValueRow
import org.hopak.app.ui.SectionCard
import org.hopak.app.ui.theme.HopakColors

// MARK: - Section 6: Access Rules (Policy)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AdminPolicySection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    val doc = admin.policy
    var tomlText by remember(doc?.rosterSerial) { mutableStateOf(doc?.toml.orEmpty()) }
    val editable = admin.has(AdminPermission.POLICY)

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        SectionCard(
            title = "Policy TOML",
            subtitle = "Roster #${doc?.rosterSerial ?: 0} · Default-deny mesh firewall",
        ) {
            OutlinedTextField(
                value = tomlText,
                onValueChange = { tomlText = it },
                enabled = editable,
                minLines = 10,
                maxLines = 22,
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier.fillMaxWidth(),
            )
            if (editable) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(enabled = !admin.isLoading, onClick = { ctrl.checkPolicy(tomlText) }) {
                        Text("Run Tests (Check)")
                    }
                    OutlinedButton(enabled = !admin.isLoading, onClick = { ctrl.planPolicy(tomlText) }) {
                        Text("Preview Impact (Plan)")
                    }
                    val plan = admin.policyPlan
                    if (plan != null && plan.ok) {
                        Button(
                            enabled = !admin.isLoading,
                            colors = ButtonDefaults.buttonColors(containerColor = HopakColors.AccentProminentFill, contentColor = Color.White),
                            onClick = { ctrl.applyPolicy(tomlText, plan.planHash) },
                        ) { Text("Sign & Apply Plan") }
                    }
                }
            }
        }

        admin.policyCheck?.let { check ->
            SectionCard(title = "Check Result: ${if (check.ok) "PASSED (${check.testsPassed}/${check.testsRun})" else "FAILED"}") {
                check.lines.forEach { line ->
                    Text(line, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        admin.policyPlan?.let { plan ->
            SectionCard(title = "Plan Diff (${plan.planHash.take(12)})") {
                if (plan.added.isEmpty() && plan.removed.isEmpty()) {
                    Text("No reachability changes.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                plan.added.forEach { line ->
                    Text("+ $line", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, color = HopakColors.PositiveFill)
                }
                plan.removed.forEach { line ->
                    Text("- $line", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, color = HopakColors.DangerFill)
                }
                plan.warnings.forEach { warn ->
                    Text(warn, style = MaterialTheme.typography.bodySmall, color = HopakColors.CautionFill)
                }
            }
        }
    }
}

// MARK: - Section 7: UDP Flood Shield (Defense)

@Composable
fun AdminDefenseSection(
    admin: AdminUiState,
    ctrl: AdminController,
) {
    var target by remember { mutableStateOf("") }
    var ttl by remember { mutableStateOf("1h") }
    var reason by remember { mutableStateOf("") }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        admin.defense?.let { def ->
            SectionCard(title = "UDP Flood Shield Posture") {
                KeyValueRow("Mode", def.mode)
                KeyValueRow("Active Bans", "${def.activeBans}")
                KeyValueRow("Total Drops", "${def.totalDrops}")
                if (def.floodPorts.isNotEmpty()) {
                    KeyValueRow("Flood Mode Ports", def.floodPorts.joinToString(", "), mono = true)
                }
            }
        }

        if (admin.has(AdminPermission.DEFENSE)) {
            SectionCard(title = "Manual IP / CIDR Ban") {
                OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("IPv4, IPv6, or IPv6 /64 CIDR") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = ttl, onValueChange = { ttl = it }, label = { Text("TTL (10m, 1h, 1d)") }, singleLine = true, modifier = Modifier.weight(0.55f))
                    OutlinedTextField(value = reason, onValueChange = { reason = it }, label = { Text("Reason (opt)") }, singleLine = true, modifier = Modifier.weight(1f))
                }
                Button(
                    enabled = target.isNotBlank() && !admin.isLoading,
                    colors = ButtonDefaults.buttonColors(containerColor = HopakColors.DangerFill, contentColor = Color.White),
                    onClick = {
                        val t = target.trim()
                        target = ""
                        ctrl.banTarget(
                            target = t,
                            ttl = ttl.trim().takeIf { it.isNotEmpty() },
                            reason = reason.trim().takeIf { it.isNotEmpty() },
                        )
                    },
                ) { Text("Ban Target") }
            }
        }

        val bans = admin.defense?.bans.orEmpty()
        SectionCard(title = "Active Bans (${bans.size})") {
            if (bans.isEmpty()) {
                Text("No active bans.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                bans.forEach { ban ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(ban.target, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
                            Text(
                                "${ban.origin} · ${ban.remainingSecs?.let { "${it}s left" } ?: "-"}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (admin.has(AdminPermission.DEFENSE)) {
                            OutlinedButton(onClick = { ctrl.unbanTarget(ban.target) }) { Text("Unban") }
                        }
                    }
                }
            }
        }
    }
}
