package org.hopak.app.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.MonitorHeart
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.hopak.app.model.AppTab
import org.hopak.app.model.HopakViewModel
import org.hopak.app.ui.theme.HopakColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HopakRoot(viewModel: HopakViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val config = LocalConfiguration.current
    val isTablet = config.screenWidthDp >= 600

    val notificationLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { _ ->
        viewModel.startVpnAfterPermissionGranted()
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                viewModel.startVpnAfterPermissionGranted()
            }
        }
    }

    val requestConnectVpn: () -> Unit = {
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            viewModel.startVpnAfterPermissionGranted()
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        if (isTablet) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                NavigationRail(
                    containerColor = MaterialTheme.colorScheme.surface,
                    header = {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            modifier = Modifier.padding(top = 12.dp, bottom = 8.dp),
                        ) {
                            HopakLogoBadge(size = 38.dp)
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = "Hopak",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Spacer(Modifier.height(4.dp))
                            TagBadge(
                                text = if (state.tunnelSettings.isQuinn) "PQC" else "WG",
                                containerColor = HopakColors.AccentProminentFill,
                            )
                        }
                    },
                    modifier = Modifier.fillMaxHeight(),
                ) {
                    Spacer(Modifier.height(8.dp))
                    AppTab.entries.forEach { tab ->
                        NavigationRailItem(
                            selected = state.selectedTab == tab,
                            onClick = { viewModel.selectTab(tab) },
                            icon = { Icon(tabIcon(tab), contentDescription = tab.label) },
                            label = { Text(tab.label) },
                            alwaysShowLabel = true,
                        )
                    }
                }
                VerticalDivider(color = MaterialTheme.colorScheme.surfaceVariant)

                Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
                    TabletHeaderBar(
                        title = tabTitle(state.selectedTab),
                        phase = state.liveTunnel.phase,
                        backend = state.liveTunnel.engine?.backend ?: state.tunnelSettings.backend,
                        keystoreLabel = if (state.keystoreTier.isHardwareBacked) "HW Keystore" else state.keystoreTier.label,
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.surfaceVariant)
                    Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                        ActiveTabContent(
                            state = state,
                            isTwoPane = true,
                            viewModel = viewModel,
                            onConnectVpn = requestConnectVpn,
                        )
                    }
                }
            }
        } else {
            Scaffold(
                topBar = {
                    Column(modifier = Modifier.windowInsetsPadding(WindowInsets.safeDrawing)) {
                        TabletHeaderBar(
                            title = tabTitle(state.selectedTab),
                            phase = state.liveTunnel.phase,
                            backend = state.liveTunnel.engine?.backend ?: state.tunnelSettings.backend,
                            keystoreLabel = null,
                            showBrandMark = true,
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.surfaceVariant)
                    }
                },
                bottomBar = {
                    NavigationBar {
                        AppTab.entries.forEach { tab ->
                            NavigationBarItem(
                                selected = state.selectedTab == tab,
                                onClick = { viewModel.selectTab(tab) },
                                icon = { Icon(tabIcon(tab), contentDescription = tab.label) },
                                label = { Text(tab.label) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding),
                ) {
                    ActiveTabContent(
                        state = state,
                        isTwoPane = false,
                        viewModel = viewModel,
                        onConnectVpn = requestConnectVpn,
                    )
                }
            }
        }
    }

    if (state.showProfileDialog) {
        ProfileSetupDialog(
            replacing = state.replacingProfile,
            errorMessage = state.profileImportError,
            onDismiss = viewModel::closeProfileImport,
            onSubmitProfileBytes = { bytes, connectNow ->
                viewModel.importSpokeProfile(bytes, connectNow, requestConnectVpn)
            },
        )
    }

    state.alertMessage?.let { msg ->
        AlertDialog(
            onDismissRequest = viewModel::dismissAlert,
            title = { Text("Hopak") },
            text = { Text(msg) },
            confirmButton = {
                TextButton(onClick = viewModel::dismissAlert) { Text("OK") }
            },
        )
    }
}

@Composable
private fun TabletHeaderBar(
    title: String,
    phase: org.hopak.app.vpn.HopakVpnService.TunnelPhase,
    backend: String?,
    keystoreLabel: String?,
    showBrandMark: Boolean = false,
) {
    Surface(color = MaterialTheme.colorScheme.surface) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (showBrandMark) {
                    HopakLogoBadge(size = 28.dp)
                    Spacer(Modifier.width(10.dp))
                }
                Text(
                    text = title,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (keystoreLabel != null) {
                    TagBadge(
                        text = keystoreLabel,
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                }
                TunnelStatusPill(phase = phase, backend = backend)
            }
        }
    }
}

@Composable
private fun ActiveTabContent(
    state: org.hopak.app.model.AppUiState,
    isTwoPane: Boolean,
    viewModel: HopakViewModel,
    onConnectVpn: () -> Unit,
) {
    when (state.selectedTab) {
        AppTab.STATUS -> StatusScreen(
            state = state,
            isTwoPane = isTwoPane,
            onConnect = onConnectVpn,
            onDisconnect = viewModel::stopVpn,
            onOpenImport = { viewModel.openProfileImport(replacing = state.profile != null) },
        )
        AppTab.ADMIN -> AdminScreen(
            state = state,
            isTwoPane = isTwoPane,
            viewModel = viewModel,
        )
        AppTab.DIAGNOSTICS -> DiagnosticsScreen(
            state = state,
            isTwoPane = isTwoPane,
            viewModel = viewModel,
        )
        AppTab.SETTINGS -> SettingsScreen(
            state = state,
            isTwoPane = isTwoPane,
            viewModel = viewModel,
            onReconnect = { viewModel.reconnectVpn(onConnectVpn) },
        )
    }
}

private fun tabIcon(tab: AppTab): ImageVector = when (tab) {
    AppTab.STATUS -> Icons.Filled.Hub
    AppTab.ADMIN -> Icons.Filled.AdminPanelSettings
    AppTab.DIAGNOSTICS -> Icons.Filled.MonitorHeart
    AppTab.SETTINGS -> Icons.Filled.Settings
}

private fun tabTitle(tab: AppTab): String = when (tab) {
    AppTab.STATUS -> "Hopak Mesh"
    AppTab.ADMIN -> "Hub Administration"
    AppTab.DIAGNOSTICS -> "Diagnostics"
    AppTab.SETTINGS -> "Settings & Cryptography"
}
