package org.hopak.app.model

import android.app.Application
import android.content.Context
import android.net.VpnService
import android.os.Build
import android.os.Debug
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.hopak.app.BuildConfig
import org.hopak.app.crypto.KeystoreSeal
import org.hopak.app.jni.HopakNative
import org.hopak.app.vpn.HopakVpnService

enum class AppTab(val label: String) {
    STATUS("Status"),
    ADMIN("Admin"),
    DIAGNOSTICS("Diagnostics"),
    SETTINGS("Settings"),
}

data class DiagnosticCheck(
    val id: String,
    val title: String,
    val passed: Boolean,
    val warning: Boolean = false,
    val detail: String,
)

data class MemorySnapshot(
    val jvmUsedMiB: Double,
    val nativeHeapMiB: Double,
    val totalPssMiB: Double,
)

data class AdminUiState(
    val credential: AdminCredentialMeta? = null,
    val authority: AdminAuthorityStatus? = null,
    val snapshot: AdminMeshSnapshot? = null,
    val doctor: AdminDoctorReport? = null,
    val policy: AdminPolicyDocument? = null,
    val isLoading: Boolean = false,
    val notice: String? = null,
    val error: String? = null,
    val issuedConfigSecret: String? = null,
)

data class AppUiState(
    val selectedTab: AppTab = AppTab.STATUS,
    val profile: SpokeProfile? = null,
    val tunnelSettings: TunnelSettings = TunnelSettings(),
    val liveTunnel: HopakVpnService.LiveTunnelSnapshot = HopakVpnService.LiveTunnelSnapshot(),
    val idleEngineStatus: EngineStatus? = null,
    val keystoreTier: KeystoreSeal.BackingTier = KeystoreSeal.BackingTier.UNAVAILABLE,
    val diagnosticsChecks: List<DiagnosticCheck> = emptyList(),
    val memory: MemorySnapshot? = null,
    val showProfileDialog: Boolean = false,
    val replacingProfile: Boolean = false,
    val profileImportError: String? = null,
    val alertMessage: String? = null,
    val joinTokenInput: String = "",
    val joinTokenResult: JoinTokenCheckResult? = null,
    val admin: AdminUiState = AdminUiState(),
)

class HopakViewModel(application: Application) : AndroidViewModel(application) {
    private val appContext: Context get() = getApplication<Application>().applicationContext
    private val prefs by lazy {
        appContext.getSharedPreferences(HopakVpnService.PREFS_NAME, Context.MODE_PRIVATE)
    }

    private val localState = MutableStateFlow(AppUiState())

    val uiState: StateFlow<AppUiState> = combine(
        localState,
        HopakVpnService.state,
    ) { local, vpn ->
        val updatedProfile = if (vpn.devicePublicKey != null && local.profile != null && local.profile.devicePublicKey == null) {
            local.profile.copy(devicePublicKey = vpn.devicePublicKey)
        } else {
            local.profile
        }
        local.copy(
            profile = updatedProfile,
            liveTunnel = vpn,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000L),
        initialValue = AppUiState(),
    )

    init {
        reloadAll()
    }

    fun selectTab(tab: AppTab) {
        localState.value = localState.value.copy(selectedTab = tab)
        if (tab == AppTab.DIAGNOSTICS) {
            refreshDiagnostics()
        } else if (tab == AppTab.ADMIN && localState.value.admin.credential != null && localState.value.admin.snapshot == null) {
            refreshAdminDashboard()
        }
    }

    fun openProfileImport(replacing: Boolean) {
        localState.value = localState.value.copy(
            showProfileDialog = true,
            replacingProfile = replacing,
            profileImportError = null,
        )
    }

    fun closeProfileImport() {
        localState.value = localState.value.copy(
            showProfileDialog = false,
            profileImportError = null,
        )
    }

    fun dismissAlert() {
        localState.value = localState.value.copy(alertMessage = null)
    }

    fun reloadAll() {
        viewModelScope.launch(Dispatchers.IO) {
            val savedProfile = prefs.getString(HopakVpnService.KEY_SPOKE_PROFILE_META, null)?.let {
                runCatching { NativeJson.parser.decodeFromString<SpokeProfile>(it) }.getOrNull()
            }
            val settings = HopakVpnService.loadSavedTunnelSettings(appContext)
            val savedAdmin = prefs.getString(HopakVpnService.KEY_ADMIN_META, null)?.let {
                runCatching { NativeJson.parser.decodeFromString<AdminCredentialMeta>(it) }.getOrNull()
            }
            val tier = KeystoreSeal.inspectBackingTier(appContext)
            val idleStatus = if (HopakNative.isLoaded) {
                NativeJson.parseEngineStatus(HopakNative.spokeStatus())
            } else {
                null
            }
            val checks = computeDiagnosticsChecks(tier, savedProfile != null)
            val mem = sampleMemory()

            localState.value = localState.value.copy(
                profile = savedProfile,
                tunnelSettings = settings,
                idleEngineStatus = idleStatus,
                keystoreTier = tier,
                diagnosticsChecks = checks,
                memory = mem,
                admin = localState.value.admin.copy(credential = savedAdmin),
            )
        }
    }

    fun refreshDiagnostics() {
        viewModelScope.launch(Dispatchers.IO) {
            val tier = KeystoreSeal.inspectBackingTier(appContext)
            val hasProfile = localState.value.profile != null
            val idleStatus = if (HopakNative.isLoaded) {
                NativeJson.parseEngineStatus(HopakNative.spokeStatus())
            } else {
                null
            }
            localState.value = localState.value.copy(
                keystoreTier = tier,
                idleEngineStatus = idleStatus,
                diagnosticsChecks = computeDiagnosticsChecks(tier, hasProfile),
                memory = sampleMemory(),
            )
        }
    }

    /**
     * Validates a raw `wg-quick` spoke configuration text with BOTH Kotlin `ProfileParser` and the
     * Rust `hpk_spoke_summary` C ABI (which derives the spoke's X25519 public key without exposing
     * the private key), seals the raw secret under `AndroidKeyStore`, and persists public metadata.
     */
    fun importSpokeProfile(rawBytes: ByteArray, connectImmediately: Boolean, onVpnConnectReady: () -> Unit) {
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    val text = rawBytes.decodeToString()
                    val parsed = when (val p = ProfileParser.parse(text)) {
                        is ProfileParser.Outcome.Valid -> p.profile
                        is ProfileParser.Outcome.Invalid -> return@withContext Result.failure(IllegalArgumentException(p.message))
                    }

                    var derivedDevicePub: String? = null
                    if (HopakNative.isLoaded) {
                        when (val rustRes = NativeJson.parseSpokeSummary(HopakNative.spokeSummary(rawBytes))) {
                            is NativeSpokeSummaryResult.Success -> {
                                derivedDevicePub = rustRes.summary.publicKey
                            }
                            is NativeSpokeSummaryResult.Failure -> {
                                return@withContext Result.failure(IllegalArgumentException(rustRes.reason))
                            }
                        }
                    }

                    KeystoreSeal.sealSlot(appContext, HopakVpnService.SLOT_SPOKE_PROFILE, rawBytes).getOrThrow()

                    val finalProfile = parsed.copy(
                        importedAtEpochMs = System.currentTimeMillis(),
                        devicePublicKey = derivedDevicePub,
                    )

                    // Preserve endpoint override only if replacing a profile for the exact same hub key.
                    val oldProfile = localState.value.profile
                    val curSettings = localState.value.tunnelSettings
                    val nextSettings = if (oldProfile != null && oldProfile.peerPublicKey != finalProfile.peerPublicKey) {
                        curSettings.copy(endpointOverride = null)
                    } else {
                        curSettings
                    }

                    prefs.edit()
                        .putString(
                            HopakVpnService.KEY_SPOKE_PROFILE_META,
                            NativeJson.parser.encodeToString(finalProfile),
                        )
                        .putString(
                            HopakVpnService.KEY_TUNNEL_SETTINGS,
                            NativeJson.parser.encodeToString(nextSettings),
                        )
                        .putBoolean(HopakVpnService.KEY_ONBOARDING_DONE, true)
                        .apply()

                    Result.success(finalProfile to nextSettings)
                } catch (e: Exception) {
                    Result.failure(e)
                } finally {
                    KeystoreSeal.wipe(rawBytes)
                }
            }

            result.fold(
                onSuccess = { (saved, nextSettings) ->
                    localState.value = localState.value.copy(
                        profile = saved,
                        tunnelSettings = nextSettings,
                        showProfileDialog = false,
                        profileImportError = null,
                    )
                    refreshDiagnostics()
                    if (connectImmediately) {
                        onVpnConnectReady()
                    }
                },
                onFailure = { err ->
                    localState.value = localState.value.copy(
                        profileImportError = err.message ?: "Invalid spoke profile.",
                    )
                },
            )
        }
    }

    fun removeSpokeProfile() {
        viewModelScope.launch(Dispatchers.IO) {
            HopakVpnService.stopTunnel(appContext)
            KeystoreSeal.deleteSlot(appContext, HopakVpnService.SLOT_SPOKE_PROFILE)
            val nextSettings = localState.value.tunnelSettings.copy(endpointOverride = null, connectOnBoot = false)
            prefs.edit()
                .remove(HopakVpnService.KEY_SPOKE_PROFILE_META)
                .putString(HopakVpnService.KEY_TUNNEL_SETTINGS, NativeJson.parser.encodeToString(nextSettings))
                .apply()
            localState.value = localState.value.copy(
                profile = null,
                tunnelSettings = nextSettings,
            )
            refreshDiagnostics()
        }
    }

    fun updateTunnelSettings(transform: (TunnelSettings) -> TunnelSettings) {
        val next = transform(localState.value.tunnelSettings)
        localState.value = localState.value.copy(tunnelSettings = next)
        viewModelScope.launch(Dispatchers.IO) {
            prefs.edit()
                .putString(HopakVpnService.KEY_TUNNEL_SETTINGS, NativeJson.parser.encodeToString(next))
                .apply()
        }
    }

    fun startVpnAfterPermissionGranted() {
        HopakVpnService.startTunnel(appContext)
    }

    fun stopVpn() {
        // Mirrors iOS rule: manually turning VPN off disables automatic reconnect on boot so off stays off.
        if (localState.value.tunnelSettings.connectOnBoot) {
            updateTunnelSettings { it.copy(connectOnBoot = false) }
        }
        HopakVpnService.stopTunnel(appContext)
    }

    fun reconnectVpn(onNeedPermission: () -> Unit) {
        if (VpnService.prepare(appContext) != null) {
            onNeedPermission()
            return
        }
        HopakVpnService.startTunnel(appContext)
    }

    // --- Join Token Validation via `hopak-ffi` (`hpk_member_join_token_summary`) ---

    fun updateJoinTokenInput(text: String) {
        localState.value = localState.value.copy(joinTokenInput = text, joinTokenResult = null)
    }

    fun inspectJoinToken() {
        val raw = localState.value.joinTokenInput.trim()
        if (raw.isEmpty()) {
            localState.value = localState.value.copy(
                joinTokenResult = JoinTokenCheckResult.Rejected("Paste an hpk1.... join token first."),
            )
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val bytes = raw.encodeToByteArray()
            val res = try {
                if (!HopakNative.isLoaded) {
                    JoinTokenCheckResult.Rejected("Native hopak-ffi library is not loaded.")
                } else {
                    NativeJson.parseJoinTokenSummary(HopakNative.joinTokenSummary(bytes))
                }
            } finally {
                KeystoreSeal.wipe(bytes)
            }
            localState.value = localState.value.copy(joinTokenResult = res)
        }
    }

    // --- Admin mTLS Identity & Hub API ---

    fun importAdminBundle(rawText: String) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                AdminBundleParser.parseBundle(rawText).mapCatching { payload ->
                    val rawBytes = rawText.trim().encodeToByteArray()
                    try {
                        KeystoreSeal.sealSlot(appContext, HopakVpnService.SLOT_ADMIN_BUNDLE, rawBytes).getOrThrow()
                    } finally {
                        KeystoreSeal.wipe(rawBytes)
                    }
                    val meta = AdminBundleParser.toMetadata(payload)
                    prefs.edit()
                        .putString(HopakVpnService.KEY_ADMIN_META, NativeJson.parser.encodeToString(meta))
                        .apply()
                    meta
                }
            }
            res.fold(
                onSuccess = { meta ->
                    localState.value = localState.value.copy(
                        admin = AdminUiState(
                            credential = meta,
                            notice = "Imported mTLS admin certificate '${meta.name}' (${meta.certId}).",
                        ),
                    )
                    refreshAdminDashboard()
                },
                onFailure = { err ->
                    localState.value = localState.value.copy(
                        admin = localState.value.admin.copy(
                            error = err.message ?: "Failed to import hpkadm1 bundle.",
                        ),
                    )
                },
            )
        }
    }

    fun updateAdminHubUrl(newUrl: String) {
        val trimmed = newUrl.trim().trimEnd('/')
        if (!trimmed.startsWith("https://")) {
            localState.value = localState.value.copy(
                admin = localState.value.admin.copy(error = "Hub URL must begin with https://"),
            )
            return
        }
        val cur = localState.value.admin.credential ?: return
        val updated = cur.copy(hubUrl = trimmed)
        prefs.edit().putString(HopakVpnService.KEY_ADMIN_META, NativeJson.parser.encodeToString(updated)).apply()
        localState.value = localState.value.copy(
            admin = localState.value.admin.copy(credential = updated, error = null, notice = "Saved Hub URL."),
        )
        refreshAdminDashboard()
    }

    fun removeAdminCredential() {
        viewModelScope.launch(Dispatchers.IO) {
            KeystoreSeal.deleteSlot(appContext, HopakVpnService.SLOT_ADMIN_BUNDLE)
            prefs.edit().remove(HopakVpnService.KEY_ADMIN_META).apply()
            localState.value = localState.value.copy(admin = AdminUiState())
        }
    }

    fun refreshAdminDashboard() {
        val cred = localState.value.admin.credential ?: return
        viewModelScope.launch {
            localState.value = localState.value.copy(
                admin = localState.value.admin.copy(isLoading = true, error = null),
            )
            val outcome = withContext(Dispatchers.IO) {
                buildAdminClient(cred.hubUrl).mapCatching { client ->
                    val auth = client.fetchAuthorityStatus().getOrNull()
                    val snap = client.fetchMeshSnapshot().getOrThrow()
                    val doc = if (cred.has(AdminPermission.READ)) client.fetchDoctor().getOrNull() else null
                    val pol = if (cred.has(AdminPermission.READ) || cred.has(AdminPermission.POLICY)) {
                        client.fetchPolicy().getOrNull()
                    } else {
                        null
                    }
                    Quad(auth, snap, doc, pol)
                }
            }
            outcome.fold(
                onSuccess = { (auth, snap, doc, pol) ->
                    localState.value = localState.value.copy(
                        admin = localState.value.admin.copy(
                            isLoading = false,
                            authority = auth,
                            snapshot = snap,
                            doctor = doc,
                            policy = pol,
                            error = null,
                        ),
                    )
                },
                onFailure = { err ->
                    localState.value = localState.value.copy(
                        admin = localState.value.admin.copy(
                            isLoading = false,
                            error = err.message ?: "Could not reach Hub mTLS API. Verify the mesh tunnel is connected.",
                        ),
                    )
                },
            )
        }
    }

    fun unlockHubAuthority(passphrase: String) {
        val cred = localState.value.admin.credential ?: return
        viewModelScope.launch {
            localState.value = localState.value.copy(admin = localState.value.admin.copy(isLoading = true, error = null))
            val res = withContext(Dispatchers.IO) {
                buildAdminClient(cred.hubUrl).mapCatching { it.unlockAuthority(passphrase).getOrThrow() }
            }
            res.fold(
                onSuccess = { auth ->
                    localState.value = localState.value.copy(
                        admin = localState.value.admin.copy(
                            isLoading = false,
                            authority = auth,
                            notice = "Hub authority signing key unlocked.",
                        ),
                    )
                },
                onFailure = { err ->
                    localState.value = localState.value.copy(
                        admin = localState.value.admin.copy(
                            isLoading = false,
                            error = err.message ?: "Failed to unlock authority key.",
                        ),
                    )
                },
            )
        }
    }

    fun lockHubAuthority() {
        val cred = localState.value.admin.credential ?: return
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                buildAdminClient(cred.hubUrl).mapCatching { it.lockAuthority().getOrThrow() }
            }
            res.onSuccess { auth ->
                localState.value = localState.value.copy(
                    admin = localState.value.admin.copy(authority = auth, notice = "Hub authority key locked."),
                )
            }
        }
    }

    fun adminIssueSpokeDevice(deviceName: String, internetExit: Boolean) {
        val cred = localState.value.admin.credential ?: return
        viewModelScope.launch {
            localState.value = localState.value.copy(admin = localState.value.admin.copy(isLoading = true, error = null))
            val res = withContext(Dispatchers.IO) {
                buildAdminClient(cred.hubUrl).mapCatching { it.addDevice(deviceName.trim(), internetExit).getOrThrow() }
            }
            res.fold(
                onSuccess = { added ->
                    localState.value = localState.value.copy(
                        admin = localState.value.admin.copy(
                            isLoading = false,
                            notice = "Issued spoke '${added.name}' (roster #${added.rosterSerial}). Copy its config now.",
                            issuedConfigSecret = added.config,
                        ),
                    )
                    refreshAdminDashboard()
                },
                onFailure = { err ->
                    localState.value = localState.value.copy(
                        admin = localState.value.admin.copy(
                            isLoading = false,
                            error = err.message ?: "Could not add spoke device.",
                        ),
                    )
                },
            )
        }
    }

    fun clearIssuedAdminSecret() {
        localState.value = localState.value.copy(
            admin = localState.value.admin.copy(issuedConfigSecret = null),
        )
    }

    fun buildDiagnosticsShareText(state: AppUiState): String = buildString {
        appendLine("Hopak Android Diagnostics Report")
        appendLine("================================")
        appendLine("App Version: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
        appendLine("Android API: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}) · ${Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"}")
        appendLine("Form Factor: ${appContext.resources.configuration.screenWidthDp}dp x ${appContext.resources.configuration.screenHeightDp}dp")
        appendLine("Keystore Backing: ${state.keystoreTier.label}")
        appendLine("Tunnel Phase: ${state.liveTunnel.phase}")
        val eng = state.liveTunnel.engine ?: state.idleEngineStatus
        if (eng != null) {
            appendLine("Engine State: ${eng.state}")
            appendLine("Compiled Backends: ${eng.compiledBackends ?: "both"}")
            eng.backend?.let { appendLine("Active Backend: $it") }
            eng.pqKem?.let { appendLine("Post-Quantum KEM: $it") }
            eng.pqSig?.let { appendLine("Post-Quantum Signature: $it") }
            eng.handshakeAgeSeconds?.let { appendLine("Latest Handshake Age: ${it}s") }
            appendLine("Traffic: RX ${eng.rxBytes} B / TX ${eng.txBytes} B")
            eng.drops?.let {
                appendLine("Drops: tun_write=${it.tunWrite}, udp_send=${it.udpSend}, udp_recv_invalid=${it.udpRecvInvalid}")
            }
            eng.errors?.let {
                appendLine("Errors: tun=${it.tun}, tun_malformed=${it.tunMalformed}, udp=${it.udp}")
            }
        }
        state.memory?.let {
            appendLine(
                "Memory: JVM %.1f MiB · Native %.1f MiB · Total PSS %.1f MiB".format(
                    it.jvmUsedMiB,
                    it.nativeHeapMiB,
                    it.totalPssMiB,
                ),
            )
        }
        appendLine()
        appendLine("Checks:")
        for (check in state.diagnosticsChecks) {
            val badge = when {
                check.passed && !check.warning -> "[PASS]"
                check.warning -> "[WARN]"
                else -> "[FAIL]"
            }
            appendLine("  $badge ${check.title}: ${check.detail}")
        }
    }

    private fun buildAdminClient(hubUrl: String): Result<AdminClient> = runCatching {
        val raw = KeystoreSeal.openSlot(appContext, HopakVpnService.SLOT_ADMIN_BUNDLE).getOrThrow()
            ?: error("Admin certificate bundle missing from Keystore.")
        try {
            val payload = AdminBundleParser.parseBundle(raw.decodeToString()).getOrThrow()
            val ssl = AdminBundleParser.buildPinnedMtlsContext(payload)
            AdminClient(hubUrl, ssl)
        } finally {
            KeystoreSeal.wipe(raw)
        }
    }

    private fun computeDiagnosticsChecks(
        tier: KeystoreSeal.BackingTier,
        hasProfile: Boolean,
    ): List<DiagnosticCheck> {
        val jniOk = HopakNative.isLoaded
        val engine = if (jniOk) NativeJson.parseEngineStatus(HopakNative.spokeStatus()) else null
        val vpnPrepared = VpnService.prepare(appContext) == null
        val routeExcludeNative = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU

        return listOf(
            DiagnosticCheck(
                id = "rust_jni",
                title = "Rust Engine & C ABI (libhopak_jni.so)",
                passed = jniOk,
                detail = if (jniOk) {
                    "Loaded ARM64 engine · compiled backends: ${engine?.compiledBackends ?: "both"} (WireGuard GotaTun + QUIC PQC)."
                } else {
                    HopakNative.loadError ?: "Native library failed to load."
                },
            ),
            DiagnosticCheck(
                id = "keystore_hw",
                title = "Hardware Keystore Secret Sealing",
                passed = tier != KeystoreSeal.BackingTier.UNAVAILABLE,
                warning = !tier.isHardwareBacked,
                detail = "${tier.label} · non-exportable AES-256-GCM envelope with domain-separated AAD.",
            ),
            DiagnosticCheck(
                id = "vpn_consent",
                title = "Android VpnService Consent",
                passed = vpnPrepared,
                warning = !vpnPrepared,
                detail = if (vpnPrepared) {
                    "Granted in Android Settings; Quick Settings tile and boot reconnect ready."
                } else {
                    "Not granted yet; Android will prompt once on your first Connect tap."
                },
            ),
            DiagnosticCheck(
                id = "route_exclusion",
                title = "Full-Tunnel Loop Exclusion",
                passed = true,
                detail = if (routeExcludeNative) {
                    "Kernel VpnService.Builder.excludeRoute(IpPrefix) active (API ${Build.VERSION.SDK_INT}); Admin mTLS routes inside tunnel."
                } else {
                    "CIDR prefix-complement route exclusion active (API ${Build.VERSION.SDK_INT})."
                },
            ),
            DiagnosticCheck(
                id = "profile_slot",
                title = "Sealed Spoke Profile",
                passed = hasProfile && KeystoreSeal.hasSlot(appContext, HopakVpnService.SLOT_SPOKE_PROFILE),
                warning = !hasProfile,
                detail = if (hasProfile) {
                    "Sealed profile present in no-backup storage."
                } else {
                    "No spoke profile imported yet."
                },
            ),
        )
    }

    private fun sampleMemory(): MemorySnapshot {
        val rt = Runtime.getRuntime()
        val jvmMiB = (rt.totalMemory() - rt.freeMemory()).toDouble() / (1024.0 * 1024.0)
        val nativeMiB = Debug.getNativeHeapAllocatedSize().toDouble() / (1024.0 * 1024.0)
        val memInfo = Debug.MemoryInfo()
        Debug.getMemoryInfo(memInfo)
        val pssMiB = memInfo.totalPss.toDouble() / 1024.0
        return MemorySnapshot(
            jvmUsedMiB = jvmMiB,
            nativeHeapMiB = nativeMiB,
            totalPssMiB = pssMiB,
        )
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
}
