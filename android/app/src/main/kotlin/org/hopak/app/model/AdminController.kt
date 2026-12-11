package org.hopak.app.model

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import org.hopak.app.crypto.KeystoreSeal
import org.hopak.app.vpn.HopakVpnService

data class AdminSecretDialogState(
    val title: String,
    val subtitle: String,
    val payload: String,
    val secondaryTitle: String? = null,
    val secondaryPayload: String? = null,
)

data class AdminUiState(
    val selectedSection: AdminSection = AdminSection.OVERVIEW,
    val credential: AdminCredentialMeta? = null,
    val liveAuth: AdminMeResponse? = null,
    val authority: AdminAuthorityStatus? = null,
    val snapshot: AdminMeshSnapshot? = null,
    val graph: AdminMeshGraph = AdminMeshGraph(),
    val hubConfig: AdminHubConfigSnapshot? = null,
    val netcheckOutput: String? = null,
    val defense: AdminDefenseSnapshot? = null,
    val pendingInvites: List<AdminPendingRedemption> = emptyList(),
    val doctor: AdminDoctorReport? = null,
    val rosterLog: List<AdminRosterLogEntry> = emptyList(),
    val auditLog: List<AdminAuditEntry> = emptyList(),
    val updateStatus: AdminUpdateStatus? = null,
    val policy: AdminPolicyDocument? = null,
    val policyCheck: AdminPolicyCheckResponse? = null,
    val policyPlan: AdminPolicyPlanResponse? = null,
    val certs: List<AdminClientCertRecord> = emptyList(),
    val crl: AdminCrlSummary? = null,
    val users: List<AdminWebUserRecord> = emptyList(),
    val isLoading: Boolean = false,
    val notice: String? = null,
    val error: String? = null,
    val showUnlockDialog: Boolean = false,
    val secretDialog: AdminSecretDialogState? = null,
) {
    val effectivePermissions: Set<AdminPermission>
        get() = liveAuth?.permissions?.toSet() ?: credential?.permissions?.toSet().orEmpty()

    fun has(perm: AdminPermission): Boolean = effectivePermissions.contains(perm)

    fun canAccess(section: AdminSection): Boolean = section.isAccessible(effectivePermissions)

    val accessibleSections: List<AdminSection>
        get() = AdminSection.entries.filter { canAccess(it) }
}

/**
 * Owns all 9-section Hub Administration operations on Android, matching `ios/Sources/Hopak/Model/AdminModel.swift`.
 */
class AdminController(
    private val appContext: Context,
    private val prefs: SharedPreferences,
    private val scope: CoroutineScope,
    private val getState: () -> AdminUiState,
    private val updateState: ((AdminUiState) -> AdminUiState) -> Unit,
) {
    fun selectSection(section: AdminSection) {
        updateState { it.copy(selectedSection = section) }
    }

    fun dismissNotice() {
        updateState { it.copy(notice = null) }
    }

    fun dismissError() {
        updateState { it.copy(error = null) }
    }

    fun setUnlockDialogVisible(visible: Boolean) {
        updateState { it.copy(showUnlockDialog = visible) }
    }

    fun clearSecretDialog() {
        updateState { it.copy(secretDialog = null) }
    }

    fun importBundle(rawText: String) {
        scope.launch {
            updateState { it.copy(isLoading = true, error = null) }
            val res = withContext(Dispatchers.IO) {
                val parsed = if (AdminBundleParser.isEnrollToken(rawText)) {
                    AdminBundleParser.enrollWithToken(rawText)
                } else {
                    AdminBundleParser.parseBundle(rawText).map { it to rawText.trim() }
                }
                parsed.mapCatching { (payload, rawToSeal) ->
                    val rawBytes = rawToSeal.encodeToByteArray()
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
                    updateState {
                        AdminUiState(
                            credential = meta,
                            notice = "Configured mTLS admin certificate '${meta.name}' (${meta.certId}).",
                        )
                    }
                    refreshAll()
                },
                onFailure = { err ->
                    updateState {
                        it.copy(
                            isLoading = false,
                            error = err.message ?: "Failed to enroll or import admin credential.",
                        )
                    }
                },
            )
        }
    }

    fun updateHubUrl(newUrl: String) {
        val trimmed = newUrl.trim().trimEnd('/')
        if (!trimmed.startsWith("https://")) {
            updateState { it.copy(error = "Hub URL must begin with https://") }
            return
        }
        val cur = getState().credential ?: return
        val updated = cur.copy(hubUrl = trimmed)
        prefs.edit().putString(HopakVpnService.KEY_ADMIN_META, NativeJson.parser.encodeToString(updated)).apply()
        updateState { it.copy(credential = updated, error = null, notice = "Saved Hub URL.") }
        refreshAll()
    }

    fun removeCredential() {
        scope.launch(Dispatchers.IO) {
            KeystoreSeal.deleteSlot(appContext, HopakVpnService.SLOT_ADMIN_BUNDLE)
            prefs.edit().remove(HopakVpnService.KEY_ADMIN_META).apply()
            updateState { AdminUiState() }
        }
    }

    fun refreshAll() {
        val cred = getState().credential ?: return
        scope.launch {
            updateState { it.copy(isLoading = true, error = null) }
            val outcome = withContext(Dispatchers.IO) {
                buildClient(cred.hubUrl).mapCatching { client ->
                    val me = client.fetchMe().getOrNull()
                    val perms = me?.permissions?.toSet() ?: cred.permissions.toSet()
                    val auth = me?.authority ?: client.fetchAuthorityStatus().getOrNull()
                    val rawStatus = if (perms.contains(AdminPermission.READ)) {
                        client.fetchRawStatus().getOrThrow()
                    } else {
                        null
                    }
                    val snap = rawStatus?.let { AdminMeshSnapshot.parseStatusJson(it) }
                    val graph = if (perms.contains(AdminPermission.READ)) {
                        client.fetchGraph().getOrNull()
                            ?: rawStatus?.let { AdminBridge.buildGraphFromStatusIfNative(it, perms) }
                            ?: AdminMeshGraph()
                    } else {
                        AdminMeshGraph()
                    }
                    val hubCfg = if (perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.NODES)) {
                        client.fetchHubConfig().getOrNull()
                    } else {
                        null
                    }
                    val defense = if (perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.DEFENSE)) {
                        client.fetchDefense().getOrNull()
                    } else {
                        null
                    }
                    val pending = if (perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.INVITES)) {
                        client.fetchPendingInvites().getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                    val policy = if (perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.POLICY)) {
                        client.fetchPolicy().getOrNull()
                    } else {
                        null
                    }
                    val doctor = if (perms.contains(AdminPermission.READ)) client.fetchDoctor().getOrNull() else null
                    val rosterLog = if (perms.contains(AdminPermission.READ)) client.fetchRosterLog().getOrDefault(emptyList()) else emptyList()
                    val auditLog = if (perms.contains(AdminPermission.READ)) client.fetchAuditLog().getOrDefault(emptyList()) else emptyList()
                    val updates = if (perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.UPDATES)) {
                        client.fetchUpdateStatus().getOrNull()
                    } else {
                        null
                    }
                    val crl = if (perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.CERTS)) {
                        client.fetchCrl().getOrNull()
                    } else {
                        null
                    }
                    val certs = if (perms.contains(AdminPermission.CERTS)) client.fetchCerts().getOrDefault(emptyList()) else emptyList()
                    val users = if (perms.contains(AdminPermission.CERTS)) client.fetchUsers().getOrDefault(emptyList()) else emptyList()
                    RefreshBundle(
                        me = me,
                        authority = auth,
                        snapshot = snap,
                        graph = graph,
                        hubConfig = hubCfg,
                        defense = defense,
                        pending = pending,
                        policy = policy,
                        doctor = doctor,
                        rosterLog = rosterLog,
                        auditLog = auditLog,
                        updateStatus = updates,
                        crl = crl,
                        certs = certs,
                        users = users,
                    )
                }
            }
            outcome.fold(
                onSuccess = { b ->
                    updateState { cur ->
                        val nextPerms = b.me?.permissions?.toSet() ?: cur.effectivePermissions
                        val nextSec = if (cur.selectedSection.isAccessible(nextPerms)) {
                            cur.selectedSection
                        } else {
                            AdminSection.entries.firstOrNull { it.isAccessible(nextPerms) } ?: AdminSection.OVERVIEW
                        }
                        cur.copy(
                            selectedSection = nextSec,
                            isLoading = false,
                            liveAuth = b.me,
                            authority = b.authority,
                            snapshot = b.snapshot,
                            graph = b.graph,
                            hubConfig = b.hubConfig,
                            defense = b.defense,
                            pendingInvites = b.pending,
                            policy = b.policy,
                            doctor = b.doctor,
                            rosterLog = b.rosterLog,
                            auditLog = b.auditLog,
                            updateStatus = b.updateStatus,
                            crl = b.crl,
                            certs = b.certs,
                            users = b.users,
                            error = null,
                        )
                    }
                },
                onFailure = { handleError(it) },
            )
        }
    }

    fun refreshGraphOnly() {
        val cred = getState().credential ?: return
        if (!getState().has(AdminPermission.READ)) return
        scope.launch {
            val next = withContext(Dispatchers.IO) {
                buildClient(cred.hubUrl).mapCatching { client ->
                    client.fetchGraph().getOrNull()
                        ?: client.fetchRawStatus().getOrNull()?.let {
                            AdminBridge.buildGraphFromStatusIfNative(it, getState().effectivePermissions)
                        }
                }.getOrNull()
            }
            if (next != null) {
                updateState { it.copy(graph = next) }
            }
        }
    }

    // --- Authority Vault ---

    fun unlockAuthority(passphrase: String) = runAction(refresh = false) { client ->
        val auth = client.unlockAuthority(passphrase).getOrThrow()
        updateState { it.copy(authority = auth, showUnlockDialog = false, notice = "Hub authority signing key unlocked.") }
    }

    fun lockAuthority() = runAction(refresh = false) { client ->
        val auth = client.lockAuthority().getOrThrow()
        updateState { it.copy(authority = auth, notice = "Hub authority key locked & zeroized.") }
    }

    // --- Hub & Connections, Tunnel, Rekey, Netcheck, Edge Shield ---

    fun hubInit(name: String, endpoint: String, custody: String, passphrase: String) = runAction { client ->
        val res = client.hubInit(name, endpoint, custody, passphrase).getOrThrow()
        updateState {
            it.copy(
                authority = res.authority,
                notice = "Initialized hub ${res.name} (${res.mesh4}, roster #${res.rosterSerial}).",
            )
        }
    }

    fun hubJoin(token: String) = runAction { client ->
        val res = client.hubJoin(token).getOrThrow()
        updateState {
            it.copy(
                secretDialog = AdminSecretDialogState(
                    title = "Hub Enrolment Started (Node #${res.nodeId})",
                    subtitle = "Confirm this 26-character out-of-band fingerprint on the primary hub.",
                    payload = res.fingerprint,
                ),
            )
        }
    }

    fun hubRekey(phase: String, force: Boolean = false) = runAction { client ->
        val res = client.hubRekey(phase, force).getOrThrow()
        updateState { it.copy(notice = res.message) }
    }

    fun saveTunnelConfig(
        backend: String,
        gwBackend: String,
        protocols: String,
        certMode: String,
        quicPort: Int,
        gwQuicPort: Int,
        pqKem: String,
        pqSig: String,
        congestion: String,
        tcpFallback: String,
        tcpFallbackPort: Int,
        tcpListenMode: String,
        tcpSni: String,
        defenseMode: String,
        defenseNotrack: String,
        defenseAllowLan: Boolean,
        defenseAllow: List<String>,
        defenseBanTtlS: Long,
        defenseBanThreshold: Long,
        defenseFloodSources: Long,
    ) = runAction(refresh = false) { client ->
        val res = client.hubTunnelSet(
            backend, gwBackend, protocols, certMode, quicPort, gwQuicPort, pqKem, pqSig,
            congestion, tcpFallback, tcpFallbackPort, tcpListenMode, tcpSni, defenseMode,
            defenseNotrack, defenseAllowLan, defenseAllow, defenseBanTtlS, defenseBanThreshold,
            defenseFloodSources,
        ).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun runNetcheck(probes: List<String>) = runAction(refresh = false) { client ->
        val out = client.hubNetcheck(probes).getOrThrow()
        updateState { it.copy(netcheckOutput = out, notice = "Completed UDP netcheck.") }
    }

    fun updateMember(
        name: String,
        addRoles: List<String>,
        rmRoles: List<String>,
        addTags: List<String>,
        rmTags: List<String>,
        staticEndpoints: List<String>?,
        spokeEndpoint: String?,
        allowExits: List<String>?,
        force: Boolean,
    ) = runAction { client ->
        val res = client.nodeSet(
            name, addRoles, rmRoles, addTags, rmTags, staticEndpoints, spokeEndpoint, allowExits, force,
        ).getOrThrow()
        updateState { it.copy(notice = res.message) }
    }

    fun saveEdgeSetup(
        mode: String,
        wanIf: String,
        lanIf: String,
        lanCidr: String,
        lanGwIp: String,
        lanTopology: String,
        ipv6Mode: String,
        enforceDns: Boolean,
        allowLanToMesh: Boolean,
        upstreamDns: List<String>,
    ) = runAction(refresh = false) { client ->
        val res = client.hubEdgeSetup(
            mode, wanIf, lanIf, lanCidr, lanGwIp, lanTopology, ipv6Mode, enforceDns, allowLanToMesh, upstreamDns,
        ).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun addEdgeExtTrunk(name: String, config: String) = runAction(refresh = false) { client ->
        val res = client.hubEdgeExtAdd(name, config).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun removeEdgeExtTrunk(name: String) = runAction(refresh = false) { client ->
        val res = client.hubEdgeExtRm(name).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun selectEdgeExit(target: String) = runAction(refresh = false) { client ->
        val res = client.hubEdgeExitSelect(target).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun setEdgeFailMode(mode: String, ttl: String?) = runAction(refresh = false) { client ->
        val res = client.hubEdgeFailMode(mode, ttl).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun runEdgeDns(action: String, domain: String? = null, ttl: String? = null) = runAction(refresh = false) { client ->
        val res = client.hubEdgeDns(action, domain, ttl).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun runEdgeBypass(action: String, target: String) = runAction(refresh = false) { client ->
        val res = client.hubEdgeBypass(action, target).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    fun runEdgeFeeds(action: String, preset: String? = null) = runAction(refresh = false) { client ->
        val res = client.hubEdgeFeeds(action, preset).getOrThrow()
        val cfg = client.fetchHubConfig().getOrNull()
        updateState { it.copy(hubConfig = cfg ?: it.hubConfig, notice = res.message) }
    }

    // --- Devices (Spokes) ---

    fun addDevice(
        name: String,
        tags: List<String>,
        days: Int,
        exit: Boolean,
        dns: List<String>,
        lanEndpoint: String? = null,
        gateway: String? = null,
    ) = runAction { client ->
        val added = client.addDevice(name, exit, tags, days, dns, lanEndpoint, gateway).getOrThrow()
        updateState {
            it.copy(
                notice = "Added device '${added.name}' (roster #${added.rosterSerial}).",
                secretDialog = AdminSecretDialogState(
                    title = "Device Added: ${added.name}",
                    subtitle = "Shown once only. Scan the QR code or copy onto the target device now.",
                    payload = added.config,
                    secondaryTitle = if (added.lanConfig != null) "Home Wi-Fi Profile (LAN Endpoint)" else null,
                    secondaryPayload = added.lanConfig,
                ),
            )
        }
    }

    fun renewDevice(name: String, days: Int = 180) = runAction { client ->
        val res = client.renewDevice(name, days).getOrThrow()
        updateState { it.copy(notice = res.message) }
    }

    fun toggleDeviceExit(name: String, enabled: Boolean) = runAction { client ->
        val res = client.setDeviceExit(name, enabled).getOrThrow()
        updateState { it.copy(notice = res.message) }
    }

    fun removeDevice(name: String) = runAction { client ->
        val res = client.removeDevice(name).getOrThrow()
        updateState { it.copy(notice = res.message) }
    }

    // --- Members & Invites ---

    fun createInvite(name: String, tags: List<String>, roles: List<String>, expires: String) = runAction { client ->
        val res = client.createInvite(name, tags, roles, expires).getOrThrow()
        updateState {
            it.copy(
                secretDialog = AdminSecretDialogState(
                    title = "Join Invite: ${res.name}",
                    subtitle = "Run `sudo hopak join` on the target Linux host and confirm its 26-character fingerprint.",
                    payload = res.token,
                ),
            )
        }
    }

    fun confirmInvite(name: String, fingerprint: String) = runAction { client ->
        val res = client.confirmInvite(name, fingerprint).getOrThrow()
        updateState { it.copy(notice = res.message) }
    }

    fun revokeEntity(name: String) = runAction { client ->
        val res = client.revokeEntities(listOf(name)).getOrThrow()
        updateState { it.copy(notice = res.message) }
    }

    // --- Policy ---

    fun checkPolicy(toml: String) = runAction(refresh = false) { client ->
        val check = client.checkPolicy(toml).getOrThrow()
        updateState { it.copy(policyCheck = check) }
    }

    fun planPolicy(toml: String) = runAction(refresh = false) { client ->
        val plan = client.planPolicy(toml).getOrThrow()
        updateState { it.copy(policyPlan = plan) }
    }

    fun applyPolicy(toml: String, planHash: String) = runAction { client ->
        val res = client.applyPolicy(toml, planHash).getOrThrow()
        updateState { it.copy(policyPlan = null, notice = res.message) }
    }

    // --- UDP Defense ---

    fun banTarget(target: String, ttl: String?, reason: String?) = runAction(refresh = false) { client ->
        val res = client.banTarget(target, ttl, reason).getOrThrow()
        val def = client.fetchDefense().getOrNull()
        updateState { it.copy(defense = def ?: it.defense, notice = res.message) }
    }

    fun unbanTarget(target: String) = runAction(refresh = false) { client ->
        val res = client.unbanTarget(target).getOrThrow()
        val def = client.fetchDefense().getOrNull()
        updateState { it.copy(defense = def ?: it.defense, notice = res.message) }
    }

    // --- Updates ---

    fun checkUpdates() = runAction(refresh = false) { client ->
        val status = client.checkUpdates().getOrThrow()
        updateState { it.copy(updateStatus = status, notice = "Checked official PQC releases.") }
    }

    fun applyUpdate(dryRun: Boolean) = runAction(refresh = false) { client ->
        val res = client.applyUpdate(dryRun).getOrThrow()
        val status = client.fetchUpdateStatus().getOrNull()
        updateState { it.copy(updateStatus = status ?: it.updateStatus, notice = res.message) }
    }

    fun rollbackUpdate() = runAction(refresh = false) { client ->
        val res = client.rollbackUpdate().getOrThrow()
        val status = client.fetchUpdateStatus().getOrNull()
        updateState { it.copy(updateStatus = status ?: it.updateStatus, notice = res.message) }
    }

    // --- Admin Certs, CSR Invites, CRL & Web Users ---

    fun issueCert(name: String, spokeName: String?, permissions: List<AdminPermission>, days: Int) =
        runAction(refresh = false) { client ->
            val res = client.issueCert(name, spokeName, permissions, days).getOrThrow()
            val certs = client.fetchCerts().getOrDefault(getState().certs)
            updateState {
                it.copy(
                    certs = certs,
                    secretDialog = AdminSecretDialogState(
                        title = "Mobile Admin Cert: ${res.record.name}",
                        subtitle = "Shown once only. Import this hpkadm1 bundle on iOS or Android.",
                        payload = res.iosBundle,
                    ),
                )
            }
        }

    fun createCertInvite(name: String, spokeName: String?, permissions: List<AdminPermission>, days: Int) =
        runAction(refresh = false) { client ->
            val res = client.createCertInvite(name, spokeName, permissions, days).getOrThrow()
            updateState {
                it.copy(
                    secretDialog = AdminSecretDialogState(
                        title = "CSR Enrollment QR: ${res.name}",
                        subtitle = "Private-key-free hpkadm2 token. Scan on iOS/Android to generate an on-device P-521 key and enroll.",
                        payload = res.enrollToken,
                    ),
                )
            }
        }

    fun updateCertPerms(certId: String, permissions: List<AdminPermission>) = runAction(refresh = false) { client ->
        client.updateCertPerms(certId, permissions).getOrThrow()
        val certs = client.fetchCerts().getOrDefault(getState().certs)
        updateState { it.copy(certs = certs, notice = "Updated permissions for $certId.") }
    }

    fun rotateCert(certId: String) = runAction(refresh = false) { client ->
        val res = client.rotateCert(certId).getOrThrow()
        val certs = client.fetchCerts().getOrDefault(getState().certs)
        val crl = client.fetchCrl().getOrNull()
        updateState {
            it.copy(
                certs = certs,
                crl = crl ?: it.crl,
                secretDialog = AdminSecretDialogState(
                    title = "Rotated Cert: ${res.record.name}",
                    subtitle = "Previous certificate revoked. Import this new hpkadm1 bundle now.",
                    payload = res.iosBundle,
                ),
            )
        }
    }

    fun revokeCert(certId: String) = runAction(refresh = false) { client ->
        client.revokeCert(certId).getOrThrow()
        val certs = client.fetchCerts().getOrDefault(getState().certs)
        val crl = client.fetchCrl().getOrNull()
        updateState { it.copy(certs = certs, crl = crl ?: it.crl, notice = "Revoked certificate $certId.") }
    }

    fun refreshCrl() = runAction(refresh = false) { client ->
        val crl = client.refreshCrl().getOrThrow()
        updateState { it.copy(crl = crl, notice = "Refreshed Hub Admin CA CRL.") }
    }

    fun createUser(username: String, password: String, permissions: List<AdminPermission>) =
        runAction(refresh = false) { client ->
            client.createUser(username, password, permissions).getOrThrow()
            val users = client.fetchUsers().getOrDefault(getState().users)
            updateState { it.copy(users = users, notice = "Created web user $username.") }
        }

    fun toggleUserDisabled(username: String, disabled: Boolean) = runAction(refresh = false) { client ->
        client.updateUser(username, null, disabled).getOrThrow()
        val users = client.fetchUsers().getOrDefault(getState().users)
        updateState {
            it.copy(
                users = users,
                notice = if (disabled) "Disabled web user $username." else "Enabled web user $username.",
            )
        }
    }

    fun setUserPassword(username: String, password: String) = runAction(refresh = false) { client ->
        client.setUserPassword(username, password).getOrThrow()
        updateState { it.copy(notice = "Updated password for $username.") }
    }

    fun deleteUser(username: String) = runAction(refresh = false) { client ->
        client.deleteUser(username).getOrThrow()
        val users = client.fetchUsers().getOrDefault(getState().users)
        updateState { it.copy(users = users, notice = "Deleted web user $username.") }
    }

    // --- Internals ---

    private fun runAction(refresh: Boolean = true, block: suspend (AdminClient) -> Unit) {
        val cred = getState().credential ?: return
        scope.launch {
            updateState { it.copy(isLoading = true, error = null) }
            val result = withContext(Dispatchers.IO) {
                buildClient(cred.hubUrl).mapCatching { client ->
                    block(client)
                }
            }
            result.fold(
                onSuccess = {
                    updateState { it.copy(isLoading = false) }
                    if (refresh) refreshAll()
                },
                onFailure = { handleError(it) },
            )
        }
    }

    private fun handleError(err: Throwable) {
        val locked = (err as? AdminApiException)?.isAuthorityLocked == true
        updateState {
            it.copy(
                isLoading = false,
                showUnlockDialog = if (locked) true else it.showUnlockDialog,
                error = err.message ?: "Hub admin request failed.",
            )
        }
    }

    private fun buildClient(hubUrl: String): Result<AdminClient> = runCatching {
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

    private data class RefreshBundle(
        val me: AdminMeResponse?,
        val authority: AdminAuthorityStatus?,
        val snapshot: AdminMeshSnapshot?,
        val graph: AdminMeshGraph,
        val hubConfig: AdminHubConfigSnapshot?,
        val defense: AdminDefenseSnapshot?,
        val pending: List<AdminPendingRedemption>,
        val policy: AdminPolicyDocument?,
        val doctor: AdminDoctorReport?,
        val rosterLog: List<AdminRosterLogEntry>,
        val auditLog: List<AdminAuditEntry>,
        val updateStatus: AdminUpdateStatus?,
        val crl: AdminCrlSummary?,
        val certs: List<AdminClientCertRecord>,
        val users: List<AdminWebUserRecord>,
    )
}
