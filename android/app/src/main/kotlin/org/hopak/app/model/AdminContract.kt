package org.hopak.app.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import org.hopak.app.jni.HopakNative
import java.text.DateFormat
import java.util.Date

// Common administration contract mirroring `crates/hopak-admin` wire-for-wire so Web, TUI,
// iOS, and Android share identical permissions, 9 sections, DTOs, custody presentation,
// topology graph models, and validation helpers.

object AdminPermissionPresets {
    val VIEWER: Set<AdminPermission> = setOf(AdminPermission.READ)
    val OPERATOR: Set<AdminPermission> = setOf(
        AdminPermission.READ,
        AdminPermission.DEVICES,
        AdminPermission.INVITES,
        AdminPermission.DEFENSE,
    )
    val FULL: Set<AdminPermission> = AdminPermission.entries.toSet()
}

val Set<AdminPermission>.canSignAuthority: Boolean
    get() = contains(AdminPermission.DEVICES) ||
        contains(AdminPermission.INVITES) ||
        contains(AdminPermission.NODES) ||
        contains(AdminPermission.POLICY)

val Set<AdminPermission>.canManageRuntimeEdge: Boolean
    get() = contains(AdminPermission.NODES) || contains(AdminPermission.DEFENSE)

/** Canonical 9 administration sections matching `hopak_admin::perms::AdminSection`. */
@Serializable
enum class AdminSection(
    val wireName: String,
    val title: String,
    val shortTitle: String,
    val subtitle: String,
) {
    @SerialName("overview")
    OVERVIEW(
        "overview",
        "Overview",
        "Overview",
        "Hub health, roster serial, coordinator state, and onboarding",
    ),

    @SerialName("graph")
    GRAPH(
        "graph",
        "Network Graph",
        "Graph",
        "Live topology of hubs, peers, and devices with contextual actions",
    ),

    @SerialName("hub")
    HUB(
        "hub",
        "Hub & Connections",
        "Hub & Edge",
        "Hub endpoints, roles, PQC transport, key rotation, and Edge Shield",
    ),

    @SerialName("devices")
    DEVICES(
        "devices",
        "Phones & Laptops (QR)",
        "Devices",
        "Add, renew, toggle internet exit, and revoke mobile/laptop spokes",
    ),

    @SerialName("members")
    MEMBERS(
        "members",
        "Linux Servers (Mesh)",
        "Members",
        "Invite Linux servers, confirm fingerprints, edit roles, and revoke",
    ),

    @SerialName("policy")
    POLICY(
        "policy",
        "Access Rules (Policy)",
        "Policy",
        "Edit, test, preview diff, and sign default-deny mesh firewall rules",
    ),

    @SerialName("defense")
    DEFENSE(
        "defense",
        "UDP Flood Shield",
        "Defense",
        "Adaptive UDP flood shield KPIs, manual IP/CIDR bans, and active bans",
    ),

    @SerialName("diagnostics")
    DIAGNOSTICS(
        "diagnostics",
        "Diagnostics & Updates",
        "Diagnostics",
        "PQC software updates, host doctor checks, roster history, and audit log",
    ),

    @SerialName("access")
    ACCESS(
        "access",
        "Admin & Mobile Certs",
        "Access",
        "Mobile mTLS certificates, CSR invites, CRLs, and web admin users",
    );

    fun isAccessible(perms: Set<AdminPermission>): Boolean = when (this) {
        OVERVIEW, GRAPH -> perms.contains(AdminPermission.READ)
        HUB -> perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.NODES) || perms.contains(AdminPermission.DEFENSE)
        DEVICES -> perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.DEVICES)
        MEMBERS -> perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.INVITES) || perms.contains(AdminPermission.NODES)
        POLICY -> perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.POLICY)
        DEFENSE -> perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.DEFENSE)
        DIAGNOSTICS -> perms.contains(AdminPermission.READ) || perms.contains(AdminPermission.UPDATES)
        ACCESS -> perms.contains(AdminPermission.CERTS)
    }

    fun canMutate(perms: Set<AdminPermission>): Boolean = when (this) {
        OVERVIEW -> perms.contains(AdminPermission.NODES)
        GRAPH -> perms.contains(AdminPermission.DEVICES) || perms.contains(AdminPermission.INVITES) || perms.contains(AdminPermission.NODES)
        HUB -> perms.contains(AdminPermission.NODES) || perms.contains(AdminPermission.DEFENSE)
        DEVICES -> perms.contains(AdminPermission.DEVICES)
        MEMBERS -> perms.contains(AdminPermission.INVITES) || perms.contains(AdminPermission.NODES)
        POLICY -> perms.contains(AdminPermission.POLICY)
        DEFENSE -> perms.contains(AdminPermission.DEFENSE)
        DIAGNOSTICS -> perms.contains(AdminPermission.UPDATES)
        ACCESS -> perms.contains(AdminPermission.CERTS)
    }
}

/** Standardized authority custody presentation matching `hopak_admin::types::AuthorityCustodyView`. */
data class AdminAuthorityCustodyView(
    val custodyBadge: String,
    val custodySummary: String,
    val unlockTitle: String,
    val unlockDescription: String,
    val secretLabel: String?,
    val minSecretLen: Int,
    val submitLabel: String,
    val requiresSecret: Boolean,
    val isTpm: Boolean,
) {
    companion object {
        fun derive(
            custodyMode: String?,
            algorithm: String?,
            viaSignerd: Boolean?,
            requiresSecret: Boolean?,
        ): AdminAuthorityCustodyView {
            val mode = custodyMode ?: "software_v2"
            val isTpm = mode == "tpm_pcr_only" || mode == "tpm_pin"
            val (badge, longMode) = when (mode) {
                "tpm_pcr_only" -> "TPM 2.0 · PCR-only" to "TPM 2.0 (PCR-only, PIN-less)"
                "tpm_pin" -> "TPM 2.0 · PIN + PCR" to "TPM 2.0 + Owner PIN"
                "software_v2" -> "Software · hpkseal v2" to "Software (hpkseal v2)"
                "software_v1" -> "Software · hpkseal v1" to "Software (legacy hpkseal v1)"
                else -> "Uninitialized" to "Not initialized"
            }
            val summaryParts = buildList {
                add(longMode)
                if (!algorithm.isNullOrBlank()) add(algorithm)
                if (viaSignerd == true) add("via hopak-signerd")
            }
            val summary = summaryParts.joinToString(" · ")
            return when (mode) {
                "tpm_pcr_only" -> AdminAuthorityCustodyView(
                    custodyBadge = badge,
                    custodySummary = summary,
                    unlockTitle = "TPM 2.0 Authority Key (PCR-only)",
                    unlockDescription = "Hardware TPM 2.0 (PCR 0, 2, 7) with post-quantum HybridP256MlDsa87. No passphrase or PIN is required.",
                    secretLabel = null,
                    minSecretLen = 0,
                    submitLabel = "Unlock via TPM 2.0",
                    requiresSecret = false,
                    isTpm = true,
                )
                "tpm_pin" -> AdminAuthorityCustodyView(
                    custodyBadge = badge,
                    custodySummary = summary,
                    unlockTitle = "Unlock TPM 2.0 Authority Key",
                    unlockDescription = "Enter the TPM 2.0 owner PIN bound to PCR [0, 2, 7] (hardware dictionary-attack protected).",
                    secretLabel = "TPM 2.0 Owner PIN (min 8 chars)",
                    minSecretLen = 8,
                    submitLabel = "Unlock with TPM PIN",
                    requiresSecret = true,
                    isTpm = true,
                )
                else -> AdminAuthorityCustodyView(
                    custodyBadge = badge,
                    custodySummary = summary,
                    unlockTitle = "Unlock Authority Signing Key",
                    unlockDescription = "Enter the authority key passphrase to unseal the key into zeroized RAM until the idle timer expires or you lock it.",
                    secretLabel = "Authority Key Passphrase",
                    minSecretLen = 1,
                    submitLabel = "Unlock Authority Key",
                    requiresSecret = requiresSecret ?: true,
                    isTpm = isTpm,
                )
            }
        }
    }
}

/**
 * Pure bridge helpers delegating to the shared Rust `crates/hopak-admin` C ABI (`HopakNative`)
 * on Android devices while keeping an identical pure-Kotlin fallback for host JVM unit tests.
 */
object AdminBridge {
    private val safeSegment = Regex("^[A-Za-z0-9._-]+$")
    private val fpSplit = Regex("[\\s-]+")

    fun isValidPathSegment(raw: String): Boolean =
        raw.isNotEmpty() && raw != "." && raw != ".." && safeSegment.matches(raw)

    fun parseCsv(raw: String): List<String> =
        raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }

    data class ListDiff(val added: List<String>, val removed: List<String>)

    fun computeDiff(previous: List<String>, next: List<String>): ListDiff {
        val prevSet = previous.toSet()
        val nextSet = next.toSet()
        return ListDiff(
            added = next.filter { !prevSet.contains(it) },
            removed = previous.filter { !nextSet.contains(it) },
        )
    }

    fun matchesFingerprint(input: String, expected: String): Boolean {
        if (HopakNative.isLoaded) {
            val nativeRes = HopakNative.adminMatchFingerprint(input, expected)
            if (nativeRes == 1) return true
            if (nativeRes == 0) return false
        }
        val inGroups = input.lowercase().split(fpSplit).filter { it.isNotEmpty() }
        val expGroups = expected.lowercase().split(fpSplit).filter { it.isNotEmpty() }
        if (inGroups.isEmpty() || expGroups.isEmpty()) return false
        if (inGroups == expGroups) return true
        return expGroups.size >= 2 && inGroups.size == 2 && expGroups.takeLast(2) == inGroups
    }

    fun buildGraphFromStatusIfNative(statusJson: String, perms: Set<AdminPermission>): AdminMeshGraph? {
        if (!HopakNative.isLoaded) return null
        val csv = perms.joinToString(",") { it.wireName }
        val out = HopakNative.adminBuildGraphJson(statusJson, csv) ?: return null
        return runCatching { NativeJson.parser.decodeFromString<AdminMeshGraph>(out) }.getOrNull()
    }

    fun formatUnixTime(secs: Long?): String {
        if (secs == null || secs <= 0L) return "-"
        return DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
            .format(Date(secs * 1000L))
    }
}

// MARK: - Canonical Wire DTOs (matching `crates/hopak-admin`)

@Serializable
data class AdminAuthorityStatus(
    val unlocked: Boolean = false,
    @SerialName("remaining_secs") val remainingSecs: Long = 0L,
    @SerialName("idle_timeout_secs") val idleTimeoutSecs: Long = 0L,
    @SerialName("key_fingerprint") val keyFingerprint: String? = null,
    @SerialName("custody_mode") val custodyMode: String? = null,
    val algorithm: String? = null,
    @SerialName("via_signerd") val viaSignerd: Boolean? = null,
    @SerialName("requires_secret") val requiresSecret: Boolean? = null,
) {
    val custodyView: AdminAuthorityCustodyView
        get() = AdminAuthorityCustodyView.derive(custodyMode, algorithm, viaSignerd, requiresSecret)
}

@Serializable
data class AdminMeResponse(
    @SerialName("auth_kind") val authKind: String = "",
    val actor: String = "",
    val name: String = "",
    @SerialName("cert_id") val certId: String? = null,
    @SerialName("spoke_name") val spokeName: String? = null,
    val permissions: List<AdminPermission> = emptyList(),
    val authority: AdminAuthorityStatus = AdminAuthorityStatus(),
    @SerialName("ca_fingerprint") val caFingerprint: String = "",
    @SerialName("default_hub_url") val defaultHubUrl: String = "",
)

@Serializable
data class AdminActionOutcome(
    val message: String,
    @SerialName("roster_serial") val rosterSerial: Long? = null,
    val details: List<String> = emptyList(),
)

@Serializable
data class AdminDeviceAddResponse(
    val name: String,
    @SerialName("roster_serial") val rosterSerial: Long,
    val config: String,
    @SerialName("lan_config") val lanConfig: String? = null,
    val details: List<String> = emptyList(),
)

@Serializable
data class AdminInviteCreateResponse(
    val name: String,
    @SerialName("node_id") val nodeId: Int = 0,
    @SerialName("roster_serial") val rosterSerial: Long = 0L,
    val token: String,
    @SerialName("not_after") val notAfter: Long = 0L,
    val details: List<String> = emptyList(),
)

@Serializable
data class AdminPendingRedemption(
    val name: String,
    @SerialName("node_id") val nodeId: Int = 0,
    val fingerprint: String = "",
    @SerialName("not_after") val notAfter: Long = 0L,
    val lapsed: Boolean = false,
) {
    val id: String get() = "$nodeId-$name"
}

@Serializable
data class AdminPolicyDocument(
    @SerialName("roster_serial") val rosterSerial: Long = 0L,
    val toml: String = "",
)

@Serializable
data class AdminPolicyCheckResponse(
    val ok: Boolean = false,
    @SerialName("tests_run") val testsRun: Int = 0,
    @SerialName("tests_passed") val testsPassed: Int = 0,
    val lines: List<String> = emptyList(),
)

@Serializable
data class AdminPolicyPlanResponse(
    val ok: Boolean = false,
    @SerialName("plan_hash") val planHash: String = "",
    val added: List<String> = emptyList(),
    val removed: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
)

@Serializable
data class AdminDoctorCheck(
    val status: String,
    val message: String,
    val advice: String? = null,
)

@Serializable
data class AdminDoctorReport(
    val pass: Int = 0,
    val warn: Int = 0,
    val fail: Int = 0,
    val checks: List<AdminDoctorCheck> = emptyList(),
)

@Serializable
data class AdminRosterLogEntry(
    val serial: Long = 0L,
    val hash: String = "",
    @SerialName("issued_at") val issuedAt: Long = 0L,
    @SerialName("signer_key_id") val signerKeyId: String = "",
    val writer: String = "",
    val members: Int = 0,
    val spokes: Int = 0,
    val invites: Int = 0,
)

@Serializable
data class AdminAuditEntry(
    val id: Long = 0L,
    val ts: Long = 0L,
    val actor: String = "",
    @SerialName("auth_kind") val authKind: String = "",
    val action: String = "",
    val target: String = "",
    val outcome: String = "",
    val detail: String = "",
)

@Serializable
data class AdminUpdateStatus(
    @SerialName("current_version") val currentVersion: String = "",
    val repository: String = "",
    @SerialName("pqc_suite") val pqcSuite: String = "",
    @SerialName("trusted_key_count") val trustedKeyCount: Int = 0,
    @SerialName("install_method") val installMethod: String = "",
    @SerialName("timer_enabled") val timerEnabled: Boolean? = null,
    @SerialName("latest_version") val latestVersion: String? = null,
    @SerialName("latest_tag") val latestTag: String? = null,
    @SerialName("update_available") val updateAvailable: Boolean = false,
    @SerialName("signature_status") val signatureStatus: String? = null,
    @SerialName("signing_key_fingerprint") val signingKeyFingerprint: String? = null,
    @SerialName("pqc_tls_posture") val pqcTlsPosture: String? = null,
    @SerialName("release_url") val releaseUrl: String? = null,
    @SerialName("published_at") val publishedAt: String? = null,
    @SerialName("last_checked_at") val lastCheckedAt: Long? = null,
    @SerialName("last_applied_at") val lastAppliedAt: Long? = null,
    @SerialName("last_outcome") val lastOutcome: String? = null,
    @SerialName("rollback_version") val rollbackVersion: String? = null,
)

@Serializable
data class AdminWebUserRecord(
    val username: String,
    val permissions: List<AdminPermission> = emptyList(),
    val disabled: Boolean = false,
    @SerialName("created_at") val createdAt: Long = 0L,
    @SerialName("updated_at") val updatedAt: Long = 0L,
)

@Serializable
data class AdminClientCertRecord(
    @SerialName("cert_id") val certId: String,
    val name: String,
    @SerialName("spoke_name") val spokeName: String? = null,
    val fingerprint: String = "",
    @SerialName("cert_serial_hex") val certSerialHex: String? = null,
    val permissions: List<AdminPermission> = emptyList(),
    @SerialName("issued_at") val issuedAt: Long = 0L,
    @SerialName("not_after") val notAfter: Long = 0L,
    @SerialName("revoked_at") val revokedAt: Long? = null,
    @SerialName("last_seen_at") val lastSeenAt: Long? = null,
)

@Serializable
data class AdminIssueCertResponse(
    val record: AdminClientCertRecord,
    @SerialName("ios_bundle") val iosBundle: String,
)

@Serializable
data class AdminCertInviteResponse(
    @SerialName("invite_id") val inviteId: String,
    val name: String,
    @SerialName("spoke_name") val spokeName: String? = null,
    val permissions: List<AdminPermission> = emptyList(),
    @SerialName("valid_days") val validDays: Int = 90,
    @SerialName("expires_at") val expiresAt: Long = 0L,
    @SerialName("enroll_token") val enrollToken: String,
)

@Serializable
data class AdminCrlSummary(
    @SerialName("crl_number") val crlNumber: Long = 0L,
    @SerialName("this_update") val thisUpdate: Long = 0L,
    @SerialName("next_update") val nextUpdate: Long = 0L,
    @SerialName("entries_count") val entriesCount: Int = 0,
)

@Serializable
data class AdminGraphCaption(
    val text: String = "",
    val tone: String = "muted",
)

@Serializable
data class AdminGraphField(
    val label: String = "",
    val value: String = "",
    val tone: String = "muted",
    val mono: Boolean = false,
)

@Serializable
data class AdminSummarySegment(
    val text: String = "",
    val tone: String = "muted",
)

@Serializable
data class AdminNodeAction(
    val kind: String,
    val label: String,
    val target: String? = null,
    @SerialName("required_permission") val requiredPermission: AdminPermission = AdminPermission.READ,
    val destructive: Boolean = false,
)

@Serializable
data class AdminGraphNode(
    val index: Int = 0,
    val kind: String = "peer",
    val key: String = "",
    val label: String = "",
    val name: String? = null,
    val id: Long? = null,
    val layer: Int = 0,
    val parent: Int? = null,
    val children: List<Int> = emptyList(),
    val state: String = "roster",
    val live: Boolean = false,
    @SerialName("unseen_here") val unseenHere: Boolean = false,
    val coordinator: Boolean = false,
    val devices: Int = 0,
    val hub: Boolean = false,
    val roles: List<String> = emptyList(),
    val v4: String? = null,
    val v6: String? = null,
    val caption: AdminGraphCaption = AdminGraphCaption(),
    val fields: List<AdminGraphField> = emptyList(),
    val summary: List<AdminSummarySegment> = emptyList(),
    val actions: List<AdminNodeAction> = emptyList(),
)

@Serializable
data class AdminMeshGraph(
    val nodes: List<AdminGraphNode> = emptyList(),
)

@Serializable
data class AdminHubMemberConfig(
    @SerialName("node_id") val nodeId: Int = 0,
    val name: String = "",
    @SerialName("is_self") val isSelf: Boolean = false,
    val app4: String? = null,
    val app6: String? = null,
    val roles: List<String> = emptyList(),
    val tags: List<String> = emptyList(),
    @SerialName("static_endpoints") val staticEndpoints: List<String> = emptyList(),
    @SerialName("spoke_endpoint") val spokeEndpoint: String? = null,
    @SerialName("allowed_exits") val allowedExits: List<String> = emptyList(),
    val path: String? = null,
    @SerialName("path_detail") val pathDetail: String? = null,
    @SerialName("live_endpoint") val liveEndpoint: String? = null,
    @SerialName("handshake_age_s") val handshakeAgeS: Long? = null,
    @SerialName("rx_bytes") val rxBytes: Long? = null,
    @SerialName("tx_bytes") val txBytes: Long? = null,
    @SerialName("gossip_live") val gossipLive: Boolean = false,
    @SerialName("gossip_serial") val gossipSerial: Long? = null,
)

@Serializable
data class AdminHubTunnelConfig(
    @SerialName("compiled_backends") val compiledBackends: String = "both",
    val backend: String = "auto",
    @SerialName("gw_backend") val gwBackend: String = "auto",
    val protocols: String = "wg,quic",
    @SerialName("wg_port") val wgPort: Int = 51820,
    @SerialName("gw_port") val gwPort: Int = 51821,
    @SerialName("quic_port") val quicPort: Int = 443,
    @SerialName("gw_quic_port") val gwQuicPort: Int = 4433,
    @SerialName("cert_mode") val certMode: String = "self-signed",
    @SerialName("owner_ca_configured") val ownerCaConfigured: Boolean = false,
    @SerialName("pq_kem") val pqKem: String = "hybrid",
    @SerialName("pq_sig") val pqSig: String = "hybrid",
    val congestion: String = "cubic",
    @SerialName("tcp_fallback") val tcpFallback: String = "auto",
    @SerialName("tcp_fallback_port") val tcpFallbackPort: Int = 443,
    @SerialName("tcp_fallback_listen_mode") val tcpFallbackListenMode: String = "direct",
    @SerialName("tcp_fallback_sni") val tcpFallbackSni: String = "",
    @SerialName("defense_mode") val defenseMode: String = "enforce",
    @SerialName("defense_notrack") val defenseNotrack: String = "auto",
    @SerialName("defense_allow_lan") val defenseAllowLan: Boolean = true,
    @SerialName("defense_allow") val defenseAllow: List<String> = emptyList(),
    @SerialName("defense_ban_ttl_s") val defenseBanTtlS: Long = 900L,
    @SerialName("defense_ban_threshold") val defenseBanThreshold: Long = 60L,
    @SerialName("defense_flood_sources") val defenseFloodSources: Long = 32L,
    @SerialName("mesh_key") val meshKey: String? = null,
    @SerialName("next_mesh_key") val nextMeshKey: String? = null,
    @SerialName("mesh_key_lifecycle") val meshKeyLifecycle: String? = null,
    @SerialName("mesh_key_issued_at") val meshKeyIssuedAt: Long? = null,
    @SerialName("mesh_key_rotation_due_at") val meshKeyRotationDueAt: Long? = null,
    @SerialName("mesh_key_expires_at") val meshKeyExpiresAt: Long? = null,
)

@Serializable
data class AdminHubInitResult(
    val name: String,
    @SerialName("mesh_id") val meshId: String,
    val mesh4: String,
    val endpoint: String,
    @SerialName("roster_serial") val rosterSerial: Long,
    val authority: AdminAuthorityStatus,
    val details: List<String> = emptyList(),
)

@Serializable
data class AdminHubJoinResult(
    @SerialName("node_id") val nodeId: Int,
    @SerialName("coordinator_id") val coordinatorId: Int,
    @SerialName("mesh_id") val meshId: String,
    val fingerprint: String,
    @SerialName("not_after") val notAfter: Long,
    val details: List<String> = emptyList(),
)

data class AdminEdgeSettingsView(
    val mode: String = "off",
    val wanIf: String = "",
    val lanIf: String = "",
    val lanCidr: String = "192.168.50.0/24",
    val lanGwIp: String = "192.168.50.1",
    val lanTopology: String = "router",
    val failMode: String = "closed",
    val ipv6Mode: String = "drop",
    val enforceDns: Boolean = true,
    val allowLanToMesh: Boolean = false,
    val upstreamDns: List<String> = listOf("1.1.1.1", "9.9.9.9"),
    val bypassTargets: List<String> = emptyList(),
    val extExits: List<String> = emptyList(),
)

data class AdminFeedPresetView(
    val id: String,
    val name: String,
    val tier: String,
    val enabled: Boolean,
    val entries: Int,
)

data class AdminHubConfigSnapshot(
    val initialised: Boolean,
    val hasAuthorityKey: Boolean,
    val tpmAvailable: Boolean,
    val authorityCustody: String?,
    val authorityAlgorithm: String?,
    val nodeId: Int?,
    val hubName: String?,
    val mesh4: String?,
    val dnsSuffix: String,
    val rosterSerial: Long?,
    val members: List<AdminHubMemberConfig>,
    val tunnel: AdminHubTunnelConfig,
    val edgeSettings: AdminEdgeSettingsView,
    val feedPresets: List<AdminFeedPresetView>,
    val activeExit: String?,
) {
    companion object {
        @Serializable
        private data class CoreConfig(
            val initialised: Boolean = true,
            @SerialName("has_authority_key") val hasAuthorityKey: Boolean = false,
            @SerialName("tpm_available") val tpmAvailable: Boolean = false,
            @SerialName("authority_custody") val authorityCustody: String? = null,
            @SerialName("authority_algorithm") val authorityAlgorithm: String? = null,
            @SerialName("node_id") val nodeId: Int? = null,
            @SerialName("hub_name") val hubName: String? = null,
            val mesh4: String? = null,
            @SerialName("dns_suffix") val dnsSuffix: String = "hopak.internal",
            @SerialName("roster_serial") val rosterSerial: Long? = null,
            val members: List<AdminHubMemberConfig> = emptyList(),
            val tunnel: AdminHubTunnelConfig = AdminHubTunnelConfig(),
        )

        private fun JsonObject.str(key: String): String? =
            (this[key] as? JsonPrimitive)?.contentOrNull

        private fun JsonObject.bool(key: String): Boolean? =
            (this[key] as? JsonPrimitive)?.booleanOrNull

        private fun JsonObject.strList(key: String): List<String> =
            (this[key] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } ?: emptyList()

        fun parse(rawJson: String): AdminHubConfigSnapshot {
            val core = NativeJson.parser.decodeFromString<CoreConfig>(rawJson)
            val root = NativeJson.parser.parseToJsonElement(rawJson).jsonObject
            val edge = root["edge"] as? JsonObject ?: JsonObject(emptyMap())
            val settingsObj = edge["settings"] as? JsonObject ?: edge
            val feedsObj = edge["feeds"] as? JsonObject ?: JsonObject(emptyMap())
            val presetsArr = (feedsObj["presets"] as? JsonArray) ?: (edge["feed_presets"] as? JsonArray)
            val presets = presetsArr?.mapNotNull { el ->
                val obj = el as? JsonObject ?: return@mapNotNull null
                val id = obj.str("id") ?: obj.str("name") ?: return@mapNotNull null
                AdminFeedPresetView(
                    id = id,
                    name = obj.str("name") ?: id,
                    tier = obj.str("tier") ?: "tier1",
                    enabled = obj.bool("enabled") ?: false,
                    entries = (obj["entries"] as? JsonPrimitive)?.intOrNull ?: 0,
                )
            } ?: emptyList()

            val extExits = when (val raw = edge["ext_exits"] ?: settingsObj["ext_exits"]) {
                is JsonArray -> raw.mapNotNull { el ->
                    when (el) {
                        is JsonPrimitive -> el.contentOrNull
                        is JsonObject -> el.str("name")
                        else -> null
                    }
                }
                else -> emptyList()
            }

            val bypass = settingsObj.strList("bypass_targets").ifEmpty { edge.strList("bypass_targets") }

            val edgeSettings = AdminEdgeSettingsView(
                mode = settingsObj.str("mode") ?: "off",
                wanIf = settingsObj.str("wan_if") ?: "",
                lanIf = settingsObj.str("lan_if") ?: "",
                lanCidr = settingsObj.str("lan_cidr") ?: "192.168.50.0/24",
                lanGwIp = settingsObj.str("lan_gw_ip") ?: "192.168.50.1",
                lanTopology = settingsObj.str("lan_topology") ?: "router",
                failMode = settingsObj.str("fail_mode") ?: edge.str("fail_mode") ?: "closed",
                ipv6Mode = settingsObj.str("ipv6_mode") ?: "drop",
                enforceDns = settingsObj.bool("enforce_dns") ?: true,
                allowLanToMesh = settingsObj.bool("allow_lan_to_mesh") ?: false,
                upstreamDns = settingsObj.strList("upstream_dns").ifEmpty { listOf("1.1.1.1", "9.9.9.9") },
                bypassTargets = bypass,
                extExits = extExits,
            )

            return AdminHubConfigSnapshot(
                initialised = core.initialised,
                hasAuthorityKey = core.hasAuthorityKey,
                tpmAvailable = core.tpmAvailable,
                authorityCustody = core.authorityCustody,
                authorityAlgorithm = core.authorityAlgorithm,
                nodeId = core.nodeId,
                hubName = core.hubName,
                mesh4 = core.mesh4,
                dnsSuffix = core.dnsSuffix,
                rosterSerial = core.rosterSerial,
                members = core.members,
                tunnel = core.tunnel,
                edgeSettings = edgeSettings,
                feedPresets = presets,
                activeExit = edge.str("active_exit") ?: settingsObj.str("active_exit"),
            )
        }
    }
}

data class AdminDefenseBanItem(
    val target: String,
    val scope: String,
    val origin: String,
    val remainingSecs: Int?,
)

data class AdminDefenseSnapshot(
    val mode: String,
    val activeBans: Int,
    val totalDrops: Int,
    val floodPorts: List<Int>,
    val bans: List<AdminDefenseBanItem>,
) {
    companion object {
        fun parse(statusJson: String, bansJson: String): AdminDefenseSnapshot {
            val statusObj = runCatching {
                NativeJson.parser.parseToJsonElement(statusJson).jsonObject
            }.getOrNull() ?: JsonObject(emptyMap())
            val bansObj = runCatching {
                NativeJson.parser.parseToJsonElement(bansJson).jsonObject
            }.getOrNull() ?: JsonObject(emptyMap())
            val rows = (bansObj["bans"] as? JsonArray).orEmpty()
            val items = rows.mapNotNull { el ->
                val row = el as? JsonObject ?: return@mapNotNull null
                val target = (row["target"] as? JsonPrimitive)?.contentOrNull
                    ?: (row["key"] as? JsonPrimitive)?.contentOrNull
                    ?: return@mapNotNull null
                AdminDefenseBanItem(
                    target = target,
                    scope = (row["scope"] as? JsonPrimitive)?.contentOrNull ?: "-",
                    origin = (row["origin"] as? JsonPrimitive)?.contentOrNull ?: "-",
                    remainingSecs = (row["remaining_s"] as? JsonPrimitive)?.intOrNull,
                )
            }
            val floodPorts = (statusObj["flood_ports"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.intOrNull }
                .orEmpty()
            val mode = (statusObj["mode"] as? JsonPrimitive)?.contentOrNull ?: "off"
            val activeBans = (statusObj["active_bans"] as? JsonPrimitive)?.intOrNull ?: items.size
            val totalDrops = (statusObj["total_drops"] as? JsonPrimitive)?.intOrNull
                ?: (statusObj["dropped_total"] as? JsonPrimitive)?.intOrNull
                ?: 0
            return AdminDefenseSnapshot(
                mode = mode,
                activeBans = activeBans,
                totalDrops = totalDrops,
                floodPorts = floodPorts,
                bans = items,
            )
        }
    }
}

data class AdminEnrolmentInfo(
    val state: String,
    val nodeId: Int?,
    val coordinator: Int?,
    val fingerprint: String?,
    val lastError: String?,
)

data class AdminPeerSummary(
    val name: String,
    val app4: String,
    val endpoint: String,
    val roles: List<String>,
    val tags: List<String> = emptyList(),
    val handshakeAgeS: Long? = null,
    val rxBytes: Long? = null,
    val txBytes: Long? = null,
)

data class AdminSpokeSummary(
    val name: String,
    val app4: String,
    val exitEnabled: Boolean,
    val gateway: String = "-",
    val notAfter: Long? = null,
    val daysLeft: Long? = null,
)

data class AdminInviteSummary(
    val name: String,
    val notAfter: Long? = null,
)

data class AdminMeshSnapshot(
    val hubName: String,
    val hubApp4: String,
    val rosterSerial: Long,
    val coordinatorConnected: Boolean,
    val peers: List<AdminPeerSummary>,
    val spokes: List<AdminSpokeSummary>,
    val defenseMode: String?,
    val activeBans: Int,
    val initialised: Boolean = true,
    val hubApp6: String = "-",
    val hubRoles: List<String> = emptyList(),
    val enrolment: AdminEnrolmentInfo? = null,
    val invites: List<AdminInviteSummary> = emptyList(),
) {
    companion object {
        private fun JsonObject.str(key: String): String? =
            (this[key] as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }

        private fun parseRoles(el: JsonElement?): List<String> = when (el) {
            is JsonArray -> el.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim() }.filter { it.isNotEmpty() }
            is JsonPrimitive -> el.contentOrNull
                ?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() && it != "none" }
                .orEmpty()
            else -> emptyList()
        }

        private fun hubIpFromMeshCidr(cidr: String?): String? {
            if (cidr.isNullOrBlank()) return null
            return SpokeProfile.firstHostInMesh(cidr)
        }

        fun parseStatusJson(rawStatus: String): AdminMeshSnapshot {
            val obj = NativeJson.parser.parseToJsonElement(rawStatus).jsonObject
            val nodeObj = obj["node"] as? JsonObject
            val rosterObj = obj["roster"] as? JsonObject
            val coordObj = obj["coordinator"] as? JsonObject
            val netmapObj = obj["netmap"] as? JsonObject

            val initialised = (nodeObj?.get("initialised") as? JsonPrimitive)?.booleanOrNull ?: true
            val hubName = nodeObj?.str("name")
                ?: obj.str("node_name")
                ?: obj.str("hub_name")
                ?: "hub"

            val hubApp4 = nodeObj?.str("app4")
                ?: obj.str("app_ipv4")
                ?: hubIpFromMeshCidr(rosterObj?.str("mesh4"))
                ?: "—"

            val hubApp6 = nodeObj?.str("app6") ?: "—"
            val hubRoles = parseRoles(nodeObj?.get("roles"))

            val serial = (rosterObj?.get("serial") as? JsonPrimitive)?.longOrNull
                ?: (obj["roster_serial"] as? JsonPrimitive)?.longOrNull
                ?: 0L

            val coordOk = (coordObj?.get("connected") as? JsonPrimitive)?.booleanOrNull
                ?: (obj["coordinator_connected"] as? JsonPrimitive)?.booleanOrNull
                ?: (coordObj?.str("state")?.let { it == "synced" || it == "connected" } ?: false)

            val enrolObj = obj["enrolment"] as? JsonObject
            val enrolment = enrolObj?.str("state")?.takeIf { it != "member" }?.let { st ->
                AdminEnrolmentInfo(
                    state = st,
                    nodeId = (enrolObj["node_id"] as? JsonPrimitive)?.intOrNull,
                    coordinator = (enrolObj["coordinator"] as? JsonPrimitive)?.intOrNull,
                    fingerprint = enrolObj.str("fingerprint"),
                    lastError = enrolObj.str("last_error"),
                )
            }

            val rawPeers = (obj["peers"] as? JsonArray)
                ?: (netmapObj?.get("peers") as? JsonArray)
                    ?.filter { (it as? JsonObject)?.str("kind") != "invite" }

            val peers = rawPeers?.mapNotNull { el ->
                val p = el as? JsonObject ?: return@mapNotNull null
                AdminPeerSummary(
                    name = p.str("name") ?: "peer",
                    app4 = p.str("app4") ?: p.str("app_ipv4") ?: "—",
                    endpoint = p.str("endpoint") ?: p.str("path") ?: "—",
                    roles = parseRoles(p["roles"]),
                    tags = parseRoles(p["tags"]),
                    handshakeAgeS = (p["handshake_age_s"] as? JsonPrimitive)?.longOrNull,
                    rxBytes = (p["rx_bytes"] as? JsonPrimitive)?.longOrNull,
                    txBytes = (p["tx_bytes"] as? JsonPrimitive)?.longOrNull,
                )
            } ?: emptyList()

            val spokes = (obj["spokes"] as? JsonArray)?.mapNotNull { el ->
                val s = el as? JsonObject ?: return@mapNotNull null
                val exitFlag = (s["exit"] as? JsonPrimitive)?.booleanOrNull
                    ?: (s["exit_enabled"] as? JsonPrimitive)?.booleanOrNull
                    ?: false
                val gw = s.str("gateway_name")
                    ?: (s["gateway"] as? JsonPrimitive)?.contentOrNull
                    ?: "-"
                AdminSpokeSummary(
                    name = s.str("name") ?: "spoke",
                    app4 = s.str("app4") ?: s.str("app_ipv4") ?: "—",
                    exitEnabled = exitFlag,
                    gateway = gw,
                    notAfter = (s["not_after"] as? JsonPrimitive)?.longOrNull,
                    daysLeft = (s["days_left"] as? JsonPrimitive)?.longOrNull,
                )
            } ?: emptyList()

            val invites = (obj["invites"] as? JsonArray)?.mapNotNull { el ->
                val i = el as? JsonObject ?: return@mapNotNull null
                val name = i.str("name") ?: return@mapNotNull null
                AdminInviteSummary(
                    name = name,
                    notAfter = (i["not_after"] as? JsonPrimitive)?.longOrNull,
                )
            } ?: emptyList()

            val defenseObj = obj["defense"] as? JsonObject
            val defenseMode = defenseObj?.str("mode")
            val activeBans = (defenseObj?.get("active_bans") as? JsonPrimitive)?.intOrNull ?: 0

            return AdminMeshSnapshot(
                hubName = hubName,
                hubApp4 = hubApp4,
                rosterSerial = serial,
                coordinatorConnected = coordOk,
                peers = peers,
                spokes = spokes,
                defenseMode = defenseMode,
                activeBans = activeBans,
                initialised = initialised,
                hubApp6 = hubApp6,
                hubRoles = hubRoles,
                enrolment = enrolment,
                invites = invites,
            )
        }
    }
}
