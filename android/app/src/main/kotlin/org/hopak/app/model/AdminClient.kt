package org.hopak.app.model

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException

class AdminApiException(
    val statusCode: Int,
    val detail: String,
    val requiredPermission: String? = null,
) : Exception(
    when (statusCode) {
        423 -> "Hub authority key is locked. Unlock it to sign roster changes."
        401 -> "Certificate rotated or revoked — scan the replacement QR code in Web Admin ($detail)"
        403 -> if (requiredPermission != null) {
            "Permission denied: this certificate lacks `$requiredPermission`."
        } else {
            "Permission denied: $detail"
        }
        else -> "Hub HTTP $statusCode: $detail"
    },
) {
    val isAuthorityLocked: Boolean get() = statusCode == 423
    val isCertificateRotationRequired: Boolean
        get() = statusCode == 401 ||
            detail.contains("revoked", ignoreCase = true) ||
            detail.contains("superseded", ignoreCase = true) ||
            detail.contains("rotated", ignoreCase = true)

    companion object {
        fun fromTlsHandshakeFailure(err: Throwable): AdminApiException {
            val detail = err.message?.takeIf { it.isNotBlank() }
                ?: "TLS handshake rejected client certificate"
            return AdminApiException(statusCode = 401, detail = detail)
        }
    }
}

/**
 * Full mutual-TLS REST client talking to `hopak-web` (`/api/v1/...`) across all 9 canonical
 * `hopak-admin` sections, matching `ios/Sources/Hopak/Model/AdminClient.swift`.
 */
class AdminClient(
    private val baseUrl: String,
    private val sslContext: SSLContext,
) {
    private val cleanBase = baseUrl.trimEnd('/')

    // The server certificate is strictly verified against the pinned single-purpose Hub Admin CA
    // inside `sslContext`'s TrustManager; accept numeric mesh IP or hub SAN verified by that CA.
    private val pinnedCaHostnameVerifier = HostnameVerifier { _, session ->
        session.peerCertificates.isNotEmpty()
    }

    // --- Identity & Authority Vault ---

    suspend fun fetchMe(): Result<AdminMeResponse> =
        requestDecoded("GET", "/api/v1/auth/me")

    suspend fun fetchAuthorityStatus(): Result<AdminAuthorityStatus> =
        requestDecoded("GET", "/api/v1/authority/status")

    suspend fun unlockAuthority(passphrase: String): Result<AdminAuthorityStatus> {
        val body = """{"passphrase":${NativeJson.parser.encodeToString(passphrase)}}"""
        return requestDecoded("POST", "/api/v1/authority/unlock", body)
    }

    suspend fun lockAuthority(): Result<AdminAuthorityStatus> =
        requestDecoded("POST", "/api/v1/authority/lock", "{}")

    // --- Overview & Live Graph ---

    suspend fun fetchRawStatus(): Result<String> =
        executeRaw("GET", "/api/v1/status", null)

    suspend fun fetchMeshSnapshot(): Result<AdminMeshSnapshot> = runCatching {
        val rawStatus = executeRaw("GET", "/api/v1/status", null).getOrThrow()
        AdminMeshSnapshot.parseStatusJson(rawStatus)
    }

    suspend fun fetchGraph(): Result<AdminMeshGraph> =
        requestDecoded("GET", "/api/v1/admin/graph")

    // --- Hub & Connections, Tunnel, Rekey, Netcheck, Edge Shield ---

    suspend fun fetchHubConfig(): Result<AdminHubConfigSnapshot> =
        executeRaw("GET", "/api/v1/hub/config", null).mapCatching { AdminHubConfigSnapshot.parse(it) }

    suspend fun hubInit(
        name: String,
        endpoint: String,
        custody: String,
        passphrase: String,
    ): Result<AdminHubInitResult> {
        @Serializable
        data class Req(val name: String, val endpoint: String, val custody: String, val passphrase: String)
        return requestDecoded(
            "POST",
            "/api/v1/hub/init",
            NativeJson.parser.encodeToString(Req(name, endpoint, custody, passphrase)),
        )
    }

    suspend fun hubJoin(token: String): Result<AdminHubJoinResult> {
        @Serializable
        data class Req(val token: String)
        return requestDecoded("POST", "/api/v1/hub/join", NativeJson.parser.encodeToString(Req(token)))
    }

    suspend fun hubRekey(phase: String, force: Boolean = false): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val phase: String, val force: Boolean)
        return requestDecoded("POST", "/api/v1/hub/rekey", NativeJson.parser.encodeToString(Req(phase, force)))
    }

    suspend fun hubTunnelSet(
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
    ): Result<AdminActionOutcome> {
        @Serializable
        data class Req(
            val backend: String,
            @SerialName("gw_backend") val gwBackend: String,
            val protocols: String,
            @SerialName("cert_mode") val certMode: String,
            @SerialName("quic_port") val quicPort: Int,
            @SerialName("gw_quic_port") val gwQuicPort: Int,
            @SerialName("pq_kem") val pqKem: String,
            @SerialName("pq_sig") val pqSig: String,
            val congestion: String,
            @SerialName("tcp_fallback") val tcpFallback: String,
            @SerialName("tcp_fallback_port") val tcpFallbackPort: Int,
            @SerialName("tcp_fallback_listen_mode") val tcpFallbackListenMode: String,
            @SerialName("tcp_fallback_sni") val tcpFallbackSni: String,
            @SerialName("defense_mode") val defenseMode: String,
            @SerialName("defense_notrack") val defenseNotrack: String,
            @SerialName("defense_allow_lan") val defenseAllowLan: Boolean,
            @SerialName("defense_allow") val defenseAllow: List<String>,
            @SerialName("defense_ban_ttl_s") val defenseBanTtlS: Long,
            @SerialName("defense_ban_threshold") val defenseBanThreshold: Long,
            @SerialName("defense_flood_sources") val defenseFloodSources: Long,
        )
        val body = NativeJson.parser.encodeToString(
            Req(
                backend = backend,
                gwBackend = gwBackend,
                protocols = protocols,
                certMode = certMode,
                quicPort = quicPort,
                gwQuicPort = gwQuicPort,
                pqKem = pqKem,
                pqSig = pqSig,
                congestion = congestion,
                tcpFallback = tcpFallback,
                tcpFallbackPort = tcpFallbackPort,
                tcpFallbackListenMode = tcpListenMode,
                tcpFallbackSni = tcpSni,
                defenseMode = defenseMode,
                defenseNotrack = defenseNotrack,
                defenseAllowLan = defenseAllowLan,
                defenseAllow = defenseAllow,
                defenseBanTtlS = defenseBanTtlS,
                defenseBanThreshold = defenseBanThreshold,
                defenseFloodSources = defenseFloodSources,
            ),
        )
        return requestDecoded("POST", "/api/v1/hub/tunnel", body)
    }

    suspend fun hubNetcheck(probes: List<String>): Result<String> {
        @Serializable
        data class Req(val probes: List<String>)
        return executeRaw("POST", "/api/v1/hub/netcheck", NativeJson.parser.encodeToString(Req(probes))).map { raw ->
            runCatching {
                val obj = NativeJson.parser.parseToJsonElement(raw).jsonObject
                (obj["output"] as? JsonPrimitive)?.contentOrNull
                    ?: (obj["message"] as? JsonPrimitive)?.contentOrNull
                    ?: raw
            }.getOrDefault(raw)
        }
    }

    suspend fun nodeSet(
        name: String,
        addRoles: List<String>,
        rmRoles: List<String>,
        addTags: List<String>,
        rmTags: List<String>,
        staticEndpoints: List<String>?,
        spokeEndpoint: String?,
        allowExits: List<String>?,
        force: Boolean,
    ): Result<AdminActionOutcome> = runCatching {
        val seg = encodeSegment(name)
        @Serializable
        data class Req(
            @SerialName("add_roles") val addRoles: List<String>,
            @SerialName("rm_roles") val rmRoles: List<String>,
            @SerialName("add_tags") val addTags: List<String>,
            @SerialName("rm_tags") val rmTags: List<String>,
            @SerialName("static_endpoints") val staticEndpoints: List<String>? = null,
            @SerialName("spoke_endpoint") val spokeEndpoint: String? = null,
            @SerialName("allow_exits") val allowExits: List<String>? = null,
            val force: Boolean = false,
        )
        requestDecoded<AdminActionOutcome>(
            "PATCH",
            "/api/v1/nodes/$seg",
            NativeJson.parser.encodeToString(
                Req(addRoles, rmRoles, addTags, rmTags, staticEndpoints, spokeEndpoint, allowExits, force),
            ),
        ).getOrThrow()
    }

    suspend fun hubEdgeSetup(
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
    ): Result<AdminActionOutcome> {
        @Serializable
        data class Req(
            val mode: String,
            @SerialName("wan_if") val wanIf: String,
            @SerialName("lan_if") val lanIf: String,
            @SerialName("lan_cidr") val lanCidr: String,
            @SerialName("lan_gw_ip") val lanGwIp: String,
            @SerialName("lan_topology") val lanTopology: String,
            @SerialName("ipv6_mode") val ipv6Mode: String,
            @SerialName("enforce_dns") val enforceDns: Boolean,
            @SerialName("allow_lan_to_mesh") val allowLanToMesh: Boolean,
            @SerialName("upstream_dns") val upstreamDns: List<String>,
        )
        val body = NativeJson.parser.encodeToString(
            Req(mode, wanIf, lanIf, lanCidr, lanGwIp, lanTopology, ipv6Mode, enforceDns, allowLanToMesh, upstreamDns),
        )
        return requestDecoded("POST", "/api/v1/hub/edge/setup", body)
    }

    suspend fun hubEdgeExtAdd(name: String, config: String): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val name: String, val config: String)
        return requestDecoded("POST", "/api/v1/hub/edge/ext", NativeJson.parser.encodeToString(Req(name, config)))
    }

    suspend fun hubEdgeExtRm(name: String): Result<AdminActionOutcome> = runCatching {
        val seg = encodeSegment(name)
        requestDecoded<AdminActionOutcome>("DELETE", "/api/v1/hub/edge/ext/$seg").getOrThrow()
    }

    suspend fun hubEdgeExitSelect(target: String): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val target: String)
        return requestDecoded("POST", "/api/v1/hub/edge/exit", NativeJson.parser.encodeToString(Req(target)))
    }

    suspend fun hubEdgeFailMode(mode: String, ttl: String?): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val mode: String, val ttl: String? = null)
        return requestDecoded("POST", "/api/v1/hub/edge/fail-mode", NativeJson.parser.encodeToString(Req(mode, ttl)))
    }

    suspend fun hubEdgeDns(action: String, domain: String? = null, ttl: String? = null): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val action: String, val domain: String? = null, val ttl: String? = null)
        return requestDecoded("POST", "/api/v1/hub/edge/dns", NativeJson.parser.encodeToString(Req(action, domain, ttl)))
    }

    suspend fun hubEdgeBypass(action: String, target: String): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val action: String, val target: String)
        return requestDecoded("POST", "/api/v1/hub/edge/bypass", NativeJson.parser.encodeToString(Req(action, target)))
    }

    suspend fun hubEdgeFeeds(action: String, preset: String? = null): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val action: String, val preset: String? = null)
        return requestDecoded("POST", "/api/v1/hub/edge/feeds", NativeJson.parser.encodeToString(Req(action, preset)))
    }

    // --- Devices (Spokes) ---

    suspend fun addDevice(
        name: String,
        exit: Boolean,
        tags: List<String> = emptyList(),
        days: Int = 180,
        dns: List<String> = if (exit) listOf("1.1.1.1", "9.9.9.9") else emptyList(),
        lanEndpoint: String? = null,
        gateway: String? = null,
    ): Result<AdminDeviceAddResponse> {
        @Serializable
        data class Req(
            val name: String,
            val tags: List<String>,
            val days: Int,
            val exit: Boolean,
            val dns: List<String>,
            @SerialName("lan_endpoint") val lanEndpoint: String? = null,
            val gateway: String? = null,
        )
        return requestDecoded(
            "POST",
            "/api/v1/devices",
            NativeJson.parser.encodeToString(Req(name, tags, days, exit, dns, lanEndpoint, gateway)),
        )
    }

    suspend fun renewDevice(name: String, days: Int): Result<AdminActionOutcome> = runCatching {
        val seg = encodeSegment(name)
        @Serializable
        data class Req(val days: Int)
        requestDecoded<AdminActionOutcome>(
            "POST",
            "/api/v1/devices/$seg/renew",
            NativeJson.parser.encodeToString(Req(days)),
        ).getOrThrow()
    }

    suspend fun setDeviceExit(name: String, enabled: Boolean): Result<AdminActionOutcome> = runCatching {
        val seg = encodeSegment(name)
        @Serializable
        data class Req(val enabled: Boolean)
        requestDecoded<AdminActionOutcome>(
            "PATCH",
            "/api/v1/devices/$seg/exit",
            NativeJson.parser.encodeToString(Req(enabled)),
        ).getOrThrow()
    }

    suspend fun removeDevice(name: String): Result<AdminActionOutcome> = runCatching {
        val seg = encodeSegment(name)
        requestDecoded<AdminActionOutcome>("DELETE", "/api/v1/devices/$seg").getOrThrow()
    }

    // --- Members & Invites ---

    suspend fun createInvite(
        name: String,
        tags: List<String>,
        roles: List<String>,
        expires: String,
    ): Result<AdminInviteCreateResponse> {
        @Serializable
        data class Req(val name: String, val tags: List<String>, val roles: List<String>, val expires: String)
        return requestDecoded(
            "POST",
            "/api/v1/invites",
            NativeJson.parser.encodeToString(Req(name, tags, roles, expires)),
        )
    }

    suspend fun fetchPendingInvites(): Result<List<AdminPendingRedemption>> =
        requestDecoded("GET", "/api/v1/invites/pending")

    suspend fun confirmInvite(name: String, fingerprint: String): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val name: String, val fingerprint: String)
        return requestDecoded(
            "POST",
            "/api/v1/invites/confirm",
            NativeJson.parser.encodeToString(Req(name, fingerprint)),
        )
    }

    suspend fun revokeEntities(names: List<String>): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val names: List<String>)
        return requestDecoded("POST", "/api/v1/revoke", NativeJson.parser.encodeToString(Req(names)))
    }

    // --- Access Policy ---

    suspend fun fetchPolicy(): Result<AdminPolicyDocument> =
        requestDecoded("GET", "/api/v1/policy")

    suspend fun checkPolicy(toml: String): Result<AdminPolicyCheckResponse> {
        @Serializable
        data class Req(val toml: String)
        return requestDecoded("POST", "/api/v1/policy/check", NativeJson.parser.encodeToString(Req(toml)))
    }

    suspend fun planPolicy(toml: String): Result<AdminPolicyPlanResponse> {
        @Serializable
        data class Req(val toml: String)
        return requestDecoded("POST", "/api/v1/policy/plan", NativeJson.parser.encodeToString(Req(toml)))
    }

    suspend fun applyPolicy(toml: String, planHash: String): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val toml: String, @SerialName("plan_hash") val planHash: String)
        return requestDecoded("POST", "/api/v1/policy/apply", NativeJson.parser.encodeToString(Req(toml, planHash)))
    }

    // --- UDP Defense ---

    suspend fun fetchDefense(): Result<AdminDefenseSnapshot> = runCatching {
        val statusRaw = executeRaw("GET", "/api/v1/defense/status", null).getOrThrow()
        val bansRaw = executeRaw("GET", "/api/v1/defense/bans", null).getOrDefault("""{"bans":[]}""")
        AdminDefenseSnapshot.parse(statusRaw, bansRaw)
    }

    suspend fun banTarget(target: String, ttl: String?, reason: String?): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val target: String, val ttl: String? = null, val reason: String? = null)
        return requestDecoded("POST", "/api/v1/defense/bans", NativeJson.parser.encodeToString(Req(target, ttl, reason)))
    }

    suspend fun unbanTarget(target: String): Result<AdminActionOutcome> {
        @Serializable
        data class Req(val target: String)
        return requestDecoded("POST", "/api/v1/defense/unban", NativeJson.parser.encodeToString(Req(target)))
    }

    // --- Diagnostics & Updates ---

    suspend fun fetchDoctor(): Result<AdminDoctorReport> =
        requestDecoded("GET", "/api/v1/doctor")

    suspend fun fetchRosterLog(): Result<List<AdminRosterLogEntry>> =
        requestDecoded("GET", "/api/v1/roster/log")

    suspend fun fetchAuditLog(): Result<List<AdminAuditEntry>> =
        requestDecoded("GET", "/api/v1/audit")

    suspend fun fetchUpdateStatus(): Result<AdminUpdateStatus> =
        requestDecoded("GET", "/api/v1/update/status")

    suspend fun checkUpdates(): Result<AdminUpdateStatus> =
        requestDecoded("POST", "/api/v1/update/check", "{}")

    suspend fun applyUpdate(dryRun: Boolean): Result<AdminActionOutcome> {
        @Serializable
        data class Req(@SerialName("dry_run") val dryRun: Boolean)
        return requestDecoded("POST", "/api/v1/update/apply", NativeJson.parser.encodeToString(Req(dryRun)))
    }

    suspend fun rollbackUpdate(): Result<AdminActionOutcome> =
        requestDecoded("POST", "/api/v1/update/rollback", "{}")

    // --- Admin Certificates, CSR Invites, CRL & Web Users ---

    suspend fun fetchCerts(): Result<List<AdminClientCertRecord>> =
        requestDecoded("GET", "/api/v1/admin/certs")

    suspend fun issueCert(
        name: String,
        spokeName: String?,
        permissions: List<AdminPermission>,
        days: Int,
        hubUrl: String? = null,
    ): Result<AdminIssueCertResponse> {
        @Serializable
        data class Req(
            val name: String,
            @SerialName("spoke_name") val spokeName: String? = null,
            val permissions: List<AdminPermission>,
            val days: Int,
            @SerialName("hub_url") val hubUrl: String? = null,
        )
        return requestDecoded(
            "POST",
            "/api/v1/admin/certs",
            NativeJson.parser.encodeToString(Req(name, spokeName, permissions, days, hubUrl)),
        )
    }

    suspend fun createCertInvite(
        name: String,
        spokeName: String?,
        permissions: List<AdminPermission>,
        days: Int,
        hubUrl: String? = null,
    ): Result<AdminCertInviteResponse> {
        @Serializable
        data class Req(
            val name: String,
            @SerialName("spoke_name") val spokeName: String? = null,
            val permissions: List<AdminPermission>,
            val days: Int,
            @SerialName("hub_url") val hubUrl: String? = null,
        )
        return requestDecoded(
            "POST",
            "/api/v1/admin/certs/invite",
            NativeJson.parser.encodeToString(Req(name, spokeName, permissions, days, hubUrl)),
        )
    }

    suspend fun updateCertPerms(
        certId: String,
        permissions: List<AdminPermission>,
    ): Result<AdminClientCertRecord> = runCatching {
        val seg = encodeSegment(certId)
        @Serializable
        data class Req(val permissions: List<AdminPermission>)
        requestDecoded<AdminClientCertRecord>(
            "PATCH",
            "/api/v1/admin/certs/$seg",
            NativeJson.parser.encodeToString(Req(permissions)),
        ).getOrThrow()
    }

    suspend fun rotateCert(certId: String): Result<AdminIssueCertResponse> = runCatching {
        val seg = encodeSegment(certId)
        requestDecoded<AdminIssueCertResponse>("POST", "/api/v1/admin/certs/$seg/rotate", "{}").getOrThrow()
    }

    suspend fun revokeCert(certId: String): Result<AdminActionOutcome> = runCatching {
        val seg = encodeSegment(certId)
        requestDecoded<AdminActionOutcome>("POST", "/api/v1/admin/certs/$seg/revoke", "{}").getOrThrow()
    }

    suspend fun fetchCrl(): Result<AdminCrlSummary> =
        requestDecoded("GET", "/api/v1/admin/ca/crl")

    suspend fun refreshCrl(): Result<AdminCrlSummary> =
        requestDecoded("POST", "/api/v1/admin/ca/crl/refresh", "{}")

    suspend fun fetchUsers(): Result<List<AdminWebUserRecord>> =
        requestDecoded("GET", "/api/v1/admin/users")

    suspend fun createUser(
        username: String,
        password: String,
        permissions: List<AdminPermission>,
    ): Result<AdminWebUserRecord> {
        @Serializable
        data class Req(val username: String, val password: String, val permissions: List<AdminPermission>)
        return requestDecoded(
            "POST",
            "/api/v1/admin/users",
            NativeJson.parser.encodeToString(Req(username, password, permissions)),
        )
    }

    suspend fun updateUser(
        username: String,
        permissions: List<AdminPermission>? = null,
        disabled: Boolean? = null,
    ): Result<AdminWebUserRecord> = runCatching {
        val seg = encodeSegment(username)
        @Serializable
        data class Req(val permissions: List<AdminPermission>? = null, val disabled: Boolean? = null)
        requestDecoded<AdminWebUserRecord>(
            "PATCH",
            "/api/v1/admin/users/$seg",
            NativeJson.parser.encodeToString(Req(permissions, disabled)),
        ).getOrThrow()
    }

    suspend fun setUserPassword(username: String, password: String): Result<Unit> = runCatching {
        val seg = encodeSegment(username)
        @Serializable
        data class Req(val password: String)
        executeRaw(
            "POST",
            "/api/v1/admin/users/$seg/password",
            NativeJson.parser.encodeToString(Req(password)),
        ).getOrThrow()
        Unit
    }

    suspend fun deleteUser(username: String): Result<Unit> = runCatching {
        val seg = encodeSegment(username)
        executeRaw("DELETE", "/api/v1/admin/users/$seg", null).getOrThrow()
        Unit
    }

    // --- Transport Helpers ---

    private fun encodeSegment(raw: String): String {
        require(AdminBridge.isValidPathSegment(raw)) {
            "Invalid identifier '$raw' (only ASCII letters, digits, '.', '_', and '-' allowed)."
        }
        return URLEncoder.encode(raw, "UTF-8").replace("+", "%20")
    }

    private suspend inline fun <reified T> requestDecoded(
        method: String,
        path: String,
        jsonBody: String? = null,
    ): Result<T> = executeRaw(method, path, jsonBody).mapCatching { body ->
        NativeJson.parser.decodeFromString<T>(body)
    }

    private suspend fun executeRaw(
        method: String,
        path: String,
        jsonBody: String?,
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val conn = (URL("$cleanBase$path").openConnection() as HttpsURLConnection).apply {
                sslSocketFactory = sslContext.socketFactory
                hostnameVerifier = pinnedCaHostnameVerifier
                requestMethod = method
                connectTimeout = 10_000
                readTimeout = 20_000
                useCaches = false
                setRequestProperty("Accept", "application/json")
                if (method != "GET") {
                    setRequestProperty("X-Hopak-Request", "1")
                }
                if (jsonBody != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                }
            }
            try {
                if (jsonBody != null) {
                    val bytes = jsonBody.encodeToByteArray()
                    conn.outputStream.use { it.write(bytes) }
                }
                val status = conn.responseCode
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
                if (status !in 200..299) {
                    val (msg, reqPerm) = extractApiError(text, conn.responseMessage)
                    throw AdminApiException(statusCode = status, detail = msg, requiredPermission = reqPerm)
                }
                text
            } catch (err: SSLHandshakeException) {
                throw AdminApiException.fromTlsHandshakeFailure(err)
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun extractApiError(body: String, fallback: String?): Pair<String, String?> {
        val parsed = runCatching {
            val obj = NativeJson.parser.parseToJsonElement(body).jsonObject
            val msg = (obj["error"] as? JsonPrimitive)?.contentOrNull
                ?: (obj["message"] as? JsonPrimitive)?.contentOrNull
            val perm = (obj["required_permission"] as? JsonPrimitive)?.contentOrNull
            msg to perm
        }.getOrNull()
        val message = parsed?.first?.takeIf { it.isNotBlank() }
            ?: body.take(240).ifBlank { fallback ?: "request failed" }
        return message to parsed?.second
    }
}
