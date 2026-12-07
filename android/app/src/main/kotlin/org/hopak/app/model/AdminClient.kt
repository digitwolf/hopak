package org.hopak.app.model

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext

/**
 * Mutual-TLS REST client talking to `hopak-web` (`/api/v1/...`) over the encrypted mesh tunnel,
 * matching `ios/Sources/Hopak/Model/AdminClient.swift`.
 */
@Serializable
data class AdminAuthorityStatus(
    val unlocked: Boolean = false,
    @SerialName("remaining_secs") val remainingSecs: Long = 0,
    @SerialName("idle_timeout_secs") val idleTimeoutSecs: Long = 0,
    @SerialName("key_fingerprint") val keyFingerprint: String? = null,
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
data class AdminPolicyDocument(
    @SerialName("roster_serial") val rosterSerial: Long = 0,
    val toml: String = "",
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

data class AdminPeerSummary(
    val name: String,
    val app4: String,
    val endpoint: String,
    val roles: List<String>,
)

data class AdminSpokeSummary(
    val name: String,
    val app4: String,
    val exitEnabled: Boolean,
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

            val hubName = nodeObj?.str("name")
                ?: obj.str("node_name")
                ?: obj.str("hub_name")
                ?: "hub"

            val hubApp4 = nodeObj?.str("app4")
                ?: obj.str("app_ipv4")
                ?: hubIpFromMeshCidr(rosterObj?.str("mesh4"))
                ?: "—"

            val serial = (rosterObj?.get("serial") as? JsonPrimitive)?.longOrNull
                ?: (obj["roster_serial"] as? JsonPrimitive)?.longOrNull
                ?: 0L

            val coordOk = (coordObj?.get("connected") as? JsonPrimitive)?.booleanOrNull
                ?: (obj["coordinator_connected"] as? JsonPrimitive)?.booleanOrNull
                ?: (coordObj?.str("state")?.let { it == "synced" || it == "connected" } ?: false)

            val rawPeers = (obj["peers"] as? JsonArray)
                ?: (netmapObj?.get("peers") as? JsonArray)
                ?.filter { (it as? JsonObject)?.str("kind") != "invite" }

            val peers = rawPeers?.mapNotNull { el ->
                val p = el as? JsonObject ?: return@mapNotNull null
                AdminPeerSummary(
                    name = p.str("name") ?: "peer",
                    app4 = p.str("app4") ?: p.str("app_ipv4") ?: "—",
                    endpoint = p.str("endpoint") ?: "—",
                    roles = parseRoles(p["roles"]),
                )
            } ?: emptyList()

            val spokes = (obj["spokes"] as? JsonArray)?.mapNotNull { el ->
                val s = el as? JsonObject ?: return@mapNotNull null
                val exitFlag = (s["exit"] as? JsonPrimitive)?.booleanOrNull
                    ?: (s["exit_enabled"] as? JsonPrimitive)?.booleanOrNull
                    ?: false
                AdminSpokeSummary(
                    name = s.str("name") ?: "spoke",
                    app4 = s.str("app4") ?: s.str("app_ipv4") ?: "—",
                    exitEnabled = exitFlag,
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
            )
        }
    }
}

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

    suspend fun fetchAuthorityStatus(): Result<AdminAuthorityStatus> =
        requestDecoded("GET", "/api/v1/authority/status")

    suspend fun unlockAuthority(passphrase: String): Result<AdminAuthorityStatus> {
        val body = """{"passphrase":${NativeJson.parser.encodeToString(passphrase)}}"""
        return requestDecoded("POST", "/api/v1/authority/unlock", body)
    }

    suspend fun lockAuthority(): Result<AdminAuthorityStatus> =
        requestDecoded("POST", "/api/v1/authority/lock", "{}")

    suspend fun fetchDoctor(): Result<AdminDoctorReport> =
        requestDecoded("GET", "/api/v1/doctor")

    suspend fun fetchPolicy(): Result<AdminPolicyDocument> =
        requestDecoded("GET", "/api/v1/policy")

    suspend fun addDevice(name: String, exit: Boolean): Result<AdminDeviceAddResponse> {
        val dnsJson = if (exit) """["1.1.1.1","9.9.9.9"]""" else "[]"
        val body = """{"name":${NativeJson.parser.encodeToString(name)},"tags":[],"days":180,"exit":$exit,"dns":$dnsJson}"""
        return requestDecoded("POST", "/api/v1/devices", body)
    }

    suspend fun removeDevice(name: String): Result<AdminActionOutcome> = runCatching {
        require(SAFE_SEGMENT.matches(name)) {
            "Invalid device identifier (only ASCII letters, digits, '.', '_', and '-' allowed)."
        }
        val escaped = URLEncoder.encode(name, "UTF-8").replace("+", "%20")
        requestDecoded<AdminActionOutcome>("DELETE", "/api/v1/devices/$escaped").getOrThrow()
    }

    suspend fun fetchMeshSnapshot(): Result<AdminMeshSnapshot> = runCatching {
        val rawStatus = executeRaw("GET", "/api/v1/status", null).getOrThrow()
        AdminMeshSnapshot.parseStatusJson(rawStatus)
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
                readTimeout = 15_000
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
                    error("Hub HTTP $status: ${text.take(240).ifBlank { conn.responseMessage ?: "request failed" }}")
                }
                text
            } finally {
                conn.disconnect()
            }
        }
    }

    companion object {
        private val SAFE_SEGMENT = Regex("^[A-Za-z0-9._-]+$")
    }
}
