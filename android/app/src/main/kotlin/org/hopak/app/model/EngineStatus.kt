package org.hopak.app.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Deserialized JSON payloads returned by `hpk_spoke_status`, `hpk_spoke_summary`, and
 * `hpk_member_join_token_summary` (`hpk_spoke.h` & `hopak_ffi.h`).
 */
object NativeJson {
    val parser = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
    }

    fun parseEngineStatus(raw: String?): EngineStatus? =
        raw?.let { runCatching { parser.decodeFromString<EngineStatus>(it) }.getOrNull() }

    fun parseSpokeSummary(raw: String?): NativeSpokeSummaryResult {
        if (raw.isNullOrBlank()) {
            return NativeSpokeSummaryResult.Failure("Native engine returned an empty summary.")
        }
        val errCheck = runCatching { parser.decodeFromString<NativeSummaryError>(raw) }.getOrNull()
        if (errCheck?.error != null) {
            return NativeSpokeSummaryResult.Failure(errCheck.error)
        }
        return runCatching {
            NativeSpokeSummaryResult.Success(parser.decodeFromString<NativeSpokeSummary>(raw))
        }.getOrElse { err ->
            NativeSpokeSummaryResult.Failure(err.message ?: "Failed to decode engine summary JSON.")
        }
    }

    fun parseJoinTokenSummary(raw: String?): JoinTokenCheckResult {
        if (raw.isNullOrBlank()) {
            return JoinTokenCheckResult.Rejected("Empty response from hopak-ffi.")
        }
        val parsed = runCatching { parser.decodeFromString<JoinTokenSummaryDto>(raw) }.getOrNull()
            ?: return JoinTokenCheckResult.Rejected("Malformed join token summary JSON.")
        return if (parsed.ok) {
            JoinTokenCheckResult.Valid(parsed)
        } else {
            JoinTokenCheckResult.Rejected(parsed.error ?: "Join token failed validation (code ${parsed.code ?: -5}).")
        }
    }
}

@Serializable
data class EngineDrops(
    @SerialName("tun_write") val tunWrite: Long = 0,
    @SerialName("udp_send") val udpSend: Long = 0,
    @SerialName("udp_recv_invalid") val udpRecvInvalid: Long = 0,
)

@Serializable
data class EngineErrors(
    val tun: Long = 0,
    @SerialName("tun_malformed") val tunMalformed: Long = 0,
    val udp: Long = 0,
)

@Serializable
data class EnginePostureRejection(
    val violation: String,
    @SerialName("peer_rot") val peerRot: String? = null,
    @SerialName("peer_os") val peerOs: String? = null,
    @SerialName("at_unix") val atUnix: Long = 0,
)

@Serializable
data class EngineStatus(
    val state: String = "stopped",
    @SerialName("handshake_age_s") val handshakeAgeSeconds: Long? = null,
    @SerialName("rx_bytes") val rxBytes: Long = 0,
    @SerialName("tx_bytes") val txBytes: Long = 0,
    val endpoint: String? = null,
    @SerialName("last_error") val lastError: String? = null,
    @SerialName("local_port") val localPort: Int? = null,
    @SerialName("peer_public_key") val peerPublicKey: String? = null,
    val backend: String? = null,
    @SerialName("compiled_backends") val compiledBackends: String? = null,
    @SerialName("cert_mode") val certMode: String? = null,
    @SerialName("pq_kem") val pqKem: String? = null,
    @SerialName("pq_sig") val pqSig: String? = null,
    @SerialName("spv_require_hardware_rot") val spvRequireHardwareRot: Boolean = false,
    @SerialName("peer_rot") val peerRot: String? = null,
    @SerialName("peer_os") val peerOs: String? = null,
    @SerialName("peer_attestation") val peerAttestation: String? = null,
    @SerialName("peer_epoch") val peerEpoch: Long? = null,
    @SerialName("peer_roles") val peerRoles: List<String> = emptyList(),
    @SerialName("peer_carrier") val peerCarrier: String? = null,
    @SerialName("last_posture_rejection") val lastPostureRejection: EnginePostureRejection? = null,
    val drops: EngineDrops? = null,
    val errors: EngineErrors? = null,
) {
    val isRunning: Boolean get() = state == "running"
    val isFailed: Boolean get() = state == "failed"
}

@Serializable
data class NativeCidr(
    val address: String,
    val prefix: Int,
) {
    val isIpv6: Boolean get() = address.contains(':')
    val text: String get() = "$address/$prefix"
}

@Serializable
data class NativeEndpoint(
    val host: String,
    val port: Int,
    @SerialName("is_ip") val isIp: Boolean,
) {
    val text: String get() = IpText.endpointText(host, port)
}

@Serializable
data class NativeSpokeSummary(
    val addresses: List<NativeCidr>,
    val dns: List<String> = emptyList(),
    val mtu: Int = 1280,
    @SerialName("allowed_ips") val allowedIps: List<NativeCidr>,
    @SerialName("full_tunnel") val fullTunnel: Boolean = false,
    val endpoint: NativeEndpoint? = null,
    @SerialName("peer_public_key") val peerPublicKey: String,
    @SerialName("persistent_keepalive") val persistentKeepalive: Int? = null,
    @SerialName("has_private_key") val hasPrivateKey: Boolean = false,
    @SerialName("has_preshared_key") val hasPresharedKey: Boolean = false,
    @SerialName("public_key") val publicKey: String? = null,
)

@Serializable
private data class NativeSummaryError(
    val error: String? = null,
    val code: Int? = null,
)

sealed class NativeSpokeSummaryResult {
    data class Success(val summary: NativeSpokeSummary) : NativeSpokeSummaryResult()
    data class Failure(val reason: String) : NativeSpokeSummaryResult()
}

@Serializable
data class JoinTokenSummaryDto(
    val ok: Boolean = true,
    val code: Int? = null,
    val error: String? = null,
    @SerialName("mesh_id") val meshId: String? = null,
    @SerialName("node_id") val nodeId: Int? = null,
    @SerialName("roster_serial") val rosterSerial: Long? = null,
    @SerialName("roster_hash") val rosterHash: String? = null,
    @SerialName("not_after") val notAfterEpochSec: Long? = null,
    @SerialName("dial_out") val dialOut: Boolean? = null,
)

sealed class JoinTokenCheckResult {
    data class Valid(val summary: JoinTokenSummaryDto) : JoinTokenCheckResult()
    data class Rejected(val reason: String) : JoinTokenCheckResult()
}
