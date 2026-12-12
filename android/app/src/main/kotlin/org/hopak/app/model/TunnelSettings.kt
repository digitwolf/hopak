package org.hopak.app.model

import kotlinx.serialization.Serializable
import java.util.Base64

/**
 * Runtime protocol & post-quantum cryptographic configuration passed into `hpk_spoke_start_with_options`
 * (`ios/spoke-engine/src/options.rs`).
 */
@Serializable
data class TunnelSettings(
    val backend: String = BACKEND_QUINN,
    val protocols: String = PROTOCOLS_BOTH,
    val quicPort: Int = DEFAULT_QUIC_PORT,
    val certMode: String = CERT_SELF_ISSUED,
    val pqKem: String = KEM_MLKEM1024,
    val pqSig: String = SIG_MLDSA87,
    val congestion: String = CONGESTION_UNCONSTRAINED,
    val connectOnBoot: Boolean = false,
    val endpointOverride: String? = null,
    val spvRequireHardwareRot: Boolean = false,
) {
    val isQuinn: Boolean get() = backend == BACKEND_QUINN

    /**
     * Serializes `options_json` directly into a mutable `ByteArray`, splicing the 32-byte
     * post-quantum [quicSeed32] in canonical Base64 (`quic_identity_seed_base64`, matching
     * `ios/spoke-engine/src/options.rs`) without creating an immutable `String` containing
     * the secret seed. Caller MUST zeroize the returned `ByteArray` after `HopakNative.spokeStart`.
     */
    fun toWipableOptionsBytes(quicSeed32: ByteArray?): ByteArray {
        val basePrefix = buildString {
            append('{')
            append("\"backend\":\"").append(backend).append("\",")
            append("\"protocols\":\"").append(protocols).append("\",")
            append("\"quic_port\":").append(quicPort.coerceIn(1, 65535)).append(',')
            append("\"cert_mode\":\"").append(certMode).append("\",")
            append("\"pq_kem\":\"").append(pqKem).append("\",")
            append("\"pq_sig\":\"").append(pqSig).append("\",")
            append("\"congestion\":\"").append(congestion).append("\",")
            append("\"spv_require_hardware_rot\":").append(spvRequireHardwareRot)
        }.encodeToByteArray()

        if (quicSeed32 == null || quicSeed32.size != 32) {
            val out = ByteArray(basePrefix.size + 1)
            System.arraycopy(basePrefix, 0, out, 0, basePrefix.size)
            out[basePrefix.size] = '}'.code.toByte()
            return out
        }

        val fieldKey = ",\"quic_identity_seed_base64\":\"".encodeToByteArray()
        val b64Bytes = Base64.getEncoder().encode(quicSeed32)
        try {
            val total = basePrefix.size + fieldKey.size + b64Bytes.size + 2 // closing quote + '}'
            val out = ByteArray(total)
            var pos = 0
            System.arraycopy(basePrefix, 0, out, pos, basePrefix.size)
            pos += basePrefix.size
            System.arraycopy(fieldKey, 0, out, pos, fieldKey.size)
            pos += fieldKey.size
            System.arraycopy(b64Bytes, 0, out, pos, b64Bytes.size)
            pos += b64Bytes.size
            out[pos++] = '"'.code.toByte()
            out[pos] = '}'.code.toByte()
            return out
        } finally {
            b64Bytes.fill(0)
        }
    }

    companion object {
        const val BACKEND_WIREGUARD = "wireguard"
        const val BACKEND_QUINN = "quinn"

        const val PROTOCOLS_WIREGUARD = "wireguard"
        const val PROTOCOLS_QUINN = "quinn"
        const val PROTOCOLS_BOTH = "both"

        const val DEFAULT_QUIC_PORT = 51823

        const val CERT_SELF_ISSUED = "self-issued"
        const val CERT_OWNER_CA = "owner-ca"

        const val KEM_MLKEM1024 = "mlkem1024"
        const val KEM_X25519_MLKEM768 = "x25519-mlkem768"

        const val SIG_MLDSA87 = "mldsa87"
        const val SIG_MLDSA65 = "mldsa65"

        const val CONGESTION_UNCONSTRAINED = "unconstrained"
        const val CONGESTION_BBR = "bbr"
    }
}
