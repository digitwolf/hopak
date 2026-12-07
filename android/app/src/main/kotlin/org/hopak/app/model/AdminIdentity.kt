package org.hopak.app.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import java.util.Base64
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/**
 * Parses and materializes `hpkadm1.<base64url>` mTLS admin bundles emitted by
 * `hopak web cert issue`, matching `ios/Sources/Hopak/Model/AdminIdentity.swift` wire-for-wire
 * (including the 97-byte `0x04 || X[32] || Y[32] || D[32]` ECDSA P-256 `client_key_sec` format).
 */
@Serializable
enum class AdminPermission(val wireName: String, val title: String) {
    @SerialName("read") READ("read", "Read & Monitor"),
    @SerialName("devices") DEVICES("devices", "Devices & Spokes"),
    @SerialName("invites") INVITES("invites", "Invites & Enrolment"),
    @SerialName("nodes") NODES("nodes", "Members & Revocation"),
    @SerialName("policy") POLICY("policy", "Access Policy"),
    @SerialName("defense") DEFENSE("defense", "UDP Port Defense"),
    @SerialName("certs") CERTS("certs", "Admin Certs & Users"),
    @SerialName("updates") UPDATES("updates", "Software Updates");

    companion object {
        fun fromWire(name: String): AdminPermission? =
            entries.firstOrNull { it.wireName.equals(name, ignoreCase = true) }
    }
}

@Serializable
data class AdminBundlePayload(
    val v: Int,
    @SerialName("hub_url") val hubUrl: String,
    @SerialName("cert_id") val certId: String,
    val name: String,
    @SerialName("spoke_name") val spokeName: String? = null,
    val permissions: List<String> = emptyList(),
    @SerialName("not_after") val notAfterEpochSec: Long,
    @SerialName("ca_fingerprint") val caFingerprint: String,
    @SerialName("cert_fingerprint") val certFingerprint: String,
    @SerialName("ca_cert_der") val caCertDerBase64: String,
    @SerialName("client_cert_der") val clientCertDerBase64: String,
    @SerialName("client_key_sec") val clientKeySecBase64: String,
)

@Serializable
data class AdminCredentialMeta(
    val hubUrl: String,
    val certId: String,
    val name: String,
    val spokeName: String? = null,
    val permissions: List<AdminPermission> = emptyList(),
    val notAfterEpochSec: Long,
    val caFingerprint: String,
    val certFingerprint: String,
    val importedAtEpochMs: Long,
) {
    val isExpired: Boolean
        get() = (System.currentTimeMillis() / 1000L) > notAfterEpochSec

    fun has(perm: AdminPermission): Boolean = permissions.contains(perm)
}

object AdminBundleParser {
    const val BUNDLE_PREFIX = "hpkadm1."

    fun parseBundle(rawText: String): Result<AdminBundlePayload> = runCatching {
        val trimmed = rawText.trim()
        if (trimmed.startsWith("[Interface]", ignoreCase = true) || trimmed.contains("\nPrivateKey")) {
            error(
                "This is a WireGuard VPN spoke profile, not an Admin certificate. Import it on the Status tab first, then issue an admin certificate on your hub with sudo hopak web cert issue.",
            )
        }
        if (trimmed.startsWith("hpk1.")) {
            error(
                "This is a Linux server join token (hpk1) for sudo hopak join, not an Admin certificate. Run sudo hopak web cert issue <name> --qr on your hub.",
            )
        }
        val jsonBytes = when {
            trimmed.startsWith(BUNDLE_PREFIX) -> {
                val b64 = trimmed.substring(BUNDLE_PREFIX.length)
                decodeBase64Url(b64) ?: error("Invalid base64url encoding in hpkadm1 bundle.")
            }
            trimmed.startsWith("{") -> trimmed.encodeToByteArray()
            else -> error("Expected an hpkadm1.... bundle or .hopak-admin JSON file.")
        }
        try {
            val payload = NativeJson.parser.decodeFromString<AdminBundlePayload>(jsonBytes.decodeToString())
            require(payload.v == 1) { "Unsupported admin bundle version ${payload.v}." }
            require(payload.hubUrl.startsWith("https://")) { "Bundle hub_url must start with https://." }
            val keyRaw = Base64.getDecoder().decode(payload.clientKeySecBase64)
            try {
                require(keyRaw.size == 97 && keyRaw[0] == 0x04.toByte()) {
                    "Bundle contains an invalid ECDSA P-256 private key (expected 97-byte uncompressed format)."
                }
            } finally {
                keyRaw.fill(0)
            }
            // Validate X.509 certificates parse cleanly before accepting.
            val cf = CertificateFactory.getInstance("X.509")
            cf.generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(payload.caCertDerBase64)))
            cf.generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(payload.clientCertDerBase64)))
            payload
        } finally {
            jsonBytes.fill(0)
        }
    }

    fun toMetadata(payload: AdminBundlePayload, hubUrlOverride: String? = null): AdminCredentialMeta =
        AdminCredentialMeta(
            hubUrl = (hubUrlOverride ?: payload.hubUrl).trimEnd('/'),
            certId = payload.certId,
            name = payload.name,
            spokeName = payload.spokeName,
            permissions = payload.permissions.mapNotNull(AdminPermission::fromWire),
            notAfterEpochSec = payload.notAfterEpochSec,
            caFingerprint = payload.caFingerprint,
            certFingerprint = payload.certFingerprint,
            importedAtEpochMs = System.currentTimeMillis(),
        )

    /**
     * Builds an ephemeral in-memory `SSLContext` pinned strictly to the bundle's Hub Admin CA
     * certificate and presenting the spoke's ECDSA P-256 client certificate for mutual TLS.
     */
    fun buildPinnedMtlsContext(payload: AdminBundlePayload): SSLContext {
        val cf = CertificateFactory.getInstance("X.509")
        val caCert = cf.generateCertificate(
            ByteArrayInputStream(Base64.getDecoder().decode(payload.caCertDerBase64)),
        ) as X509Certificate
        val clientCert = cf.generateCertificate(
            ByteArrayInputStream(Base64.getDecoder().decode(payload.clientCertDerBase64)),
        ) as X509Certificate

        val keyRaw = Base64.getDecoder().decode(payload.clientKeySecBase64)
        val privateKey: PrivateKey
        val dSlice = ByteArray(32)
        try {
            require(keyRaw.size == 97 && keyRaw[0] == 0x04.toByte()) { "Invalid 97-byte P-256 key" }
            System.arraycopy(keyRaw, 65, dSlice, 0, 32)
            val s = BigInteger(1, dSlice)
            val params = AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec("secp256r1"))
            }.getParameterSpec(ECParameterSpec::class.java)
            privateKey = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(s, params))
        } finally {
            dSlice.fill(0)
            keyRaw.fill(0)
        }

        val keyPass = CharArray(0)
        val identityStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("hopak-admin-client", privateKey, keyPass, arrayOf(clientCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(identityStore, keyPass)
        }

        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("hopak-admin-ca", caCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(trustStore)
        }

        return SSLContext.getInstance("TLSv1.3").apply {
            init(kmf.keyManagers, tmf.trustManagers, null)
        }
    }

    private fun decodeBase64Url(input: String): ByteArray? = try {
        val normalized = input.replace('-', '+').replace('_', '/')
        val pad = (4 - (normalized.length % 4)) % 4
        Base64.getDecoder().decode(normalized + "=".repeat(pad))
    } catch (_: IllegalArgumentException) {
        null
    }
}
