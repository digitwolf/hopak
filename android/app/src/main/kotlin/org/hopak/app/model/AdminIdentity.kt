package org.hopak.app.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URL
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Parses and materializes `hpkadm2.<base64url>` private-key-free CSR enrollment tokens and
 * legacy `hpkadm1.<base64url>` mTLS admin bundles emitted by `hopak-web` (`ECDSA P-521` primary
 * and legacy `P-256` compatibility), matching `ios/Sources/Hopak/Model/AdminIdentity.swift`.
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
    @SerialName("ca_fingerprint") val caFingerprint: String = "",
    @SerialName("cert_fingerprint") val certFingerprint: String = "",
    @SerialName("ca_cert_der") val caCertDerBase64: String,
    @SerialName("client_cert_der") val clientCertDerBase64: String,
    @SerialName("client_key_sec") val clientKeySecBase64: String,
)

@Serializable
data class AdminEnrollTokenPayload(
    val v: Int,
    @SerialName("hub_url") val hubUrl: String,
    @SerialName("invite_id") val inviteId: String,
    val secret: String,
    val name: String? = null,
    @SerialName("spoke_name") val spokeName: String? = null,
    val permissions: List<String> = emptyList(),
    @SerialName("expires_at") val expiresAt: Long = 0L,
    @SerialName("ca_fingerprint") val caFingerprint: String = "",
    @SerialName("ca_cert_der") val caCertDerBase64: String = "",
)

@Serializable
private data class AdminCsrEnrollRequest(
    @SerialName("enroll_token") val enrollToken: String,
    @SerialName("csr_pem") val csrPem: String,
)

@Serializable
private data class AdminCsrEnrollRecord(
    @SerialName("cert_id") val certId: String,
    val name: String,
    @SerialName("spoke_name") val spokeName: String? = null,
    val fingerprint: String,
    val permissions: List<String> = emptyList(),
    @SerialName("not_after") val notAfter: Long,
)

@Serializable
private data class AdminCsrEnrollResponse(
    val record: AdminCsrEnrollRecord,
    @SerialName("cert_der_b64") val certDerBase64: String,
    @SerialName("ca_cert_der_b64") val caCertDerBase64: String,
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
    const val ENROLL_PREFIX = "hpkadm2."

    private const val P256_SEC_KEY_LEN = 97
    private const val P256_COORD_LEN = 32
    private const val P521_SEC_KEY_LEN = 199
    private const val P521_COORD_LEN = 66

    fun isEnrollToken(rawText: String): Boolean {
        val trimmed = rawText.trim()
        return trimmed.startsWith(ENROLL_PREFIX) ||
            (trimmed.startsWith("{") && trimmed.contains("\"invite_id\""))
    }

    fun parseEnrollToken(rawText: String): Result<Pair<String, AdminEnrollTokenPayload>> = runCatching {
        val trimmed = rawText.trim()
        val jsonBytes: ByteArray
        val canonicalToken: String
        when {
            trimmed.startsWith(ENROLL_PREFIX) -> {
                val b64 = trimmed.substring(ENROLL_PREFIX.length)
                jsonBytes = decodeBase64Url(b64) ?: error("Invalid base64url encoding in hpkadm2 enrollment token.")
                canonicalToken = trimmed
            }
            trimmed.startsWith("{") -> {
                jsonBytes = trimmed.encodeToByteArray()
                canonicalToken = ENROLL_PREFIX + encodeBase64Url(jsonBytes)
            }
            else -> error("Expected an hpkadm2.... enrollment token.")
        }
        try {
            val payload = NativeJson.parser.decodeFromString<AdminEnrollTokenPayload>(jsonBytes.decodeToString())
            require(payload.v == 2) { "Unsupported enrollment token version ${payload.v}." }
            require(payload.hubUrl.startsWith("https://")) { "Enrollment token hub_url must start with https://." }
            require(payload.inviteId.isNotBlank() && payload.secret.isNotBlank()) {
                "Enrollment token is missing invite_id or secret."
            }
            val expectedFp = resolveExpectedCaFingerprint(payload)
            canonicalToken to payload.copy(caFingerprint = expectedFp)
        } finally {
            jsonBytes.fill(0)
        }
    }

    fun parseBundle(rawText: String): Result<AdminBundlePayload> = runCatching {
        val trimmed = rawText.trim()
        if (trimmed.startsWith("[Interface]", ignoreCase = true) || trimmed.contains("\nPrivateKey")) {
            error(
                "This is a WireGuard VPN spoke profile, not an Admin certificate. Import it on the Status tab first, then create an admin QR code on your hub.",
            )
        }
        if (trimmed.startsWith("hpk1.") || trimmed.startsWith("hpk2.")) {
            error(
                "This is a Linux server join token for sudo hopak join, not an Admin certificate. Run sudo hopak web cert invite <name> --qr on your hub.",
            )
        }
        val jsonBytes = when {
            trimmed.startsWith(BUNDLE_PREFIX) -> {
                val b64 = trimmed.substring(BUNDLE_PREFIX.length)
                decodeBase64Url(b64) ?: error("Invalid base64url encoding in hpkadm1 bundle.")
            }
            trimmed.startsWith("{") -> trimmed.encodeToByteArray()
            else -> error("Expected an hpkadm2.... enrollment token or hpkadm1.... bundle.")
        }
        try {
            val payload = NativeJson.parser.decodeFromString<AdminBundlePayload>(jsonBytes.decodeToString())
            require(payload.v == 1) { "Unsupported admin bundle version ${payload.v}." }
            require(payload.hubUrl.startsWith("https://")) { "Bundle hub_url must start with https://." }
            val keyRaw = Base64.getDecoder().decode(payload.clientKeySecBase64)
            try {
                require(
                    keyRaw.isNotEmpty() &&
                        keyRaw[0] == 0x04.toByte() &&
                        (keyRaw.size == P521_SEC_KEY_LEN || keyRaw.size == P256_SEC_KEY_LEN),
                ) {
                    "Bundle contains an invalid ECDSA private key (expected 199-byte P-521 or 97-byte P-256 format)."
                }
            } finally {
                keyRaw.fill(0)
            }
            val caDer = Base64.getDecoder().decode(payload.caCertDerBase64)
            val clientDer = Base64.getDecoder().decode(payload.clientCertDerBase64)
            val cf = CertificateFactory.getInstance("X.509")
            cf.generateCertificate(ByteArrayInputStream(caDer))
            cf.generateCertificate(ByteArrayInputStream(clientDer))
            payload.copy(
                caFingerprint = payload.caFingerprint.ifBlank { sha256UpperHex(caDer) },
                certFingerprint = payload.certFingerprint.ifBlank { sha256UpperHex(clientDer) },
            )
        } finally {
            jsonBytes.fill(0)
        }
    }

    /**
     * Generates a fresh ECDSA P-521 keypair strictly on-device, signs a PKCS#10 CSR with SHA-512,
     * redeems the one-time `hpkadm2.` enrollment token over SHA-256-pinned TLS 1.3, verifies the
     * returned CA certificate against the QR pin, and returns an `AdminBundlePayload` ready for
     * Keystore sealing.
     */
    fun enrollWithToken(rawText: String): Result<Pair<AdminBundlePayload, String>> = runCatching {
        val (canonicalToken, payload) = parseEnrollToken(rawText).getOrThrow()
        val expectedCaFp = resolveExpectedCaFingerprint(payload)
        val pinnedCaCert = payload.caCertDerBase64.takeIf { it.isNotBlank() }?.let { b64 ->
            val der = Base64.getDecoder().decode(b64)
            CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        }

        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp521r1"))
        val kp = kpg.generateKeyPair()
        val pubKey = kp.public as ECPublicKey
        val privKey = kp.private as ECPrivateKey

        val cnLabel = payload.name?.takeIf { it.isNotBlank() } ?: "mobile-admin"
        val csrPem = buildP521CsrPem(privKey, pubKey, "hopak-admin:$cnLabel")

        val hubBase = payload.hubUrl.trimEnd('/')
        val url = URL("$hubBase/api/v1/admin/certs/enroll")
        val sslContext = buildEnrollSslContext(pinnedCaCert, expectedCaFp, url.host)

        val conn = (url.openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = sslContext.socketFactory
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 30_000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("X-Hopak-Request", "1")
        }
        val reqBody = NativeJson.parser.encodeToString(
            AdminCsrEnrollRequest(enrollToken = canonicalToken, csrPem = csrPem),
        ).encodeToByteArray()
        try {
            conn.outputStream.use { it.write(reqBody) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val respText = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                error("Hub rejected CSR enrollment (HTTP $code). Check that the invite has not expired.")
            }
            val enrolled = NativeJson.parser.decodeFromString<AdminCsrEnrollResponse>(respText)
            val certDer = Base64.getDecoder().decode(enrolled.certDerBase64)
            val caDer = Base64.getDecoder().decode(enrolled.caCertDerBase64)
            val cf = CertificateFactory.getInstance("X.509")
            cf.generateCertificate(ByteArrayInputStream(certDer))
            cf.generateCertificate(ByteArrayInputStream(caDer))

            val actualCaFp = sha256UpperHex(caDer)
            require(constantTimeEqualAscii(actualCaFp, expectedCaFp)) {
                "Hub returned a CA certificate whose SHA-256 fingerprint does not match the QR code pin."
            }

            val secKeyRaw = encodeAppleEcSecKey(pubKey, privKey, P521_COORD_LEN)
            try {
                val bundle = AdminBundlePayload(
                    v = 1,
                    hubUrl = hubBase,
                    certId = enrolled.record.certId,
                    name = enrolled.record.name,
                    spokeName = enrolled.record.spokeName,
                    permissions = enrolled.record.permissions,
                    notAfterEpochSec = enrolled.record.notAfter,
                    caFingerprint = actualCaFp,
                    certFingerprint = enrolled.record.fingerprint.ifBlank { sha256UpperHex(certDer) },
                    caCertDerBase64 = enrolled.caCertDerBase64,
                    clientCertDerBase64 = enrolled.certDerBase64,
                    clientKeySecBase64 = Base64.getEncoder().encodeToString(secKeyRaw),
                )
                val sealedJson = NativeJson.parser.encodeToString(bundle)
                bundle to sealedJson
            } finally {
                secKeyRaw.fill(0)
            }
        } finally {
            reqBody.fill(0)
            conn.disconnect()
        }
    }

    internal fun buildP521CsrPem(privKey: ECPrivateKey, pubKey: ECPublicKey, commonName: String): String {
        val spki = pubKey.encoded
        val oidCn = derTlv(0x06, byteArrayOf(0x55, 0x04, 0x03))
        val cnVal = derTlv(0x0C, commonName.encodeToByteArray())
        val subject = derTlv(0x30, derTlv(0x31, derTlv(0x30, concat(oidCn, cnVal))))
        val versionZero = byteArrayOf(0x02, 0x01, 0x00)
        val emptyAttrs = byteArrayOf(0xA0.toByte(), 0x00)
        val criDer = derTlv(0x30, concat(versionZero, subject, spki, emptyAttrs))

        val signer = Signature.getInstance("SHA512withECDSA")
        signer.initSign(privKey)
        signer.update(criDer)
        val sigDer = signer.sign()

        // OID 1.2.840.10045.4.3.4 (ecdsa-with-SHA512)
        val sigAlg = derTlv(
            0x30,
            derTlv(0x06, byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x04)),
        )
        val sigBits = derTlv(0x03, concat(byteArrayOf(0x00), sigDer))
        val csrDer = derTlv(0x30, concat(criDer, sigAlg, sigBits))
        val b64 = Base64.getMimeEncoder(64, byteArrayOf('\n'.code.toByte())).encodeToString(csrDer)
        return "-----BEGIN CERTIFICATE REQUEST-----\n$b64\n-----END CERTIFICATE REQUEST-----\n"
    }

    fun toMetadata(payload: AdminBundlePayload, hubUrlOverride: String? = null): AdminCredentialMeta {
        val caFp = payload.caFingerprint.ifBlank {
            sha256UpperHex(Base64.getDecoder().decode(payload.caCertDerBase64))
        }
        val certFp = payload.certFingerprint.ifBlank {
            sha256UpperHex(Base64.getDecoder().decode(payload.clientCertDerBase64))
        }
        return AdminCredentialMeta(
            hubUrl = (hubUrlOverride ?: payload.hubUrl).trimEnd('/'),
            certId = payload.certId,
            name = payload.name,
            spokeName = payload.spokeName,
            permissions = payload.permissions.mapNotNull(AdminPermission::fromWire),
            notAfterEpochSec = payload.notAfterEpochSec,
            caFingerprint = caFp,
            certFingerprint = certFp,
            importedAtEpochMs = System.currentTimeMillis(),
        )
    }

    /**
     * Builds an ephemeral in-memory `SSLContext` pinned strictly to the bundle's Hub Admin CA
     * certificate and presenting the spoke's ECDSA P-521 (or legacy P-256) client certificate
     * for mutual TLS.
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
        try {
            val (curveName, coordLen) = when (keyRaw.size) {
                P521_SEC_KEY_LEN -> "secp521r1" to P521_COORD_LEN
                P256_SEC_KEY_LEN -> "secp256r1" to P256_COORD_LEN
                else -> error("Invalid ECDSA SecKey size (${keyRaw.size})")
            }
            require(keyRaw[0] == 0x04.toByte()) { "Invalid uncompressed ECDSA key prefix" }
            val dSlice = ByteArray(coordLen)
            try {
                System.arraycopy(keyRaw, 1 + coordLen * 2, dSlice, 0, coordLen)
                val s = BigInteger(1, dSlice)
                val params = AlgorithmParameters.getInstance("EC").apply {
                    init(ECGenParameterSpec(curveName))
                }.getParameterSpec(ECParameterSpec::class.java)
                privateKey = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(s, params))
            } finally {
                dSlice.fill(0)
            }
        } finally {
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

    private fun resolveExpectedCaFingerprint(payload: AdminEnrollTokenPayload): String {
        val declared = payload.caFingerprint.trim().uppercase()
        if (payload.caCertDerBase64.isNotBlank()) {
            val caDer = Base64.getDecoder().decode(payload.caCertDerBase64)
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(caDer))
            val derived = sha256UpperHex(caDer)
            if (declared.isNotEmpty()) {
                require(constantTimeEqualAscii(declared, derived)) {
                    "Enrollment token CA fingerprint does not match CA certificate."
                }
            }
            return derived
        }
        require(declared.length == 64 && declared.all { it in '0'..'9' || it in 'A'..'F' }) {
            "Enrollment token must include a valid 64-character SHA-256 Hub CA fingerprint."
        }
        return declared
    }

    private fun buildEnrollSslContext(
        pinnedCaCert: X509Certificate?,
        expectedCaFp: String,
        host: String,
    ): SSLContext {
        val defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }
        val systemTm = defaultTmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
                throw CertificateException("Client trust not supported")
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty()) throw CertificateException("Empty server certificate chain")
                val anchor = pinnedCaCert ?: chain.firstOrNull { cert ->
                    constantTimeEqualAscii(sha256UpperHex(cert.encoded), expectedCaFp)
                }
                if (anchor != null) {
                    validateChainAgainstAnchor(chain, anchor)
                    return
                }
                if (isPublicDnsName(host) && systemTm != null) {
                    systemTm.checkServerTrusted(chain, authType)
                    return
                }
                throw CertificateException("Server certificate chain does not match pinned Hub CA fingerprint.")
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> =
                if (pinnedCaCert != null) arrayOf(pinnedCaCert) else emptyArray()
        }
        return SSLContext.getInstance("TLSv1.3").apply {
            init(null, arrayOf(trustManager), null)
        }
    }

    private fun validateChainAgainstAnchor(chain: Array<X509Certificate>, anchor: X509Certificate) {
        val cf = CertificateFactory.getInstance("X.509")
        val leafAndIntermediates = chain.filter { it != anchor }.ifEmpty { listOf(chain[0]) }
        val certPath = cf.generateCertPath(leafAndIntermediates)
        val params = PKIXParameters(setOf(TrustAnchor(anchor, null))).apply {
            isRevocationEnabled = false
        }
        CertPathValidator.getInstance("PKIX").validate(certPath, params)
    }

    private fun isPublicDnsName(host: String): Boolean {
        val lower = host.lowercase()
        if (lower.isEmpty() || lower == "localhost" || lower.contains(':') ||
            lower.endsWith(".internal") || lower.endsWith(".local")
        ) {
            return false
        }
        val labels = lower.split('.')
        if (labels.size < 2) return false
        return !labels.all { part -> part.isNotEmpty() && part.all(Char::isDigit) }
    }

    private fun encodeAppleEcSecKey(pubKey: ECPublicKey, privKey: ECPrivateKey, coordLen: Int): ByteArray {
        val out = ByteArray(1 + coordLen * 3)
        out[0] = 0x04
        writeUnsignedFixed(pubKey.w.affineX, out, 1, coordLen)
        writeUnsignedFixed(pubKey.w.affineY, out, 1 + coordLen, coordLen)
        writeUnsignedFixed(privKey.s, out, 1 + coordLen * 2, coordLen)
        return out
    }

    private fun writeUnsignedFixed(value: BigInteger, dest: ByteArray, offset: Int, len: Int) {
        val raw = value.toByteArray()
        val srcStart = if (raw.size > len && raw[0] == 0.toByte()) raw.size - len else 0
        val copyLen = minOf(raw.size - srcStart, len)
        val dstStart = offset + (len - copyLen)
        System.arraycopy(raw, srcStart, dest, dstStart, copyLen)
    }

    private fun sha256UpperHex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02X", b.toInt() and 0xFF))
        }
        return sb.toString()
    }

    private fun constantTimeEqualAscii(a: String, b: String): Boolean =
        MessageDigest.isEqual(a.encodeToByteArray(), b.encodeToByteArray())

    private fun derTlv(tag: Int, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(body.size + 4)
        out.write(tag)
        val len = body.size
        when {
            len < 0x80 -> out.write(len)
            len <= 0xFF -> {
                out.write(0x81)
                out.write(len)
            }
            else -> {
                out.write(0x82)
                out.write((len shr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(body)
        return out.toByteArray()
    }

    private fun concat(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var pos = 0
        for (p in parts) {
            System.arraycopy(p, 0, out, pos, p.size)
            pos += p.size
        }
        return out
    }

    private fun decodeBase64Url(input: String): ByteArray? = try {
        val normalized = input.replace('-', '+').replace('_', '/')
        val pad = (4 - (normalized.length % 4)) % 4
        Base64.getDecoder().decode(normalized + "=".repeat(pad))
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun encodeBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}
