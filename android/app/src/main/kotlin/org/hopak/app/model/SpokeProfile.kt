package org.hopak.app.model

import kotlinx.serialization.Serializable
import java.util.Base64

/**
 * Public metadata of a Hopak spoke profile (`hopak admin device add` wg-quick configuration),
 * mirroring `ios/Sources/Hopak/Model/SpokeProfile.swift` (`DESIGN.md` §9.1).
 *
 * Private and preshared keys are NEVER stored in this class; only booleans indicating their
 * presence in the sealed Keystore envelope are retained here.
 */
@Serializable
data class SpokeProfile(
    val addresses: List<String>,
    val mtu: Int,
    val endpointHost: String,
    val endpointPort: Int,
    val allowedIps: List<String>,
    val peerPublicKey: String,
    val persistentKeepalive: Int? = null,
    val hasPresharedKey: Boolean = false,
    val importedAtEpochMs: Long? = null,
    val dns: List<String>? = null,
    val devicePublicKey: String? = null,
    val lanEndpointHost: String? = null,
    val lanEndpointPort: Int? = null,
) {
    val isFullTunnel: Boolean
        get() = allowedIps.any { IpText.cidr(it, network = true)?.let(IpText::isDefaultRoute) == true }

    val endpoint: String
        get() = IpText.endpointText(endpointHost, endpointPort)

    val lanEndpoint: String?
        get() = if (lanEndpointHost != null && lanEndpointPort != null) {
            IpText.endpointText(lanEndpointHost, lanEndpointPort)
        } else {
            null
        }

    /**
     * Ordered endpoint candidates for dialing and network roaming.
     *
     * An explicit manual [override] always wins. Otherwise, when on Wi-Fi ([preferLan] = true),
     * the profile carries `# Hopak-LanEndpoint`, AND any IP-literal LAN endpoint lies on one of
     * [localSubnets] (or [localSubnets] is null only when the caller explicitly bypassed subnet
     * checking for non-IP hostnames), LAN is attempted first with automatic fallback to WAN.
     */
    fun candidateEndpoints(
        override: String?,
        preferLan: Boolean,
        localSubnets: List<Pair<String, Int>>? = null,
    ): List<IpText.EndpointParts> {
        override?.let(IpText::endpoint)?.let { return listOf(it) }
        val wan = IpText.EndpointParts(
            host = endpointHost,
            port = endpointPort,
            isIpLiteral = IpText.dottedQuad(endpointHost) != null || IpText.v6(endpointHost) != null,
        )
        val lan = if (lanEndpointHost != null && lanEndpointPort != null) {
            IpText.EndpointParts(
                host = lanEndpointHost,
                port = lanEndpointPort,
                isIpLiteral = IpText.dottedQuad(lanEndpointHost) != null || IpText.v6(lanEndpointHost) != null,
            )
        } else {
            null
        }
        val lanAllowed = lan != null && preferLan && (
            !lan.isIpLiteral || (localSubnets != null && isIpOnLocalSubnets(lan.host, localSubnets))
        )
        return if (lanAllowed) {
            listOf(lan, wan)
        } else {
            listOf(wan)
        }
    }

    /**
     * Resolves the UDP port to dial for [candidate] under [settings].
     *
     * When QUIC PQC (`quinn`) is active and no manual `endpointOverride` is set, substitutes
     * `settings.quicPort` for the WAN endpoint AND for a LAN endpoint whose port equals the
     * WireGuard profile's `endpointPort` (preserving a distinct custom `--lan-endpoint` port
     * only when it differs from `endpointPort`).
     */
    fun effectivePortFor(candidate: IpText.EndpointParts, settings: TunnelSettings): Int {
        if (!settings.isQuinn || settings.endpointOverride != null) {
            return candidate.port
        }
        val isLan = candidate.host == lanEndpointHost && candidate.port == lanEndpointPort
        if (isLan && candidate.port != endpointPort) {
            return candidate.port
        }
        return settings.quicPort
    }

    val addressesWithoutPrefix: List<String>
        get() = addresses.map(::stripHostPrefix)

    val meshPrefixes: List<String>
        get() = allowedIps.filter { IpText.cidr(it, network = true)?.let(IpText::isDefaultRoute) != true }

    val hubAddress: String?
        get() = allowedIps.firstNotNullOfOrNull(::firstHostInMesh)

    companion object {
        /**
         * Returns `true` when [host] is an IPv4/IPv6 literal contained inside at least one
         * `(address, prefixLength)` subnet from [linkAddresses] (non-zero prefix only).
         */
        fun isIpOnLocalSubnets(host: String, linkAddresses: List<Pair<String, Int>>): Boolean {
            val targetBytes = parseIpBytes(host) ?: return false
            val maxBits = targetBytes.size * 8
            for ((rawAddr, prefixLen) in linkAddresses) {
                if (prefixLen !in 1..maxBits) continue
                val cleanAddr = rawAddr.substringBefore('%')
                val localBytes = parseIpBytes(cleanAddr) ?: continue
                if (localBytes.size != targetBytes.size) continue
                if (matchesPrefix(targetBytes, localBytes, prefixLen)) return true
            }
            return false
        }

        private fun parseIpBytes(host: String): ByteArray? =
            IpText.dottedQuad(host) ?: IpText.v6(host)

        private fun matchesPrefix(a: ByteArray, b: ByteArray, prefixLen: Int): Boolean {
            val fullBytes = prefixLen / 8
            for (i in 0 until fullBytes) {
                if (a[i] != b[i]) return false
            }
            val remBits = prefixLen % 8
            if (remBits > 0) {
                val mask = (0xFF shl (8 - remBits)) and 0xFF
                if ((a[fullBytes].toInt() and mask) != (b[fullBytes].toInt() and mask)) {
                    return false
                }
            }
            return true
        }

        fun stripHostPrefix(cidr: String): String {
            val slash = cidr.indexOf('/')
            if (slash < 0) return cidr
            val prefix = cidr.substring(slash + 1)
            val isV6 = cidr.contains(':')
            return if ((prefix == "32" && !isV6) || (prefix == "128" && isV6)) {
                cidr.substring(0, slash)
            } else {
                cidr
            }
        }

        fun firstHostInMesh(cidrText: String): String? {
            if (!cidrText.contains('/')) return null
            val parsed = IpText.cidr(cidrText, network = false) ?: return null
            if (parsed.isIpv6 || parsed.prefix >= 31 || !IpText.inMeshRange(parsed)) return null
            val b = parsed.bytes
            val raw = ((b[0].toLong() and 0xFF) shl 24) or
                ((b[1].toLong() and 0xFF) shl 16) or
                ((b[2].toLong() and 0xFF) shl 8) or
                (b[3].toLong() and 0xFF)
            val mask = if (parsed.prefix == 0) 0L else (0xFFFFFFFFL shl (32 - parsed.prefix)) and 0xFFFFFFFFL
            val host = ((raw and mask) + 1L) and 0xFFFFFFFFL
            return "${(host ushr 24) and 0xFF}.${(host ushr 16) and 0xFF}.${(host ushr 8) and 0xFF}.${host and 0xFF}"
        }
    }
}

/**
 * Strict line-oriented `wg-quick` profile validator matching `ios/spoke-engine/src/config.rs` and
 * `ios/Sources/Hopak/Model/SpokeProfile.swift`. Never includes secret values in error messages.
 */
object ProfileParser {
    const val MAX_LENGTH: Int = 4096

    private val interfaceKeys = listOf("PrivateKey", "Address", "DNS", "MTU")
    private val peerKeys = listOf("PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive")
    private val foreignKeys = listOf(
        "DNS", "ListenPort", "FwMark", "Table", "PreUp", "PostUp", "PreDown",
        "PostDown", "SaveConfig", "Endpoint", "AllowedIPs", "PublicKey",
        "PresharedKey", "PersistentKeepalive", "PrivateKey", "Address", "MTU",
    )
    private val canonicalLastDigits = "AEIMQUYcgkosw048".toSet()

    sealed class Outcome {
        data class Valid(val profile: SpokeProfile) : Outcome()
        data class Invalid(val message: String) : Outcome()
    }

    fun parse(text: String): Outcome {
        val utf8Len = text.encodeToByteArray().size
        if (utf8Len == 0) {
            return Outcome.Invalid("The profile text is empty.")
        }
        val trimmedWhole = text.trim()
        if (trimmedWhole.startsWith("hpkadm1.") ||
            trimmedWhole.startsWith("hpkadm2.") ||
            (trimmedWhole.startsWith("{") && trimmedWhole.contains("\"hub_url\"") &&
                (trimmedWhole.contains("\"client_cert_der\"") || trimmedWhole.contains("\"invite_id\"")))
        ) {
            return Outcome.Invalid(
                "This is a Hub Admin enrollment token/certificate (hpkadm2/hpkadm1), not a VPN spoke profile. Import your VPN profile here first, then scan or paste this code on the Admin tab.",
            )
        }
        if (trimmedWhole.startsWith("hpk1.")) {
            return Outcome.Invalid(
                "This is a Linux server join token (hpk1) for sudo hopak join. For Android devices, run sudo hopak admin device add <name> on your hub instead.",
            )
        }
        if (utf8Len > MAX_LENGTH) {
            return Outcome.Invalid(
                "This exceeds the maximum profile size ($MAX_LENGTH bytes). Use the profile printed by hopak admin device add.",
            )
        }

        var section: String? = null
        var sawInterface = false
        var sawPeer = false
        var sawContent = false
        val seenSingleKeys = HashSet<String>()

        var hasPrivateKey = false
        var hasPresharedKey = false
        val addresses = ArrayList<String>()
        var hasIpv4Address = false
        var hasIpv6Address = false
        var mtu: Int? = null
        var peerPublicKey: String? = null
        var endpoint: IpText.EndpointParts? = null
        var lanEndpoint: IpText.EndpointParts? = null
        val allowedIps = ArrayList<String>()
        var keepalive: Int? = null
        val dns = ArrayList<String>()
        var dnsLine: Int? = null
        var defaultV4Line: Int? = null
        var defaultV6Line: Int? = null

        val lines = text.split('\n')
        for ((index, rawLineWithCr) in lines.withIndex()) {
            val lineNum = index + 1
            val rawLine = if (rawLineWithCr.endsWith('\r')) rawLineWithCr.dropLast(1) else rawLineWithCr
            val hashIdx = rawLine.indexOf('#')
            val content = (if (hashIdx >= 0) rawLine.substring(0, hashIdx) else rawLine).trim()
            if (content.isEmpty()) {
                if (hashIdx >= 0) {
                    val comment = rawLine.substring(hashIdx + 1).trim()
                    val parsedLan = parseHopakLanEndpointComment(comment)
                    if (parsedLan != null) {
                        val parsedEp = IpText.endpoint(parsedLan)
                            ?: return Outcome.Invalid(
                                "Line $lineNum: Hopak-LanEndpoint must be host:port, e.g. 192.0.2.10:51822.",
                            )
                        lanEndpoint = parsedEp
                    }
                }
                continue
            }

            val first = !sawContent
            sawContent = true
            val at = "Line $lineNum"

            if (content.startsWith('[')) {
                if (!content.endsWith(']')) {
                    return Outcome.Invalid("$at isn't a section header or a setting.")
                }
                val name = content.substring(1, content.length - 1).trim()
                if (first && !name.equals("Interface", ignoreCase = true) && !name.equals("Peer", ignoreCase = true)) {
                    return Outcome.Invalid(
                        "This isn't a WireGuard profile. Use the QR code or text printed by hopak admin device add.",
                    )
                }
                when {
                    name.equals("Interface", ignoreCase = true) -> {
                        if (sawInterface) return Outcome.Invalid("$at: duplicate [Interface] section.")
                        sawInterface = true
                        section = "Interface"
                    }
                    name.equals("Peer", ignoreCase = true) -> {
                        if (sawPeer) return Outcome.Invalid("$at: duplicate [Peer] section. Hopak connects to one hub.")
                        sawPeer = true
                        section = "Peer"
                    }
                    else -> return Outcome.Invalid("$at: only [Interface] and [Peer] sections are allowed.")
                }
                continue
            }

            if (first) {
                return Outcome.Invalid(
                    "This isn't a WireGuard profile. Use the QR code or text printed by hopak admin device add.",
                )
            }
            val eq = content.indexOf('=')
            if (eq < 0) return Outcome.Invalid("$at isn't a section header or a setting.")
            val rawKey = content.substring(0, eq).trim()
            val value = content.substring(eq + 1).trim()
            val curSection = section ?: return Outcome.Invalid("$at: setting appears before [Interface].")

            val allowed = if (curSection == "Interface") interfaceKeys else peerKeys
            val canonicalKey = allowed.firstOrNull { it.equals(rawKey, ignoreCase = true) }
            if (canonicalKey == null) {
                val foreign = foreignKeys.firstOrNull { it.equals(rawKey, ignoreCase = true) }
                return if (foreign != null) {
                    Outcome.Invalid("$at: Hopak doesn't use $foreign in [$curSection].")
                } else {
                    Outcome.Invalid("$at: unsupported setting in [$curSection].")
                }
            }

            if (canonicalKey != "Address" && canonicalKey != "AllowedIPs" && canonicalKey != "DNS") {
                if (!seenSingleKeys.add("$curSection.$canonicalKey")) {
                    return Outcome.Invalid("$at: $canonicalKey is specified twice.")
                }
            }

            when (canonicalKey) {
                "PrivateKey" -> {
                    if (!isWireGuardKey(value)) return Outcome.Invalid("$at: PrivateKey isn't a 32-byte base64 WireGuard key.")
                    hasPrivateKey = true
                }
                "PresharedKey" -> {
                    if (!isWireGuardKey(value)) return Outcome.Invalid("$at: PresharedKey isn't a 32-byte base64 WireGuard key.")
                    hasPresharedKey = true
                }
                "PublicKey" -> {
                    if (!isWireGuardKey(value)) return Outcome.Invalid("$at: PublicKey isn't a 32-byte base64 WireGuard key.")
                    peerPublicKey = value
                }
                "Address" -> {
                    for (item in value.split(',')) {
                        val parsed = IpText.cidr(item.trim(), network = false)
                            ?: return Outcome.Invalid("$at: Address contains an invalid IP/CIDR entry.")
                        if (addresses.size >= 4) return Outcome.Invalid("$at: Address lists more than 4 entries.")
                        addresses.add(parsed.text)
                        if (parsed.isIpv6) hasIpv6Address = true else hasIpv4Address = true
                    }
                }
                "AllowedIPs" -> {
                    for (item in value.split(',')) {
                        val parsed = IpText.cidr(item.trim(), network = true)
                            ?: return Outcome.Invalid("$at: AllowedIPs contains a non-canonical network prefix.")
                        val isDefault = IpText.isDefaultRoute(parsed)
                        if (!IpText.inMeshRange(parsed) && !isDefault) {
                            return Outcome.Invalid(
                                "$at: AllowedIPs may contain only mesh prefixes (100.64.0.0/10, fc00::/7) and 0.0.0.0/0 + ::/0.",
                            )
                        }
                        if (allowedIps.size >= 16) return Outcome.Invalid("$at: AllowedIPs has more than 16 entries.")
                        allowedIps.add(parsed.text)
                        if (isDefault && !parsed.isIpv6 && defaultV4Line == null) defaultV4Line = lineNum
                        if (isDefault && parsed.isIpv6 && defaultV6Line == null) defaultV6Line = lineNum
                    }
                }
                "DNS" -> {
                    for (item in value.split(',')) {
                        val entry = item.trim()
                        if (entry.isEmpty()) return Outcome.Invalid("$at: DNS contains an empty entry.")
                        if (IpText.dottedQuad(entry) == null) {
                            return Outcome.Invalid("$at: DNS must list IPv4 resolver addresses.")
                        }
                        if (dns.size >= 4) return Outcome.Invalid("$at: DNS may list at most 4 resolvers.")
                        dns.add(entry)
                    }
                    if (dnsLine == null) dnsLine = lineNum
                }
                "MTU" -> {
                    val parsedMtu = parseU16Digits(value)
                    if (parsedMtu == null || parsedMtu !in 1280..1420) {
                        return Outcome.Invalid("$at: MTU must be between 1280 and 1420.")
                    }
                    mtu = parsedMtu
                }
                "Endpoint" -> {
                    val ep = IpText.endpoint(value)
                        ?: return Outcome.Invalid("$at: Endpoint must be host:port, e.g. home.example.net:51820.")
                    endpoint = ep
                }
                "PersistentKeepalive" -> {
                    if (value.equals("off", ignoreCase = true)) {
                        keepalive = null
                    } else {
                        val secs = parseU16Digits(value)
                            ?: return Outcome.Invalid("$at: PersistentKeepalive must be a number of seconds.")
                        keepalive = if (secs == 0) null else secs
                    }
                }
            }
        }

        // Full-tunnel vs mesh-only consistency checks matching `config.rs::finish`.
        when {
            defaultV4Line == null && defaultV6Line == null && dnsLine == null -> Unit
            defaultV4Line != null && defaultV6Line != null && dnsLine != null -> {
                if (!hasIpv4Address || !hasIpv6Address) {
                    return Outcome.Invalid(
                        "Line ${minOf(defaultV4Line, defaultV6Line)}: full-tunnel exit (0.0.0.0/0 and ::/0) requires both an IPv4 and IPv6 Address.",
                    )
                }
            }
            defaultV4Line == null && defaultV6Line == null && dnsLine != null -> {
                return Outcome.Invalid("Line $dnsLine: DNS is only used with full-tunnel internet exit (0.0.0.0/0 and ::/0).")
            }
            defaultV4Line != null && defaultV6Line == null -> {
                return Outcome.Invalid("Line $defaultV4Line: AllowedIPs has 0.0.0.0/0 without ::/0.")
            }
            defaultV4Line == null && defaultV6Line != null -> {
                return Outcome.Invalid("Line $defaultV6Line: AllowedIPs has ::/0 without 0.0.0.0/0.")
            }
            defaultV4Line != null && defaultV6Line != null && dnsLine == null -> {
                return Outcome.Invalid("Line ${minOf(defaultV4Line, defaultV6Line)}: full-tunnel exit requires a DNS line in [Interface].")
            }
        }

        if (!sawInterface) return Outcome.Invalid("The [Interface] section is missing.")
        if (!sawPeer) return Outcome.Invalid("The [Peer] section is missing.")
        if (!hasPrivateKey) return Outcome.Invalid("The profile has no PrivateKey.")
        if (addresses.isEmpty()) return Outcome.Invalid("The profile has no Address.")
        val peerKey = peerPublicKey ?: return Outcome.Invalid("The profile has no PublicKey for the hub.")
        val ep = endpoint ?: return Outcome.Invalid("The profile has no Endpoint.")
        if (allowedIps.isEmpty()) return Outcome.Invalid("The profile has no AllowedIPs.")

        return Outcome.Valid(
            SpokeProfile(
                addresses = addresses,
                mtu = mtu ?: 1280,
                endpointHost = ep.host,
                endpointPort = ep.port,
                allowedIps = allowedIps,
                peerPublicKey = peerKey,
                persistentKeepalive = keepalive,
                hasPresharedKey = hasPresharedKey,
                dns = dns.ifEmpty { null },
                lanEndpointHost = lanEndpoint?.host,
                lanEndpointPort = lanEndpoint?.port,
            ),
        )
    }

    /**
     * Parses optional `# Hopak-LanEndpoint: <host:port>` or `# Hopak-LanEndpoint = <host:port>`
     * comment directives while leaving ordinary `#` comments untouched for stock WireGuard apps.
     */
    private fun parseHopakLanEndpointComment(comment: String): String? {
        val prefix = "Hopak-LanEndpoint"
        if (!comment.startsWith(prefix, ignoreCase = true)) return null
        val rest = comment.substring(prefix.length).trimStart()
        if (rest.isEmpty() || (rest[0] != ':' && rest[0] != '=')) return null
        return rest.substring(1).trim()
    }

    fun isWireGuardKey(value: String): Boolean {
        if (value.length != 44 || value[43] != '=' || value[42] !in canonicalLastDigits) return false
        return try {
            val decoded = Base64.getDecoder().decode(value)
            val ok = decoded.size == 32
            decoded.fill(0)
            ok
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    private fun parseU16Digits(value: String): Int? {
        if (value.isEmpty() || !value.all { it in '0'..'9' }) return null
        val parsed = value.toIntOrNull() ?: return null
        return if (parsed in 0..65535) parsed else null
    }
}

object EndpointInput {
    const val EXAMPLE = "home.example.net:51820"

    fun validate(raw: String): Result<String> {
        val text = raw.trim()
        val parsed = IpText.endpoint(text)
        if (parsed != null) {
            return Result.success(IpText.endpointText(parsed.host.lowercase(), parsed.port))
        }
        return Result.failure(IllegalArgumentException(describeProblem(text)))
    }

    fun meshAddressWarning(raw: String, profile: SpokeProfile): String? {
        val host = IpText.endpoint(raw.trim())?.host ?: return null
        val addr = IpText.cidr(host, network = false) ?: return null
        if (!IpText.inMeshRange(addr)) return null
        return if (profile.hubAddress == addr.canonicalAddress) {
            "That is the hub's address inside the mesh. Enter its public name or WAN IP, such as $EXAMPLE."
        } else {
            "That address lies inside the mesh prefix and cannot reach the hub from outside. Use $EXAMPLE."
        }
    }

    private fun describeProblem(text: String): String {
        if (text.isEmpty()) return "Enter the hub's hostname or IP and port, such as $EXAMPLE."
        if (text.contains("://")) return "Omit the URL scheme (e.g. https://) and enter only host:port, such as $EXAMPLE."
        if (text.count { it == ':' } > 1 && !text.startsWith('[')) {
            return "Wrap IPv6 addresses in brackets before the port, e.g. [2001:db8::7]:51820."
        }
        if (!text.contains(':')) {
            return "Include the UDP port after a colon, such as $EXAMPLE."
        }
        return "Enter a valid hostname or IP address and port (1..65535), such as $EXAMPLE."
    }
}
