package org.hopak.app.model

/**
 * Strict, allocation-light IPv4, IPv6, CIDR, and endpoint parser mirroring
 * `ios/Sources/HopakShared/IPText.swift` and `ios/spoke-engine/src/config.rs`.
 *
 * Pure Kotlin (no `InetAddress` DNS side-effects) so unit tests run deterministically on the JVM.
 */
object IpText {
    data class Cidr(
        val bytes: ByteArray,
        val prefix: Int,
        val canonicalAddress: String,
    ) {
        val isIpv6: Boolean get() = bytes.size == 16
        val text: String get() = "$canonicalAddress/$prefix"

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Cidr) return false
            return bytes.contentEquals(other.bytes) &&
                prefix == other.prefix &&
                canonicalAddress == other.canonicalAddress
        }

        override fun hashCode(): Int {
            var result = bytes.contentHashCode()
            result = 31 * result + prefix
            result = 31 * result + canonicalAddress.hashCode()
            return result
        }
    }

    data class EndpointParts(
        val host: String,
        val port: Int,
        val isIpLiteral: Boolean,
    )

    fun dottedQuad(text: String): ByteArray? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) return null
            if (part.length > 1 && part.startsWith('0')) return null
            val num = part.toIntOrNull() ?: return null
            if (num !in 0..255) return null
            out[i] = num.toByte()
        }
        return out
    }

    fun v6(text: String): ByteArray? {
        if (text.isEmpty() || text.contains('%')) return null
        val doubleColonCount = "::".toRegex().findAll(text).count()
        if (doubleColonCount > 1) return null
        if (text.startsWith(':') && !text.startsWith("::")) return null
        if (text.endsWith(':') && !text.endsWith("::")) return null

        val sides = text.split("::", limit = 2)
        val leftRaw = if (sides[0].isEmpty()) emptyList() else sides[0].split(':')
        val rightRaw = if (sides.size == 2 && sides[1].isNotEmpty()) sides[1].split(':') else emptyList()

        val leftGroups = parseV6Groups(leftRaw, allowTrailingV4 = sides.size == 1) ?: return null
        val rightGroups = parseV6Groups(rightRaw, allowTrailingV4 = true) ?: return null

        val totalGroups = leftGroups.size + rightGroups.size
        if (sides.size == 1 && totalGroups != 8) return null
        if (sides.size == 2 && totalGroups >= 8) return null

        val zeroGroups = if (sides.size == 2) 8 - totalGroups else 0
        val allGroups = ArrayList<Int>(8)
        allGroups.addAll(leftGroups)
        repeat(zeroGroups) { allGroups.add(0) }
        allGroups.addAll(rightGroups)
        if (allGroups.size != 8) return null

        val out = ByteArray(16)
        for (i in 0 until 8) {
            val g = allGroups[i]
            out[i * 2] = ((g ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (g and 0xFF).toByte()
        }
        return out
    }

    private fun parseV6Groups(tokens: List<String>, allowTrailingV4: Boolean): List<Int>? {
        val out = ArrayList<Int>(tokens.size + 1)
        for ((idx, tok) in tokens.withIndex()) {
            if (allowTrailingV4 && idx == tokens.lastIndex && tok.contains('.')) {
                val v4 = dottedQuad(tok) ?: return null
                val hi = ((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF)
                val lo = ((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF)
                out.add(hi)
                out.add(lo)
            } else {
                if (tok.isEmpty() || tok.length > 4) return null
                if (!tok.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                out.add(tok.toInt(16))
            }
        }
        return out
    }

    fun formatIpv4(bytes: ByteArray): String =
        "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}." +
            "${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"

    fun formatIpv6(bytes: ByteArray): String {
        val groups = IntArray(8) { i ->
            ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (curStart == -1) curStart = i
                curLen++
                if (curLen > bestLen && curLen >= 2) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestStart == -1) {
            return groups.joinToString(":") { it.toString(16) }
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
            } else {
                if (sb.isNotEmpty() && !sb.endsWith(':')) sb.append(':')
                sb.append(groups[i].toString(16))
                i++
            }
        }
        return sb.toString()
    }

    /**
     * Parses an IP literal or `address/prefix`. When [network] is true, host bits outside `prefix`
     * must be zero (or canonicalized check fails if non-network when strict).
     */
    fun cidr(raw: String, network: Boolean): Cidr? {
        val trimmed = raw.trim()
        val slash = trimmed.indexOf('/')
        val addrPart = if (slash >= 0) trimmed.substring(0, slash) else trimmed
        val prefixPart = if (slash >= 0) trimmed.substring(slash + 1) else null

        val v4 = dottedQuad(addrPart)
        if (v4 != null) {
            val prefix = if (prefixPart != null) parsePrefix(prefixPart, 32) ?: return null else {
                if (network) return null else 32
            }
            if (network && !hostBitsZero(v4, prefix)) return null
            return Cidr(v4, prefix, formatIpv4(v4))
        }

        val v6Bytes = v6(addrPart) ?: return null
        val prefix = if (prefixPart != null) parsePrefix(prefixPart, 128) ?: return null else {
            if (network) return null else 128
        }
        if (network && !hostBitsZero(v6Bytes, prefix)) return null
        return Cidr(v6Bytes, prefix, formatIpv6(v6Bytes))
    }

    private fun parsePrefix(text: String, max: Int): Int? {
        if (text.isEmpty() || text.length > 3 || !text.all { it in '0'..'9' }) return null
        if (text.length > 1 && text.startsWith('0')) return null
        val value = text.toIntOrNull() ?: return null
        return if (value in 0..max) value else null
    }

    private fun hostBitsZero(bytes: ByteArray, prefix: Int): Boolean {
        val fullBytes = prefix / 8
        val remBits = prefix % 8
        if (fullBytes < bytes.size && remBits > 0) {
            val mask = (0xFF ushr remBits)
            if ((bytes[fullBytes].toInt() and mask) != 0) return false
        }
        val startZero = if (remBits == 0) fullBytes else fullBytes + 1
        for (i in startZero until bytes.size) {
            if (bytes[i].toInt() != 0) return false
        }
        return true
    }

    fun isDefaultRoute(cidr: Cidr): Boolean =
        cidr.prefix == 0 && cidr.bytes.all { it.toInt() == 0 }

    /**
     * Hopak mesh ranges: CGNAT `100.64.0.0/10` for IPv4 or ULA `fc00::/7` for IPv6.
     */
    fun inMeshRange(cidr: Cidr): Boolean = if (!cidr.isIpv6) {
        cidr.prefix >= 10 &&
            (cidr.bytes[0].toInt() and 0xFF) == 100 &&
            ((cidr.bytes[1].toInt() and 0xC0) == 64)
    } else {
        cidr.prefix >= 7 && ((cidr.bytes[0].toInt() and 0xFE) == 0xFC)
    }

    fun isDnsName(host: String): Boolean {
        if (host.isEmpty() || host.length > 253) return false
        val clean = if (host.endsWith('.')) host.dropLast(1) else host
        if (clean.isEmpty()) return false
        val labels = clean.split('.')
        if (labels.any { it.isEmpty() || it.length > 63 }) return false
        if (labels.all { it.all { ch -> ch in '0'..'9' } }) return false
        return labels.all { label ->
            label.first().isLetterOrDigit() &&
                label.last().isLetterOrDigit() &&
                label.all { ch -> ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '-' }
        }
    }

    fun isPort(text: String): Boolean {
        if (text.isEmpty() || text.length > 5 || !text.all { it in '0'..'9' }) return false
        if (text.startsWith('0')) return false
        val port = text.toIntOrNull() ?: return false
        return port in 1..65535
    }

    fun endpoint(raw: String): EndpointParts? {
        val text = raw.trim()
        if (text.isEmpty()) return null
        if (text.startsWith('[')) {
            val close = text.indexOf(']')
            if (close <= 1 || close + 2 > text.length || text[close + 1] != ':') return null
            val host = text.substring(1, close)
            val portStr = text.substring(close + 2)
            val bytes = v6(host) ?: return null
            if (!isPort(portStr)) return null
            return EndpointParts(formatIpv6(bytes), portStr.toInt(), isIpLiteral = true)
        }
        val colon = text.lastIndexOf(':')
        if (colon <= 0 || text.indexOf(':') != colon) return null
        val host = text.substring(0, colon)
        val portStr = text.substring(colon + 1)
        if (!isPort(portStr)) return null
        val v4 = dottedQuad(host)
        if (v4 != null) {
            return EndpointParts(formatIpv4(v4), portStr.toInt(), isIpLiteral = true)
        }
        if (isDnsName(host)) {
            return EndpointParts(host.lowercase(), portStr.toInt(), isIpLiteral = false)
        }
        return null
    }

    fun endpointText(host: String, port: Int): String =
        if (host.contains(':')) "[$host]:$port" else "$host:$port"
}
