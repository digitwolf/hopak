package org.hopak.app.vpn

/**
 * Pure CIDR prefix-complement calculator for excluding a single hub endpoint IP (`remoteIp/32` or
 * `remoteIp/128`) from a full-tunnel (`0.0.0.0/0` or `::/0`) VPN route table on Android API 29–32
 * (`designs/android-tablet-client.md` §4.1).
 *
 * On Android 13+ (API 33+, including the target Galaxy Tab Active4 Pro on API 35),
 * `VpnService.Builder.excludeRoute(IpPrefix)` is used directly alongside this fallback.
 */
object RouteExcluder {
    data class PrefixRoute(
        val address: String,
        val prefixLength: Int,
    )

    /**
     * Computes the exact minimal set of 32 IPv4 CIDR prefixes covering `0.0.0.0/0 \ {excludedIpv4/32}`.
     */
    fun ipv4DefaultComplement(excludedIpv4: String): List<PrefixRoute>? {
        val bytes = org.hopak.app.model.IpText.dottedQuad(excludedIpv4) ?: return null
        val target = ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)

        val routes = ArrayList<PrefixRoute>(32)
        var curBase = 0L
        for (depth in 1..32) {
            val shift = 32 - depth
            val bit = (target ushr shift) and 1L
            val siblingBit = bit xor 1L
            val siblingNet = curBase or (siblingBit shl shift)
            routes.add(PrefixRoute(longToIpv4(siblingNet), depth))
            curBase = curBase or (bit shl shift)
        }
        return routes
    }

    /**
     * Computes the exact minimal set of 128 IPv6 CIDR prefixes covering `::/0 \ {excludedIpv6/128}`.
     */
    fun ipv6DefaultComplement(excludedIpv6: String): List<PrefixRoute>? {
        val target = org.hopak.app.model.IpText.v6(excludedIpv6) ?: return null
        val routes = ArrayList<PrefixRoute>(128)
        val cur = ByteArray(16)
        for (depth in 1..128) {
            val byteIdx = (depth - 1) / 8
            val bitInByte = 7 - ((depth - 1) % 8)
            val targetBit = (target[byteIdx].toInt() ushr bitInByte) and 1
            val sibling = cur.copyOf()
            if (targetBit == 0) {
                sibling[byteIdx] = (sibling[byteIdx].toInt() or (1 shl bitInByte)).toByte()
            } else {
                sibling[byteIdx] = (sibling[byteIdx].toInt() and (1 shl bitInByte).inv()).toByte()
            }
            routes.add(PrefixRoute(org.hopak.app.model.IpText.formatIpv6(sibling), depth))
            if (targetBit == 1) {
                cur[byteIdx] = (cur[byteIdx].toInt() or (1 shl bitInByte)).toByte()
            }
        }
        return routes
    }

    private fun longToIpv4(v: Long): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"
}
