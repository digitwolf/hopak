package org.hopak.app

import org.hopak.app.model.AdminBundleParser
import org.hopak.app.model.AdminMeshSnapshot
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.EndpointInput
import org.hopak.app.model.IpText
import org.hopak.app.model.NativeJson
import org.hopak.app.model.ProfileParser
import org.hopak.app.model.TunnelSettings
import org.hopak.app.vpn.RouteExcluder
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.Base64

class HopakModelTest {
    @Test
    fun ipTextParsesCidrsMeshRangesAndEndpoints() {
        val meshV4 = IpText.cidr("100.80.7.0/24", network = true)
        assertNotNull(meshV4)
        assertTrue(IpText.inMeshRange(meshV4!!))
        assertFalse(IpText.isDefaultRoute(meshV4))

        // Non-zero host bits rejected when network = true
        assertNull(IpText.cidr("100.80.7.20/24", network = true))
        assertNotNull(IpText.cidr("100.80.7.20/24", network = false))

        val meshV6 = IpText.cidr("fd7a:115c:a1e0::/48", network = true)
        assertNotNull(meshV6)
        assertTrue(IpText.inMeshRange(meshV6!!))

        val epDns = IpText.endpoint("home.example.net:51820")
        assertEquals("home.example.net", epDns?.host)
        assertEquals(51820, epDns?.port)
        assertEquals(false, epDns?.isIpLiteral)

        val epV6 = IpText.endpoint("[2001:db8::7]:51821")
        assertEquals("2001:db8::7", epV6?.host)
        assertEquals(51821, epV6?.port)
        assertEquals(true, epV6?.isIpLiteral)
    }

    @Test
    fun profileParserAcceptsMeshAndFullTunnelProfilesAndRejectsHalfExit() {
        val meshProfileText = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 100.80.7.20/32
            MTU = 1380

            [Peer]
            PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
            Endpoint = 203.0.113.10:51820
            AllowedIPs = 100.80.7.0/24
            PersistentKeepalive = 25
        """.trimIndent()

        val parsed = ProfileParser.parse(meshProfileText)
        assertTrue("expected valid mesh profile, got $parsed", parsed is ProfileParser.Outcome.Valid)
        val spoke = (parsed as ProfileParser.Outcome.Valid).profile
        assertFalse(spoke.isFullTunnel)
        assertEquals("100.80.7.1", spoke.hubAddress)
        assertEquals(listOf("100.80.7.20"), spoke.addressesWithoutPrefix)
        assertNotNull(EndpointInput.meshAddressWarning("100.80.7.1:51820", spoke))
        assertNull(EndpointInput.meshAddressWarning("203.0.113.10:51820", spoke))

        // Full tunnel missing ::/0 must fail just like ios/spoke-engine/src/config.rs
        val brokenExit = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 100.80.7.20/32, fd00::20/128
            DNS = 192.0.2.53
            [Peer]
            PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
            Endpoint = 203.0.113.10:51820
            AllowedIPs = 100.80.7.0/24, 0.0.0.0/0
        """.trimIndent()
        assertTrue(ProfileParser.parse(brokenExit) is ProfileParser.Outcome.Invalid)

        val validExit = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 100.80.7.20/32, fd00::20/128
            DNS = 192.0.2.53
            [Peer]
            PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
            Endpoint = 203.0.113.10:51820
            AllowedIPs = 100.80.7.0/24, 0.0.0.0/0, ::/0
        """.trimIndent()
        val exitParsed = ProfileParser.parse(validExit)
        assertTrue("expected valid full-tunnel profile, got $exitParsed", exitParsed is ProfileParser.Outcome.Valid)
        assertTrue((exitParsed as ProfileParser.Outcome.Valid).profile.isFullTunnel)
    }

    @Test
    fun routeExcluderExcludesExactHubIpWhileCoveringNeighbors() {
        val excluded = "203.0.113.10"
        val routes = RouteExcluder.ipv4DefaultComplement(excluded)
        assertNotNull(routes)
        assertEquals(32, routes!!.size)

        fun matchesAny(ip: String): Boolean {
            val b = IpText.dottedQuad(ip)!!
            val target = ((b[0].toLong() and 0xFF) shl 24) or
                ((b[1].toLong() and 0xFF) shl 16) or
                ((b[2].toLong() and 0xFF) shl 8) or
                (b[3].toLong() and 0xFF)
            return routes.any { r ->
                val rb = IpText.dottedQuad(r.address)!!
                val rVal = ((rb[0].toLong() and 0xFF) shl 24) or
                    ((rb[1].toLong() and 0xFF) shl 16) or
                    ((rb[2].toLong() and 0xFF) shl 8) or
                    (rb[3].toLong() and 0xFF)
                val mask = (0xFFFFFFFFL shl (32 - r.prefixLength)) and 0xFFFFFFFFL
                (target and mask) == rVal
            }
        }

        assertFalse("excluded hub IP must not match any tunnel route", matchesAny("203.0.113.10"))
        assertTrue(matchesAny("203.0.113.9"))
        assertTrue(matchesAny("203.0.113.11"))
        assertTrue(matchesAny("100.80.7.1"))
        assertTrue(matchesAny("198.51.100.1"))
    }

    @Test
    fun tunnelSettingsDefaultsToGatewayQuicPortAndSplicesBase64Seed() {
        val defaults = TunnelSettings()
        assertEquals(51823, defaults.quicPort)

        val settings = TunnelSettings(
            backend = TunnelSettings.BACKEND_QUINN,
            pqKem = TunnelSettings.KEM_MLKEM1024,
            pqSig = TunnelSettings.SIG_MLDSA87,
        )
        val seed = ByteArray(32) { i -> (i + 1).toByte() }
        val bytes = settings.toWipableOptionsBytes(seed)
        val jsonObj = NativeJson.parser.parseToJsonElement(bytes.decodeToString()).jsonObject
        assertEquals("quinn", jsonObj["backend"]?.jsonPrimitive?.content)
        assertEquals(51823, jsonObj["quic_port"]?.jsonPrimitive?.intOrNull)
        assertEquals("mlkem1024", jsonObj["pq_kem"]?.jsonPrimitive?.content)
        assertEquals("mldsa87", jsonObj["pq_sig"]?.jsonPrimitive?.content)
        assertNull("obsolete hex field must not be emitted", jsonObj["quic_identity_seed_hex"])
        val seedB64 = jsonObj["quic_identity_seed_base64"]?.jsonPrimitive?.content
        assertNotNull(seedB64)
        assertEquals(44, seedB64!!.length)
        assertArrayEquals(seed, Base64.getDecoder().decode(seedB64))
    }

    @Test
    fun parsersDisambiguateWireGuardProfilesAdminBundlesAndJoinTokens() {
        val adminOnStatus = ProfileParser.parse("hpkadm1.eyJ2IjoxfQ")
        assertTrue(adminOnStatus is ProfileParser.Outcome.Invalid)
        assertTrue((adminOnStatus as ProfileParser.Outcome.Invalid).message.contains("Admin tab"))

        val enrollOnStatus = ProfileParser.parse("hpkadm2.eyJ2IjoyfQ")
        assertTrue(enrollOnStatus is ProfileParser.Outcome.Invalid)
        assertTrue((enrollOnStatus as ProfileParser.Outcome.Invalid).message.contains("Admin tab"))

        val joinOnStatus = ProfileParser.parse("hpk1.abcdef")
        assertTrue(joinOnStatus is ProfileParser.Outcome.Invalid)
        assertTrue((joinOnStatus as ProfileParser.Outcome.Invalid).message.contains("hopak join"))

        val wgOnAdmin = AdminBundleParser.parseBundle("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
        assertTrue(wgOnAdmin.isFailure)
        assertTrue(wgOnAdmin.exceptionOrNull()!!.message!!.contains("Status tab"))

        val joinOnAdmin = AdminBundleParser.parseBundle("hpk1.abcdef")
        assertTrue(joinOnAdmin.isFailure)
        assertTrue(joinOnAdmin.exceptionOrNull()!!.message!!.contains("hopak join"))

        assertEquals(AdminPermission.UPDATES, AdminPermission.fromWire("updates"))
    }

    @Test
    fun compactHpkadm2EnrollTokenParsesWithoutCaCertDerAndBuildsP521Csr() {
        val fp = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
        val json = """{"v":2,"hub_url":"https://100.80.7.1:8443","invite_id":"inv-0123456789abcdef","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","name":"pixel-admin","ca_fingerprint":"$fp"}"""
        val tok = "hpkadm2." + Base64.getUrlEncoder().withoutPadding().encodeToString(json.encodeToByteArray())
        assertTrue(AdminBundleParser.isEnrollToken(tok))
        val parsed = AdminBundleParser.parseEnrollToken(tok).getOrThrow()
        assertEquals(tok, parsed.first)
        assertEquals(2, parsed.second.v)
        assertEquals("inv-0123456789abcdef", parsed.second.inviteId)
        assertEquals(fp, parsed.second.caFingerprint)
        assertEquals("", parsed.second.caCertDerBase64)

        // Token missing both ca_fingerprint and ca_cert_der must be rejected.
        val unpinnedJson = """{"v":2,"hub_url":"https://100.80.7.1:8443","invite_id":"inv-1","secret":"abc"}"""
        val unpinnedTok = "hpkadm2." + Base64.getUrlEncoder().withoutPadding().encodeToString(unpinnedJson.encodeToByteArray())
        assertTrue(AdminBundleParser.parseEnrollToken(unpinnedTok).isFailure)

        // Verify local ECDSA P-521 CSR builder emits a valid PEM block.
        val kpg = java.security.KeyPairGenerator.getInstance("EC")
        kpg.initialize(java.security.spec.ECGenParameterSpec("secp521r1"))
        val kp = kpg.generateKeyPair()
        val csrPem = AdminBundleParser.buildP521CsrPem(
            kp.private as java.security.interfaces.ECPrivateKey,
            kp.public as java.security.interfaces.ECPublicKey,
            "hopak-admin:pixel-admin",
        )
        assertTrue(csrPem.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"))
        assertTrue(csrPem.trimEnd().endsWith("-----END CERTIFICATE REQUEST-----"))
    }

    @Test
    fun adminMeshSnapshotParsesNestedHopakWebStatusPayload() {
        val payload = """
            {
              "node": {"id": 1, "name": "home-hub", "app4": "100.80.7.1", "roles": ["coordinator", "gateway"]},
              "roster": {"serial": 9, "mesh4": "100.80.7.0/24"},
              "coordinator": {"connected": true, "state": "synced"},
              "peers": [
                {"name": "vps-edge", "app4": "100.80.7.2", "endpoint": "198.51.100.12:51821", "roles": ["relay"]}
              ],
              "spokes": [
                {"name": "pixel-phone", "app4": "100.80.7.20", "exit": true}
              ],
              "defense": {"mode": "enforcing", "active_bans": 3}
            }
        """.trimIndent()
        val snap = AdminMeshSnapshot.parseStatusJson(payload)
        assertEquals("home-hub", snap.hubName)
        assertEquals("100.80.7.1", snap.hubApp4)
        assertEquals(9L, snap.rosterSerial)
        assertTrue(snap.coordinatorConnected)
        assertEquals(1, snap.peers.size)
        assertEquals("vps-edge", snap.peers[0].name)
        assertEquals("100.80.7.2", snap.peers[0].app4)
        assertEquals(listOf("relay"), snap.peers[0].roles)
        assertEquals(1, snap.spokes.size)
        assertEquals("pixel-phone", snap.spokes[0].name)
        assertEquals("100.80.7.20", snap.spokes[0].app4)
        assertTrue(snap.spokes[0].exitEnabled)
        assertEquals("enforcing", snap.defenseMode)
        assertEquals(3, snap.activeBans)
    }
}
