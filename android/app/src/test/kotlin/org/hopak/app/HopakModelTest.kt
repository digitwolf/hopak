package org.hopak.app

import org.hopak.app.model.AdminApiException
import org.hopak.app.model.AdminBundleParser
import org.hopak.app.model.AdminMeshSnapshot
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.EndpointInput
import org.hopak.app.model.IpText
import org.hopak.app.model.NativeJson
import org.hopak.app.model.ProfileParser
import org.hopak.app.model.SpokeProfile
import org.hopak.app.model.TunnelSettings
import javax.net.ssl.SSLHandshakeException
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

    @Test
    fun profileParserHandlesLanEndpointCommentAndCandidateFallback() {
        val withLan = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 100.80.7.20/32
            MTU = 1380

            [Peer]
            PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
            # Hopak-LanEndpoint: 192.0.2.10:51822
            Endpoint = 203.0.113.10:51820
            AllowedIPs = 100.80.7.0/24
        """.trimIndent()
        val parsed = ProfileParser.parse(withLan)
        assertTrue("expected valid profile with LAN endpoint, got $parsed", parsed is ProfileParser.Outcome.Valid)
        val profile = (parsed as ProfileParser.Outcome.Valid).profile
        assertEquals("192.0.2.10", profile.lanEndpointHost)
        assertEquals(51822, profile.lanEndpointPort)
        assertEquals("192.0.2.10:51822", profile.lanEndpoint)

        val onHomeWifi = profile.candidateEndpoints(
            override = null,
            preferLan = true,
            localSubnets = listOf("192.0.2.25" to 24),
        )
        assertEquals(listOf("192.0.2.10", "203.0.113.10"), onHomeWifi.map { it.host })
        assertEquals(listOf(51822, 51820), onHomeWifi.map { it.port })

        // Foreign Wi-Fi subnet does NOT match 192.0.2.10 -> skips IP-literal LAN endpoint and uses WAN directly.
        val onForeignWifi = profile.candidateEndpoints(
            override = null,
            preferLan = true,
            localSubnets = listOf("198.51.100.44" to 24),
        )
        assertEquals(listOf("203.0.113.10"), onForeignWifi.map { it.host })

        // Cellular skips LAN endpoint and dials WAN directly.
        val onCellular = profile.candidateEndpoints(
            override = null,
            preferLan = false,
            localSubnets = listOf("192.0.2.25" to 24),
        )
        assertEquals(listOf("203.0.113.10"), onCellular.map { it.host })

        val withOverride = profile.candidateEndpoints(
            override = "198.51.100.9:51823",
            preferLan = true,
            localSubnets = listOf("192.0.2.25" to 24),
        )
        assertEquals(1, withOverride.size)
        assertEquals("198.51.100.9", withOverride[0].host)
        assertEquals(51823, withOverride[0].port)

        // Same-subnet IPv4 & IPv6 checks (including non-byte-aligned prefixes and rejecting /0).
        assertTrue(SpokeProfile.isIpOnLocalSubnets("192.0.2.10", listOf("192.0.2.25" to 24)))
        assertFalse(SpokeProfile.isIpOnLocalSubnets("192.0.2.10", listOf("198.51.100.25" to 24)))
        assertFalse(SpokeProfile.isIpOnLocalSubnets("192.0.2.10", listOf("0.0.0.0" to 0)))
        assertTrue(SpokeProfile.isIpOnLocalSubnets("2001:db8:1::10", listOf("2001:db8:1::99%wlan0" to 64)))
        assertFalse(SpokeProfile.isIpOnLocalSubnets("2001:db8:2::10", listOf("2001:db8:1::99" to 64)))

        // QUIC port substitution on LAN endpoint:
        // - Distinct custom LAN port (51822 != profile 51820) is preserved under Quinn.
        val quinnSettings = TunnelSettings(backend = TunnelSettings.BACKEND_QUINN, quicPort = 51823)
        assertEquals(51822, profile.effectivePortFor(onHomeWifi[0], quinnSettings))
        assertEquals(51823, profile.effectivePortFor(onHomeWifi[1], quinnSettings))

        // - LAN port equal to profile WireGuard port (51820 == 51820) substitutes quicPort (51823) under Quinn.
        val samePortLan = (ProfileParser.parse(withLan.replace("192.0.2.10:51822", "192.0.2.10:51820")) as ProfileParser.Outcome.Valid).profile
        val samePortCandidates = samePortLan.candidateEndpoints(
            override = null,
            preferLan = true,
            localSubnets = listOf("192.0.2.25" to 24),
        )
        assertEquals(51823, samePortLan.effectivePortFor(samePortCandidates[0], quinnSettings))
        // Under WireGuard fallback, original LAN port 51820 stays 51820.
        val wgSettings = TunnelSettings(backend = TunnelSettings.BACKEND_WIREGUARD, quicPort = 51823)
        assertEquals(51820, samePortLan.effectivePortFor(samePortCandidates[0], wgSettings))

        // Also accepts `=` syntax and IPv6 literals.
        val withEqV6 = withLan.replace(
            "# Hopak-LanEndpoint: 192.0.2.10:51822",
            "# Hopak-LanEndpoint = [2001:db8::10]:51823",
        )
        val parsedV6 = ProfileParser.parse(withEqV6)
        assertTrue(parsedV6 is ProfileParser.Outcome.Valid)
        assertEquals("[2001:db8::10]:51823", (parsedV6 as ProfileParser.Outcome.Valid).profile.lanEndpoint)

        // Malformed Hopak-LanEndpoint directive is rejected cleanly.
        val badLan = withLan.replace("# Hopak-LanEndpoint: 192.0.2.10:51822", "# Hopak-LanEndpoint: not-an-endpoint")
        assertTrue(ProfileParser.parse(badLan) is ProfileParser.Outcome.Invalid)
    }

    @Test
    fun engineStatusSpvFieldsTunnelSettingsToggleAnd401RotationMessage() {
        val statusJson = """
            {
              "state": "running",
              "handshake_age_s": null,
              "rx_bytes": 0,
              "tx_bytes": 0,
              "backend": "quinn",
              "cert_mode": "owner-ca",
              "spv_require_hardware_rot": true,
              "peer_rot": "tpm2",
              "peer_os": "linux:6.12.4",
              "peer_attestation": "measured-boot",
              "peer_epoch": 3,
              "peer_roles": ["hub", "gateway"],
              "peer_carrier": "tcp",
              "last_posture_rejection": {
                "violation": "peer lacks a hardware Root of Trust (reported: software)",
                "peer_rot": "software",
                "peer_os": "linux:6.12.0",
                "at_unix": 1767225600
              }
            }
        """.trimIndent()
        val parsed = NativeJson.parseEngineStatus(statusJson)
        assertNotNull(parsed)
        assertTrue(parsed!!.spvRequireHardwareRot)
        assertEquals("tpm2", parsed.peerRot)
        assertEquals("linux:6.12.4", parsed.peerOs)
        assertEquals("measured-boot", parsed.peerAttestation)
        assertEquals(3L, parsed.peerEpoch)
        assertEquals(listOf("hub", "gateway"), parsed.peerRoles)
        assertEquals("tcp", parsed.peerCarrier)
        assertNotNull(parsed.lastPostureRejection)
        assertEquals("software", parsed.lastPostureRejection!!.peerRot)
        assertEquals("linux:6.12.0", parsed.lastPostureRejection!!.peerOs)
        assertTrue(parsed.lastPostureRejection!!.violation.contains("hardware Root of Trust"))

        val strictOptsBytes = TunnelSettings(spvRequireHardwareRot = true).toWipableOptionsBytes(null)
        val strictObj = NativeJson.parser.parseToJsonElement(strictOptsBytes.decodeToString()).jsonObject
        assertEquals("true", strictObj["spv_require_hardware_rot"]?.jsonPrimitive?.content)

        val err401 = AdminApiException(statusCode = 401, detail = "certificate superseded")
        assertTrue(err401.isCertificateRotationRequired)
        assertTrue(
            "unexpected 401 message: ${err401.message}",
            err401.message?.contains("Certificate rotated or revoked") == true,
        )
        assertTrue(
            "unexpected 401 message: ${err401.message}",
            err401.message?.contains("replacement QR code in Web Admin") == true,
        )

        val tlsRevoked = AdminApiException.fromTlsHandshakeFailure(
            SSLHandshakeException("javax.net.ssl.SSLHandshakeException: alert certificate_revoked"),
        )
        assertEquals(401, tlsRevoked.statusCode)
        assertTrue(tlsRevoked.isCertificateRotationRequired)
        assertTrue(
            "unexpected TLS revocation message: ${tlsRevoked.message}",
            tlsRevoked.message?.contains("Certificate rotated or revoked") == true,
        )
        assertTrue(
            "unexpected TLS revocation message: ${tlsRevoked.message}",
            tlsRevoked.message?.contains("replacement QR code in Web Admin") == true,
        )
    }
}
