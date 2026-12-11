package org.hopak.app

import org.hopak.app.model.AdminAuthorityCustodyView
import org.hopak.app.model.AdminBridge
import org.hopak.app.model.AdminDefenseSnapshot
import org.hopak.app.model.AdminHubConfigSnapshot
import org.hopak.app.model.AdminMeshGraph
import org.hopak.app.model.AdminPermission
import org.hopak.app.model.AdminPermissionPresets
import org.hopak.app.model.AdminSection
import org.hopak.app.model.NativeJson
import org.hopak.app.model.canManageRuntimeEdge
import org.hopak.app.model.canSignAuthority
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AdminCommonContractTest {
    @Test
    fun nineCanonicalSectionsMatchRbacMatrix() {
        assertEquals(9, AdminSection.entries.size)

        val viewer = AdminPermissionPresets.VIEWER
        assertTrue(AdminSection.OVERVIEW.isAccessible(viewer))
        assertTrue(AdminSection.GRAPH.isAccessible(viewer))
        assertTrue(AdminSection.HUB.isAccessible(viewer))
        assertTrue(AdminSection.DEVICES.isAccessible(viewer))
        assertTrue(AdminSection.MEMBERS.isAccessible(viewer))
        assertTrue(AdminSection.POLICY.isAccessible(viewer))
        assertTrue(AdminSection.DEFENSE.isAccessible(viewer))
        assertTrue(AdminSection.DIAGNOSTICS.isAccessible(viewer))
        assertFalse(AdminSection.ACCESS.isAccessible(viewer))
        assertFalse(viewer.canSignAuthority)
        assertFalse(viewer.canManageRuntimeEdge)

        val full = AdminPermissionPresets.FULL
        assertTrue(AdminSection.entries.all { it.isAccessible(full) && it.canMutate(full) })
        assertTrue(full.canSignAuthority)
        assertTrue(full.canManageRuntimeEdge)

        val defenseOnly = setOf(AdminPermission.DEFENSE)
        assertTrue(AdminSection.HUB.isAccessible(defenseOnly))
        assertTrue(AdminSection.DEFENSE.isAccessible(defenseOnly))
        assertFalse(AdminSection.DEVICES.isAccessible(defenseOnly))
        assertTrue(defenseOnly.canManageRuntimeEdge)
        assertFalse(defenseOnly.canSignAuthority)
    }

    @Test
    fun authorityCustodyViewDerivesTpmAndSoftwareModesIdenticallyToRust() {
        val pcrOnly = AdminAuthorityCustodyView.derive(
            custodyMode = "tpm_pcr_only",
            algorithm = "HybridP256MlDsa87",
            viaSignerd = true,
            requiresSecret = false,
        )
        assertEquals("TPM 2.0 · PCR-only", pcrOnly.custodyBadge)
        assertFalse(pcrOnly.requiresSecret)
        assertTrue(pcrOnly.isTpm)
        assertEquals(0, pcrOnly.minSecretLen)
        assertTrue(pcrOnly.custodySummary.contains("via hopak-signerd"))

        val tpmPin = AdminAuthorityCustodyView.derive(
            custodyMode = "tpm_pin",
            algorithm = "HybridP256MlDsa87",
            viaSignerd = true,
            requiresSecret = true,
        )
        assertTrue(tpmPin.requiresSecret)
        assertEquals(8, tpmPin.minSecretLen)
        assertTrue(tpmPin.isTpm)

        val sw = AdminAuthorityCustodyView.derive(
            custodyMode = "software_v2",
            algorithm = "HybridP256MlDsa87",
            viaSignerd = false,
            requiresSecret = true,
        )
        assertTrue(sw.requiresSecret)
        assertFalse(sw.isTpm)
        assertEquals(1, sw.minSecretLen)
    }

    @Test
    fun fingerprintMatchingPathValidationAndListDiffMatchHopakAdmin() {
        val expected = "ABCD EFGH IJKL MNOP QRST UVWX YZ"
        assertTrue(AdminBridge.matchesFingerprint(expected, expected))
        assertTrue(AdminBridge.matchesFingerprint("uvwx-yz", expected))
        assertTrue(AdminBridge.matchesFingerprint("UVWX YZ", expected))
        assertFalse(AdminBridge.matchesFingerprint("ABCD EFGH", expected))
        assertFalse(AdminBridge.matchesFingerprint("", expected))

        assertTrue(AdminBridge.isValidPathSegment("server-01.prod_eu"))
        assertFalse(AdminBridge.isValidPathSegment("../etc"))
        assertFalse(AdminBridge.isValidPathSegment("foo/bar"))
        assertFalse(AdminBridge.isValidPathSegment(".."))

        val diff = AdminBridge.computeDiff(
            previous = listOf("relay", "gateway"),
            next = listOf("gateway", "exit", "edge"),
        )
        assertEquals(listOf("exit", "edge"), diff.added)
        assertEquals(listOf("relay"), diff.removed)
    }

    @Test
    fun decodesUnifiedGraphHubConfigAndDefenseSnapshots() {
        val graphJson = """
            {
              "nodes": [
                {
                  "index": 0,
                  "kind": "hub",
                  "key": "hub:1",
                  "label": "home-hub",
                  "name": "home-hub",
                  "id": 1,
                  "layer": 0,
                  "parent": null,
                  "children": [1],
                  "state": "self",
                  "live": true,
                  "unseen_here": false,
                  "coordinator": true,
                  "devices": 1,
                  "hub": true,
                  "roles": ["coordinator", "gateway"],
                  "v4": "100.80.7.1",
                  "v6": "fd00::1",
                  "caption": {"text": "This hub", "tone": "ok"},
                  "fields": [{"label": "Roster", "value": "#12", "tone": "info", "mono": true}],
                  "summary": [{"text": "Coordinator", "tone": "ok"}],
                  "actions": [{"kind": "add_device", "label": "Add Device", "target": "home-hub", "required_permission": "devices", "destructive": false}]
                }
              ]
            }
        """.trimIndent()
        val graph = NativeJson.parser.decodeFromString<AdminMeshGraph>(graphJson)
        assertEquals(1, graph.nodes.size)
        assertEquals("home-hub", graph.nodes[0].label)
        assertEquals(AdminPermission.DEVICES, graph.nodes[0].actions[0].requiredPermission)

        val hubCfgJson = """
            {
              "initialised": true,
              "has_authority_key": true,
              "tpm_available": true,
              "authority_custody": "tpm_pcr_only",
              "hub_name": "home-hub",
              "mesh4": "100.80.7.0/24",
              "dns_suffix": "hopak.internal",
              "roster_serial": 12,
              "members": [],
              "tunnel": {"backend": "auto", "pq_kem": "hybrid"},
              "edge": {
                "active_exit": "hopak:vps-eu",
                "settings": {
                  "mode": "enabled",
                  "wan_if": "eth0",
                  "lan_if": "eth1",
                  "fail_mode": "closed",
                  "bypass_targets": ["192.0.2.15"]
                },
                "ext_exits": ["mullvad-us"],
                "feeds": {
                  "presets": [
                    {"id": "spamhaus-drop", "name": "Spamhaus DROP", "tier": "tier1", "enabled": true, "entries": 1420}
                  ]
                }
              }
            }
        """.trimIndent()
        val cfg = AdminHubConfigSnapshot.parse(hubCfgJson)
        assertTrue(cfg.initialised)
        assertEquals("enabled", cfg.edgeSettings.mode)
        assertEquals("hopak:vps-eu", cfg.activeExit)
        assertEquals(listOf("mullvad-us"), cfg.edgeSettings.extExits)
        assertEquals(listOf("192.0.2.15"), cfg.edgeSettings.bypassTargets)
        assertEquals(1, cfg.feedPresets.size)
        assertEquals(1420, cfg.feedPresets[0].entries)

        val def = AdminDefenseSnapshot.parse(
            statusJson = """{"mode":"enforce","active_bans":1,"total_drops":42,"flood_ports":[51820]}""",
            bansJson = """{"bans":[{"target":"198.51.100.9","scope":"ip","origin":"manual","remaining_s":3590}]}""",
        )
        assertEquals("enforce", def.mode)
        assertEquals(42, def.totalDrops)
        assertEquals(listOf(51820), def.floodPorts)
        assertEquals("198.51.100.9", def.bans[0].target)
    }
}
