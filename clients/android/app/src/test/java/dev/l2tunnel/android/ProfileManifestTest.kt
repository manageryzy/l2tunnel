package dev.l2tunnel.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ProfileManifestTest {
    private val validClient = """
        {
          "version": 1,
          "carrier": "udp",
          "cover": "quic-like",
          "udp_bind": "0.0.0.0:0",
          "udp_peer": "198.51.100.10:24461",
          "path_mtu": 1400,
          "tun_mtu": 1340,
          "noise_profile": "ik",
          "handshake_seconds": 10,
          "layer": "tun",
          "tune_repair": "off,1/8,1/4"
        }
    """.trimIndent()

    @Test
    fun parsesValidAndroidTunProfileWithCustomRoutes() {
        val vpn = """
            {
              "tun_address": "10.235.0.2",
              "tun_prefix": 30,
              "routes": ["0.0.0.0/0", "10.0.0.0/8"],
              "dns": ["1.1.1.1", "8.8.8.8"]
            }
        """.trimIndent()
        val parsed = AndroidVpnProfile.parse(File("/tmp/demo"), validClient, vpn)
        assertEquals("0.0.0.0:0", parsed.udpBind)
        assertEquals("198.51.100.10:24461", parsed.udpPeer)
        assertEquals(1340, parsed.tunMtu)
        assertEquals("10.235.0.2", parsed.tunAddress)
        assertEquals(30, parsed.tunPrefixLength)
        assertEquals(listOf("0.0.0.0" to 0, "10.0.0.0" to 8), parsed.routes)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), parsed.dnsServers)
        assertFalse(parsed.requiresRoot)
        assertTrue(parsed.usesVpnServiceTun)
    }

    @Test
    fun parsesRootTapL2ProfileWithDeviceMacAndPrivilegeBackend() {
        val tapClient = """
            {
              "version": 1,
              "carrier": "udp",
              "cover": "quic-like",
              "udp_bind": "0.0.0.0:0",
              "udp_peer": "198.51.100.10:24461",
              "path_mtu": 1500,
              "tun_mtu": 1500,
              "noise_profile": "ik",
              "handshake_seconds": 15,
              "layer": "tap",
              "tap_device": "l2t-tap1",
              "tap_mac": "02:aa:bb:cc:dd:ee"
            }
        """.trimIndent()
        val vpn = """{ "privilege_backend": "shizuku" }"""
        val parsed = AndroidVpnProfile.parse(File("/tmp/demo"), tapClient, vpn)
        assertTrue(parsed.isTapLayer)
        assertFalse(parsed.isVxlanL2)
        assertTrue(parsed.requiresRoot)
        assertFalse(parsed.usesVpnServiceTun)
        assertEquals("l2t-tap1", parsed.tapDevice)
        assertEquals("02:aa:bb:cc:dd:ee", parsed.tapMac)
        assertEquals(PrivilegeBackend.SHIZUKU, parsed.privilegeBackend)

        // Round-trip through toClientJson + toAndroidVpnJson
        val reparsed = AndroidVpnProfile.parse(File("/tmp/demo"), parsed.toClientJson(), parsed.toAndroidVpnJson())
        assertEquals(parsed, reparsed)
    }

    @Test
    fun parsesDriverlessVxlanL2ProfileWithoutRootRequirement() {
        val vxlanClient = """
            {
              "version": 1,
              "carrier": "udp",
              "cover": "quic-like",
              "udp_bind": "0.0.0.0:0",
              "udp_peer": "198.51.100.10:24461",
              "path_mtu": 1500,
              "tun_mtu": 1500,
              "noise_profile": "ik",
              "handshake_seconds": 15,
              "layer": "tap",
              "vxlan_bind": "0.0.0.0:4789",
              "vxlan_peer": "127.0.0.1:4790",
              "vxlan_vni": 100
            }
        """.trimIndent()
        val parsed = AndroidVpnProfile.parse(File("/tmp/demo"), vxlanClient)
        assertTrue(parsed.isTapLayer)
        assertTrue(parsed.isVxlanL2)
        assertFalse(parsed.requiresRoot)
        assertFalse(parsed.usesVpnServiceTun)
        assertEquals(100, parsed.vxlanVni)
    }

    @Test
    fun parsesFakeTcpRawPacketProfileRequiringRoot() {
        val rawClient = """
            {
              "version": 1,
              "carrier": "raw-packet",
              "cover": "tls-like",
              "raw_suite": "aead",
              "sni": "www.google.com",
              "server_name": "l2tunnel.internal",
              "udp_bind": "0.0.0.0:0",
              "udp_peer": "198.51.100.10:443",
              "path_mtu": 1500,
              "tun_mtu": 1500,
              "noise_profile": "ik",
              "handshake_seconds": 15,
              "layer": "tun"
            }
        """.trimIndent()
        val vpn = """{ "privilege_backend": "su" }"""
        val parsed = AndroidVpnProfile.parse(File("/tmp/demo"), rawClient, vpn)
        assertTrue(parsed.isRawPacketCarrier)
        assertTrue(parsed.requiresRoot)
        assertTrue(parsed.usesVpnServiceTun)
        assertEquals("www.google.com", parsed.rawSni)
        assertEquals(PrivilegeBackend.SU, parsed.privilegeBackend)
    }

    @Test
    fun tlsSettingsRoundTripAndRejectMalformedHexOrNames() {
        val dir = File("/tmp/demo")
        val common = AndroidVpnProfile.parse(dir, validClient).copy(
            carrier = "raw-packet",
            rawSni = "cover.example",
            rawServerName = "tls.example",
            rawServerPinSha256 = "AB".repeat(32),
        )
        val parsed = AndroidVpnProfile.parse(dir, common.toClientJson())
        assertEquals("ab".repeat(32), parsed.rawServerPinSha256)
        assertEquals("tls.example", parsed.rawServerName)
        val malformed = "z".repeat(64)
        assertTrue(runCatching {
            AndroidVpnProfile.parse(dir, common.copy(rawServerPinSha256 = malformed).toClientJson())
        }.isFailure)
        for (carrier in listOf("tcp", "quic", "https", "raw-packet")) {
            val hub = common.copy(
                isHub = true,
                cover = carrier,
                hubServerPubHex = "ac".repeat(32),
                hubSni = "front.example",
                hubServerName = "hub.example",
                hubServerPinSha256 = "CD".repeat(32),
            )
            val saved = AndroidVpnProfile.parseHub(dir, hub.toHubJson())
            assertEquals("cd".repeat(32), saved.hubServerPinSha256)
            assertEquals("hub.example", saved.hubServerName)
            assertEquals("front.example", saved.hubSni)
            for (bad in listOf(
                hub.copy(hubServerPubHex = malformed),
                hub.copy(hubServerPinSha256 = malformed),
                hub.copy(hubSni = "wrong host"),
                hub.copy(hubServerName = "x".repeat(254)),
            )) {
                assertTrue(runCatching { AndroidVpnProfile.parseHub(dir, bad.toHubJson()) }.isFailure)
            }
        }
    }

    @Test(expected = UnsupportedLayerException::class)
    fun refusesInvalidLayerExplicitly() {
        val badClient = validClient.replace("\"layer\": \"tun\"", "\"layer\": \"l4\"")
        AndroidVpnProfile.parse(File("/tmp/demo"), badClient)
    }

    @Test(expected = UnsupportedLayerException::class)
    fun refusesVxlanAttachmentOnTunLayer() {
        val vxlanOnTun = validClient.replace(
            "\"layer\": \"tun\"",
            "\"layer\": \"tun\", \"vxlan_bind\": \"0.0.0.0:4789\", \"vxlan_peer\": \"127.0.0.1:4790\", \"vxlan_vni\": 100",
        )
        AndroidVpnProfile.parse(File("/tmp/demo"), vxlanOnTun)
    }
}
