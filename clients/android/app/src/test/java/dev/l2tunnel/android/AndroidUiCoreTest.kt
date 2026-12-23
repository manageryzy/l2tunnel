package dev.l2tunnel.android

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class AndroidUiCoreTest {
    @Test
    fun hubDnsStaysInProfileThroughEditsAndExport() {
        val root = Files.createTempDirectory("hub-ddns-test").toFile()
        try {
            val secrets = KeystoreSecretStore(InMemoryAesKeyProvider())
            val store = ProfileStore(root, secretStore = secrets)
            val link = HubShareUri(
                name = "Android-Home", layer = "tun", carrier = "quic", remote = "home.example.test:1195",
                noise = "ik", serverPub = ByteArray(32) { 0x11 }, caDer = byteArrayOf(48, 4, 2, 1),
                serverName = "original.example", serverPin = ByteArray(32) { 0x44 },
                secrets = HubShareSecrets(noisePrivate = ByteArray(32) { 0x22 }, memberPk8 = ByteArray(48) { 0x33 }),
            )
            val encoded = link.encode()
            assertTrue(encoded.contains("remote=home.example.test%3A1195"))
            val original = store.importShareUri(encoded)
            assertEquals(link.remote, checkNotNull(original.profile).udpPeer)
            val updated = store.saveEditedProfile(original.id, checkNotNull(original.profile).copy(udpPeer = "new.example.test:1195"))
            val exported = HubShareUri.decode(store.exportShareUri(updated.id, includeSecrets = true))
            assertEquals("new.example.test:1195", exported.remote)
            assertEquals(link.serverName, exported.serverName)
            assertArrayEquals(link.serverPin, exported.serverPin)
            assertArrayEquals(link.caDer, exported.caDer)
            assertArrayEquals(link.secrets.noisePrivate, exported.secrets.noisePrivate)
            assertArrayEquals(link.secrets.memberPk8, exported.secrets.memberPk8)
            val stage = File(root, "stage")
            secrets.materializeRuntimeDirectory(updated.directory, stage)
            assertTrue(File(stage, "hub.json").readText().contains("new.example.test:1195"))
            assertEquals(null, hubDnsHost("192.0.2.1:1195"))
            assertEquals(null, hubDnsHost("[2001:db8::1]:1195"))
            listOf("-bad.test:1195", "a..b:1195", "host:0", "user@host:1195", "host:65536", "256.1.1.1:80").forEach {
                assertTrue(runCatching { hubDnsHost(it) }.isFailure)
            }
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun invalidHubTransportFieldsAreNotSilentlyReplaced() {
        val link = "l2tunnel://v1/hub-connect?layer=tap&carrier=quic-like&remote=1.2.3.4%3A4433&server_pub=" +
            "11".repeat(32)
        HubShareUri.decode(link)
        val invalid = checkNotNull(javaClass.getResourceAsStream("/hub-invalid-options.txt"))
            .bufferedReader().use { it.readLines() }
        assertEquals(13, invalid.size)
        val accepted = invalid.filter { runCatching { HubShareUri.decode("$link&$it") }.isSuccess }.toMutableList()
        for (field in listOf("socks_bind", "tls_fragment_hello", "quic_prefer_low_sport", "quic_datagram")) {
            val obj = org.json.JSONObject().put(field, if (field == "socks_bind") "127.0.0.1:1080" else "maybe")
            if (runCatching { HubTransportOptions.fromManifest(obj) }.isSuccess) accepted.add(field)
        }
        assertTrue("Unexpectedly accepted $accepted", accepted.isEmpty())
    }

    private class InMemoryAesKeyProvider : SecretKeyProvider {
        private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun getOrCreateMasterKey(): SecretKey = key
    }

    private fun validClientJson(extra: String = ""): String =
        """
        {
          "version": 1,
          "carrier": "udp",
          "cover": "quic-like",
          "udp_bind": "0.0.0.0:0",
          "udp_peer": "192.168.210.108:24461",
          "path_mtu": 1500,
          "tun_mtu": 1500,
          "noise_profile": "ik",
          "handshake_seconds": 30,
          "layer": "tun"$extra
        }
        """.trimIndent()

    private fun buildZip(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, data) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(data)
                zos.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test
    fun keystoreEnvelopeEncryptsDecryptsRejectsTamperingAndScrubsEphemeralStaging() {
        val store = KeystoreSecretStore(InMemoryAesKeyProvider())
        val aad = KeystoreSecretStore.associatedDataFor("work", "noise-private.key")
        val secret = ByteArray(32) { (it * 7 + 3).toByte() }
        val sealed = store.encrypt(secret, aad)
        assertFalse(sealed.contentEquals(secret))
        assertArrayEquals(secret, store.decrypt(sealed, aad))

        // Flip a ciphertext byte -> AEAD authentication must fail.
        val tampered = sealed.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
        try {
            store.decrypt(tampered, aad)
            fail("Tampered GCM blob must throw")
        } catch (_: Exception) {
        }

        // Wrong AAD (cross-profile swap) -> AEAD must fail.
        try {
            store.decrypt(sealed, KeystoreSecretStore.associatedDataFor("other", "noise-private.key"))
            fail("Mismatched profile AAD must throw")
        } catch (_: Exception) {
        }

        // Full profile materialization + scrub check
        val tmpRoot = Files.createTempDirectory("l2t-ks-test-").toFile()
        try {
            val profDir = File(tmpRoot, "work").apply { mkdirs() }
            File(profDir, "client.json").writeText(validClientJson())
            File(profDir, "common.json").writeText("{}")
            File(profDir, "noise-peer.pub").writeBytes(ByteArray(32) { 1 })
            store.writeEncryptedSecret(profDir, "noise-private.key", secret)
            store.writeEncryptedSecret(profDir, "member.pk8", ByteArray(48) { 2 })
            store.writeEncryptedSecret(profDir, "admission.key", ByteArray(32) { 3 })
            assertTrue(store.isKeystoreSealed(profDir))
            assertFalse(File(profDir, "noise-private.key").exists())

            val runtimeDir = File(tmpRoot, "runtime/run-1")
            store.materializeRuntimeDirectory(profDir, runtimeDir)
            assertArrayEquals(secret, File(runtimeDir, "noise-private.key").readBytes())

            KeystoreSecretStore.scrubDirectory(runtimeDir)
            assertFalse(runtimeDir.exists())
        } finally {
            tmpRoot.deleteRecursively()
        }
    }

    @Test
    fun zipImporterSealsSecretsRejectsTraversalAndRefusesTapVxlan() {
        val tmpRoot = Files.createTempDirectory("l2t-zip-test-").toFile()
        try {
            val secretStore = KeystoreSecretStore(InMemoryAesKeyProvider())
            val profileStore = ProfileStore(File(tmpRoot, "profiles"), secretStore = secretStore)

            val goodZip = buildZip(
                mapOf(
                    "bundle/client.json" to validClientJson().toByteArray(),
                    "bundle/common.json" to "{}".toByteArray(),
                    "bundle/noise-peer.pub" to ByteArray(32) { 5 },
                    "bundle/noise-private.key" to ByteArray(32) { 6 },
                    "bundle/member.pk8" to ByteArray(48) { 7 },
                    "bundle/admission.key" to ByteArray(32) { 8 },
                ),
            )
            val imported = profileStore.importZipBundle("Office VPN", ByteArrayInputStream(goodZip))
            assertEquals("office-vpn", imported.id)
            assertTrue(imported.isValid)
            assertTrue(imported.keystoreSealed)
            assertFalse(File(imported.directory, "noise-private.key").exists())
            assertTrue(File(imported.directory, "noise-private.key.enc").isFile)

            // Reject path traversal
            val evilZip = buildZip(
                mapOf("../escape.txt" to "bad".toByteArray()),
            )
            try {
                ProfileZipImporter.readValidatedBundle(ByteArrayInputStream(evilZip))
                fail("Path traversal archive must be rejected")
            } catch (_: IOException) {
            }

            // Explicitly refuse invalid layer ("l4") archive while accepting L2 TAP archive
            val badLayerZip = buildZip(
                mapOf(
                    "client.json" to validClientJson().replace("\"tun\"", "\"l4\"").toByteArray(),
                    "common.json" to "{}".toByteArray(),
                    "noise-peer.pub" to ByteArray(32) { 1 },
                    "noise-private.key" to ByteArray(32) { 2 },
                    "member.pk8" to ByteArray(48) { 3 },
                    "admission.key" to ByteArray(32) { 4 },
                ),
            )
            try {
                ProfileZipImporter.readValidatedBundle(ByteArrayInputStream(badLayerZip))
                fail("Invalid layer archive must throw UnsupportedLayerException")
            } catch (_: UnsupportedLayerException) {
            }
            val tapZip = buildZip(
                mapOf(
                    "client.json" to validClientJson().replace("\"tun\"", "\"tap\"").toByteArray(),
                    "common.json" to "{}".toByteArray(),
                    "noise-peer.pub" to ByteArray(32) { 1 },
                    "noise-private.key" to ByteArray(32) { 2 },
                    "member.pk8" to ByteArray(48) { 3 },
                    "admission.key" to ByteArray(32) { 4 },
                ),
            )
            val tapBundle = ProfileZipImporter.readValidatedBundle(ByteArrayInputStream(tapZip))
            assertTrue(tapBundle.containsKey("client.json"))
        } finally {
            tmpRoot.deleteRecursively()
        }
    }

    @Test
    fun staleCommonSavePreservesUnreadableHubAndItsInterfaceSettings() {
        val root = Files.createTempDirectory("l2t-hub-recover-").toFile()
        try {
            val store = ProfileStore(root, secretStore = KeystoreSecretStore(InMemoryAesKeyProvider()))
            val dir = store.profileDir("broken").also { it.mkdirs() }
            val hub = File(dir, "hub.json").also { it.writeText("{") }
            val vpn = File(dir, "android_vpn.json").also { it.writeText("{}") }
            val summary = store.summarize(dir)
            assertEquals(null, summary.editableProfile)
            assertTrue("hub.json" in summary.presentFiles)
            val common = AndroidVpnProfile.parse(dir, validClientJson())
            val result = runCatching { store.saveEditedProfile(summary.id, common) }
            assertTrue(result.exceptionOrNull() is IllegalArgumentException)
            assertFalse(File(dir, "client.json").exists())
            assertEquals("{", hub.readText())
            assertEquals("{}", vpn.readText())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun editedHubKeyAndTlsFilesSurviveDuplication() {
        val root = Files.createTempDirectory("l2t-hub-copy-").toFile()
        try {
            val secrets = KeystoreSecretStore(InMemoryAesKeyProvider())
            val store = ProfileStore(root, secretStore = secrets)
            val uri = HubShareUri(
                name = "original",
                layer = "tun",
                carrier = "https",
                remote = "198.51.100.20:443",
                noise = "ik",
                serverPub = ByteArray(32) { 0x11 },
                caDer = byteArrayOf(48, 4, 2, 1),
                secrets = HubShareSecrets(
                    noisePrivate = ByteArray(32) { 0x22 },
                    memberPk8 = ByteArray(48) { 0x33 },
                ),
            )
            val original = store.importShareUri(uri.encode())
            val newKey = ByteArray(32) { 0x44 }
            val updated = checkNotNull(original.profile).copy(
                hubServerPubHex = ShareProfileUri.hexEncode(newKey),
                hubServerPinSha256 = "ab".repeat(32),
                hubSni = "front.example",
                hubServerName = "tls.example",
            )
            val saved = store.saveEditedProfile(original.id, updated)
            val fingerprint = KeystoreSecretStore.sha256ShortHex(newKey)
            assertEquals(fingerprint, saved.peerKeyFingerprint)
            val peerFile = File(saved.directory, "noise-peer.pub")
            assertArrayEquals(newKey, peerFile.readBytes())
            peerFile.writeBytes(uri.serverPub)
            assertEquals(fingerprint, store.summarize(saved.directory).peerKeyFingerprint)
            peerFile.writeBytes(newKey)
            for (name in listOf("noise-client.pub", "member.pub")) {
                File(saved.directory, name).writeBytes(ByteArray(32) { 0x55 })
            }
            val copy = store.duplicateProfile(original.id, "copy")
            assertTrue(copy.isValid && copy.keystoreSealed)
            assertEquals(fingerprint, copy.peerKeyFingerprint)
            assertEquals("55".repeat(32), copy.clientNoisePubHex)
            assertEquals("55".repeat(32), copy.clientMemberPubHex)
            val exported = HubShareUri.decode(store.exportShareUri(copy.id))
            assertArrayEquals(uri.caDer, exported.caDer)
            assertArrayEquals(newKey, exported.serverPub)
            assertEquals(updated.hubServerName, exported.serverName)
            assertEquals(updated.hubSni, exported.sni)
            assertArrayEquals(ByteArray(32) { 0xab.toByte() }, exported.serverPin)
            assertArrayEquals(ByteArray(32) { 0x22 }, secrets.readSecret(copy.directory, "noise-private.key"))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun splitTunnelAlwaysPreventsSelfLoop() {
        val selfPkg = "dev.l2tunnel.android"
        val base = AndroidVpnProfile.parse(
            File("p"),
            validClientJson(),
            """
            {
              "tun_address": "10.236.0.2",
              "tun_prefix": 30,
              "routes": ["0.0.0.0/0"],
              "dns": [],
              "split_tunnel_mode": "include",
              "split_tunnel_apps": ["com.android.chromium", "dev.l2tunnel.android"]
            }
            """.trimIndent(),
        )
        val (allowed, disallowed) = base.resolveSplitTunnelPackages(selfPkg)
        assertEquals(listOf("com.android.chromium"), allowed)
        assertTrue(disallowed.isEmpty())

        val exclude = base.copy(splitTunnelMode = SplitTunnelMode.EXCLUDE)
        val (exAllowed, exDisallowed) = exclude.resolveSplitTunnelPackages(selfPkg)
        assertTrue(exAllowed.isEmpty())
        assertTrue(selfPkg in exDisallowed)
        assertTrue("com.android.chromium" in exDisallowed)
    }

    @Test
    fun diagnosticsRedactsEndpointsAndNeverLeaksSecrets() {
        val report = DiagnosticsExporter.buildReportJson(
            appVersion = "0.3.0",
            state = VpnUiState(
                running = true,
                phase = "connected",
                headline = "Connected",
                peer = "192.168.210.108:24461",
                cover = "quic-like",
                events = listOf(UiEventEntry(1000L, "service", "connected to 192.168.210.108:24461")),
            ),
            activeProfile = null,
            redactEndpoints = true,
        )
        assertFalse(report.contains("192.168.210.108"))
        assertTrue(report.contains("<redacted-ip>"))
        val parsed = JSONObject(report)
        assertEquals("l2tunnel-android-diagnostics-v1", parsed.getString("schema"))
        assertFalse(parsed.getJSONObject("capabilities").getBoolean("tap_supported"))
    }

    @Test
    fun diagnosticsRedactsIpv6WithoutHidingTimesAndReflectsRootAvailability() {
        val sample = "11:22:33 [2001:db8::12]:443 fe80::1%tun0 ::ffff:192.0.2.2 ::1"
        assertEquals(
            "11:22:33 <redacted-ip> <redacted-ip> <redacted-ip> <redacted-ip>",
            DiagnosticsExporter.redactAddresses(sample),
        )
        val state = VpnUiState(peer = "[2001:db8::12]:443", effectiveLayer = "TAP L2")
        val report = JSONObject(DiagnosticsExporter.buildReportJson("test", state, null, rootAvailable = true))
        assertTrue(report.getJSONObject("capabilities").getBoolean("tap_supported"))
        assertTrue(report.getJSONObject("capabilities").getBoolean("vxlan_supported"))
        assertEquals("<redacted-ip>", report.getJSONObject("session").getString("peer"))
        assertEquals("TAP L2", report.getJSONObject("session").getString("effective_layer"))
        val raw = JSONObject(DiagnosticsExporter.buildReportJson("test", state, null, redactEndpoints = false))
        assertEquals(state.peer, raw.getJSONObject("session").getString("peer"))
        assertFalse(raw.getJSONObject("capabilities").getBoolean("tap_supported"))
    }

    @Test
    fun localApiV5ParsesTuningTunnelTestMetersAndEvents() {
        val tuningReply = JSONObject(
            """
            {
              "version": 5, "ok": true, "code": "ok",
              "tuning": {
                "live": true,
                "current": {"repair": "1/4", "device_mtu": 1500, "path_mtu": 1500},
                "repair": ["off", "1/8", "1/4"],
                "device_mtu": [1400, 1500],
                "path_mtu": [1500],
                "entries": [
                  {"repair": "off", "device_mtu": 1500, "path_mtu": 1500},
                  {"repair": "1/4", "device_mtu": 1500, "path_mtu": 1500}
                ]
              }
            }
            """.trimIndent(),
        )
        val tuning = LocalApiV5Codec.parseTuning(tuningReply)
        assertNotNull(tuning)
        assertEquals("1/4", tuning?.current?.repair)
        assertEquals(listOf("off", "1/4"), tuning?.entries?.map { it.repair })

        val testReply = JSONObject(
            """
            {
              "version": 5, "ok": true, "code": "ok",
              "test": {
                "test": {
                  "id": 3, "kind": "ping", "state": "completed",
                  "elapsed_ms": 620, "bytes": 0, "bits_per_second": 0, "samples": [],
                  "ping": {"sent": 5, "received": 5, "min_us": 4200, "avg_us": 4900, "max_us": 5600, "rtts_us": [4200, 4900, 5600, 4800, 5000]}
                }
              }
            }
            """.trimIndent(),
        )
        val test = LocalApiV5Codec.parseTunnelTest(testReply)
        assertNotNull(test)
        assertEquals(5, test?.ping?.received)
        assertEquals(4900L, test?.ping?.avgUs)

        val metersReply = JSONObject(
            """
            {
              "version": 5, "ok": true, "code": "ok",
              "meters": {
                "side": "local", "generation": 1, "sampled_ms": 500,
                "entries": [{"path": "wire.tx.packets", "value": 42}]
              }
            }
            """.trimIndent(),
        )
        val meters = LocalApiV5Codec.parseMeters(metersReply)
        assertEquals(1, meters.size)
        assertEquals("wire.tx.packets", meters[0].path)
        assertEquals(42L, meters[0].value)

        val eventsReply = JSONObject(
            """
            {
              "version": 5, "ok": true, "code": "ok",
              "events": {
                "next": 9, "gap": false,
                "events": [{"sequence": 8, "event": {"type": "lifecycle", "phase": "connected"}}]
              }
            }
            """.trimIndent(),
        )
        val ev = LocalApiV5Codec.parseEvents(eventsReply)
        assertEquals(9L, ev?.first)
        assertEquals("#8 phase=connected", ev?.second?.first())
    }

    @Test
    fun shareUriMatchesRustCanonicalVectorAndImportsIntoKeystore() {
        val canonical =
            "l2tunnel://v1/connect?name=office&peer=192.168.210.108%3A24461&cover=quic-like&noise=ik" +
                "&peer_pub=1111111111111111111111111111111111111111111111111111111111111111" +
                "&tun=10.236.0.2%2F30&routes=0.0.0.0%2F0&dns=1.1.1.1&tune_repair=off%2C1%2F8%2C1%2F4"
        val decoded = ShareProfileUri.decode(canonical)
        assertEquals("office", decoded.name)
        assertEquals("192.168.210.108:24461", decoded.peer)
        assertEquals("quic-like", decoded.cover)
        assertEquals(canonical, decoded.encode())

        // Root L2 TAP + Fake TCP (raw-packet) share URI round-trips cleanly; invalid layers throw
        val tapRawUri = ShareProfileUri.decode(
            "l2tunnel://v1/connect?name=root-tap&layer=tap&carrier=raw-packet&peer=192.168.1.1%3A443&cover=tls-like&sni=www.google.com",
        )
        assertEquals("tap", tapRawUri.layer)
        assertEquals("raw-packet", tapRawUri.carrier)
        val reencodedTapRaw = tapRawUri.encode()
        assertTrue(reencodedTapRaw.contains("layer=tap"))
        assertTrue(reencodedTapRaw.contains("carrier=raw-packet"))
        try {
            ShareProfileUri.decode("l2tunnel://v1/connect?peer=192.168.1.1%3A24461&layer=l4")
            fail("Invalid layer share URI must throw UnsupportedLayerException")
        } catch (_: UnsupportedLayerException) {
        }

        // Full provisioning URI imports directly into Keystore-sealed files with zero plaintext left on disk
        val tmpRoot = Files.createTempDirectory("l2t-uri-test-").toFile()
        try {
            val secretStore = KeystoreSecretStore(InMemoryAesKeyProvider())
            val profileStore = ProfileStore(File(tmpRoot, "profiles"), secretStore = secretStore)
            val fullUri = decoded.copy(
                secrets = ShareSecrets(
                    admission = ByteArray(32) { 0x22 },
                    noisePrivate = ByteArray(32) { 0x33 },
                    memberPk8 = ByteArray(48) { 0x44 },
                ),
            ).encode()
            val imported = profileStore.importShareUri(
                uriText = fullUri,
                defaultCommonPlanBytes = "{}".toByteArray(),
            )
            assertEquals("office", imported.id)
            assertTrue(imported.isValid)
            assertTrue(imported.keystoreSealed)
            assertFalse(File(imported.directory, "noise-private.key").exists())
            assertTrue(File(imported.directory, "noise-private.key.enc").isFile)

            // Default export omits secrets; opt-in export round-trips
            val publicExport = profileStore.exportShareUri("office", includeSecrets = false)
            assertFalse(publicExport.contains("&adm="))
            assertFalse(publicExport.contains("&key="))
            assertFalse(publicExport.contains("&member="))
            val fullExport = profileStore.exportShareUri("office", includeSecrets = true)
            assertTrue(fullExport.contains("&adm=2222"))
            assertTrue(fullExport.contains("&key=3333"))
            assertTrue(fullExport.contains("&member="))

            // Importing a Full Provisioning URI over a profile with stale local pubkeys removes them
            File(imported.directory, "noise-client.pub").writeBytes(ByteArray(32) { 0x55 })
            File(imported.directory, "member.pub").writeBytes(ByteArray(32) { 0x66 })
            val overwritten = profileStore.importShareUri(
                uriText = fullUri,
                defaultCommonPlanBytes = "{}".toByteArray(),
            )
            assertFalse(File(overwritten.directory, "noise-client.pub").exists())
            assertFalse(File(overwritten.directory, "member.pub").exists())

            // path_mtu smaller than common.json initial L2RC descriptor (1500 = 0x05dc) is rejected early
            val fakeCommon = """{"initial_index":0,"catalog":["4c3252430201020000000000000005dc0000"]}"""
            val commonFile = File(overwritten.directory, "common.json")
            commonFile.writeText(fakeCommon)
            assertEquals(1500, AndroidVpnProfile.readCommonPlanInitialPathMtu(commonFile))
            try {
                profileStore.saveEditedProfile("office", overwritten.profile!!.copy(pathMtu = 1300))
                fail("path_mtu < common.json initial path_mtu must be rejected")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains("1500"))
            }

            // Internal MTU > Capsule MTU is accepted when common.json matches (e.g. Internal 4096 > Capsule 1300 = 0x0514)
            val jumboCommon = """{"initial_index":0,"catalog":["4c3252430201020000000000000005140000"]}"""
            commonFile.writeText(jumboCommon)
            assertEquals(1300, AndroidVpnProfile.readCommonPlanInitialPathMtu(commonFile))
            val savedJumbo = profileStore.saveEditedProfile(
                "office",
                overwritten.profile!!.copy(
                    tunMtu = 4096,
                    pathMtu = 1300,
                    tuneDeviceMtu = "1500,4096",
                    tunePathMtu = "1280,1300,1400",
                ),
            )
            assertTrue(savedJumbo.isValid)
            assertEquals(4096, savedJumbo.profile?.tunMtu)
            assertEquals(1300, savedJumbo.profile?.pathMtu)
            val jumboUri = profileStore.exportShareUri("office", includeSecrets = false)
            val parsedJumbo = ShareProfileUri.decode(jumboUri)
            assertEquals(4096, parsedJumbo.tunMtu)
            assertEquals(1300, parsedJumbo.pathMtu)
            assertEquals("1500,4096", parsedJumbo.tuneDeviceMtu)
            assertEquals("1280,1300,1400", parsedJumbo.tunePathMtu)
        } finally {
            tmpRoot.deleteRecursively()
        }
    }

    @Test
    fun redirectPolicyEvaluatesAsnGeoIpContinentAndCompilesRoutes() {
        val db = IpGeoAsnDatabase.builtin()
        val cnPreset = RedirectPolicy.preset("bypass-cn-and-lan")
        assertEquals(RedirectAction.DIRECT, cnPreset.evaluate("192.168.1.50", db).action)
        assertEquals(RedirectAction.DIRECT, cnPreset.evaluate("114.114.114.114", db).action)
        assertEquals(4134, cnPreset.evaluate("114.114.114.114", db).geo?.asn)
        assertEquals(RedirectAction.TUNNEL, cnPreset.evaluate("8.8.8.8", db).action)
        assertEquals("US", cnPreset.evaluate("8.8.8.8", db).geo?.country)

        val asnPreset = RedirectPolicy.preset("tunnel-cloudflare-google")
        assertEquals(RedirectAction.TUNNEL, asnPreset.evaluate("1.1.1.1", db).action)
        assertEquals(RedirectAction.DIRECT, asnPreset.evaluate("114.114.114.114", db).action)

        // Exact CIDR subtraction excludes peer endpoint IP and bypassed GeoIP/LAN prefixes
        val compiled = cnPreset.compileIpv4Routes(
            db = db,
            peerHost = "198.51.100.10:24461",
            alwaysIncludeCidrs = listOf("192.168.236.0" to 30),
        )
        val incCidrs = compiled.includeRoutes.mapNotNull { Ipv4Cidr.parse("${it.first}/${it.second}") }
        assertFalse(incCidrs.any { it.contains(Ipv4Cidr.parseIp("198.51.100.10")!!) })
        assertFalse(incCidrs.any { it.contains(Ipv4Cidr.parseIp("114.114.114.114")!!) })
        assertTrue(incCidrs.any { it.contains(Ipv4Cidr.parseIp("8.8.8.8")!!) })
        // Explicit tunnel subnet route is preserved even though PrivateLan is Direct
        assertTrue(incCidrs.any { it.contains(Ipv4Cidr.parseIp("192.168.236.1")!!) })

        // JSON persistence round-trip via android_vpn.json
        val parsed = RedirectPolicy.fromJson(cnPreset.toJson())
        assertEquals(cnPreset, parsed)
    }

    @Test
    fun shareUriSupportsCarrierTlsParamsAndHubShareUriMatchesRustCanonicalVector() {
        // 1. 1-to-1 Common v1 URI with outer TLS carrier/sni/server_name/pin/ca/bind params
        val tlsCommon = ShareProfileUri(
            name = "tls-edge",
            carrier = "tcp",
            peer = "198.51.100.20:8443",
            cover = "tls-like",
            noise = "ik",
            peerPub = ByteArray(32) { 0x11 },
            sni = "google.com",
            serverName = "edge.l2tunnel.internal",
            serverPin = ByteArray(32) { 0x22 },
            caDer = byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x0a),
            clientBind = "127.0.0.1:43101",
        )
        val encodedTlsCommon = tlsCommon.encode()
        assertTrue(encodedTlsCommon.contains("&carrier=tcp"))
        assertTrue(encodedTlsCommon.contains("&sni=google.com"))
        assertTrue(encodedTlsCommon.contains("&server_name=edge.l2tunnel.internal"))
        assertTrue(encodedTlsCommon.contains("&pin=2222"))
        assertTrue(encodedTlsCommon.contains("&ca="))
        assertTrue(encodedTlsCommon.contains("&bind=127.0.0.1%3A43101"))
        val decodedTlsCommon = ShareProfileUri.decode(encodedTlsCommon)
        assertEquals("tcp", decodedTlsCommon.carrier)
        assertEquals("google.com", decodedTlsCommon.sni)
        assertEquals("edge.l2tunnel.internal", decodedTlsCommon.serverName)
        assertArrayEquals(tlsCommon.serverPin, decodedTlsCommon.serverPin)
        assertArrayEquals(tlsCommon.caDer, decodedTlsCommon.caDer)
        assertEquals("127.0.0.1:43101", decodedTlsCommon.clientBind)
        assertEquals(encodedTlsCommon, decodedTlsCommon.encode())

        // 2. Multi-client Hub v2 canonical vector matching Rust HubShareProfile
        val rustCanonicalHubTap =
            "l2tunnel://v1/hub-connect?name=branch-a&layer=tap&carrier=quic-like" +
                "&remote=203.0.113.10%3A4433&noise=ik" +
                "&server_pub=1111111111111111111111111111111111111111111111111111111111111111" +
                "&device=tap0"
        val decodedHub = HubShareUri.decode(rustCanonicalHubTap)
        assertEquals("branch-a", decodedHub.name)
        assertEquals("tap", decodedHub.layer)
        assertEquals("quic-like", decodedHub.carrier)
        assertEquals("203.0.113.10:4433", decodedHub.remote)
        assertEquals("tap0", decodedHub.device)
        assertEquals(rustCanonicalHubTap, decodedHub.encode())
        assertTrue(AnyShareUri.decode(rustCanonicalHubTap) is AnyShareUri.Hub)

        val advanced = rustCanonicalHubTap + "&engine=packed&fec=1%2F8&comp=lz4&mtu=1600&path_mtu=1350&quic_dg=0&quic_cc=cubic&https_authority=example.test&https_path=%2Fdata&frag_hello=1&quic_disguise=h3&quic_defense=prelude&quic_low_sport=1&tcp_capsule=auto"
        assertEquals(advanced, HubShareUri.decode(advanced).encode())
        assertEquals("off", decodedHub.transport.capsule)
        for (bad in listOf("mtu=65536", "path_mtu=1100", "quic_dg=2", "quic_low_sport=x", "frag_hello=3")) {
            assertTrue(runCatching { HubShareUri.decode("$rustCanonicalHubTap&$bad") }.isFailure)
        }

        // TAP hub URI is explicitly rejected by Android VpnService guard
        try {
            decodedHub.requireAndroidTunLayer()
            fail("TAP hub URI must throw UnsupportedLayerException for Android VpnService")
        } catch (_: UnsupportedLayerException) {
        }

        // Legacy 1-to-1 ShareProfileUri.decode refuses hub URI with a clear message
        try {
            ShareProfileUri.decode(rustCanonicalHubTap)
            fail("ShareProfileUri.decode must reject v1/hub-connect")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("Hub v2"))
        }

        // 3. Full TUN TCP/TLS + ikpsk2 Hub URI round-trip with secrets redacted in toString
        val hubFull = HubShareUri(
            name = "laptop-1",
            layer = "tun",
            carrier = "tcp",
            remote = "203.0.113.10:8443",
            noise = "ikpsk2",
            serverPub = ByteArray(32) { 0xaa.toByte() },
            device = "l2t0",
            sni = "google.com",
            serverName = "hub.l2tunnel.internal",
            serverPin = ByteArray(32) { 0xbb.toByte() },
            caDer = byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x0a, 0x01, 0x02),
            handshakeSeconds = 20,
            tun = "10.231.0.10/24",
            routes = listOf("10.231.0.0/24", "10.232.0.0/16"),
            dns = listOf("1.1.1.1"),
            secrets = HubShareSecrets(
                noisePrivate = ByteArray(32) { 0x22 },
                memberPk8 = ByteArray(48) { 0x33 },
                noisePsk = ByteArray(32) { 0x44 },
            ),
        )
        hubFull.requireAndroidTunLayer()
        val hubFullUri = hubFull.encode()
        val decodedFull = HubShareUri.decode(hubFullUri)
        assertEquals(hubFullUri, decodedFull.encode())
        assertArrayEquals(hubFull.secrets.noisePrivate, decodedFull.secrets.noisePrivate)
        assertArrayEquals(hubFull.secrets.memberPk8, decodedFull.secrets.memberPk8)
        assertArrayEquals(hubFull.secrets.noisePsk, decodedFull.secrets.noisePsk)
        assertFalse(decodedFull.secrets.toString().contains("2222"))
        assertFalse(decodedFull.secrets.toString().contains("4444"))

        // 4. End-to-end ProfileStore import, Keystore sealing, runtime staging, and export of Hub v2 TUN URI
        val tmpRoot = Files.createTempDirectory("l2t-hub-android-test-").toFile()
        try {
            val secretStore = KeystoreSecretStore(InMemoryAesKeyProvider())
            val profileStore = ProfileStore(File(tmpRoot, "profiles"), secretStore = secretStore)

            // Root L2 TAP Hub URI now imports cleanly as a root-requiring TAP profile
            val tapImported = profileStore.importShareUri(rustCanonicalHubTap)
            assertEquals("branch-a", tapImported.id)
            assertEquals("tap", tapImported.editableProfile?.layer)
            assertEquals("tap0", tapImported.editableProfile?.tapDevice)
            assertTrue(tapImported.editableProfile?.requiresRoot == true)

            val edited = profileStore.importShareUri(advanced).editableProfile ?: error("missing Hub editor")
            assertEquals("packed", edited.hubTransport.engine)
            assertEquals(1350, edited.pathMtu)
            assertEquals(1600, edited.tunMtu)
            profileStore.saveEditedProfile("branch-a", edited)
            val afterEdit = HubShareUri.decode(profileStore.exportShareUri("branch-a"))
            assertEquals(edited.hubTransport, afterEdit.transport)
            assertEquals(edited.pathMtu, afterEdit.pathMtu)
            assertEquals(edited.tunMtu, afterEdit.deviceMtu)
            val legacy = org.json.JSONObject(edited.toHubJson()).apply { remove("tcp_raw_capsule") }
            assertEquals("auto", HubTransportOptions.fromManifest(legacy).capsule)
            for (bad in listOf("paired_downlink_carrier" to "tcp", "tx_mux_channels" to 257)) {
                assertTrue(runCatching {
                    AndroidVpnProfile.parseHub(tmpRoot, org.json.JSONObject(edited.toHubJson()).put(bad.first, bad.second).toString())
                }.isFailure)
            }
            val mux = edited.copy(hubTransport = edited.hubTransport.copy(txChannels = 4, rxChannels = 2))
            profileStore.saveEditedProfile("branch-a", mux)
            assertTrue(runCatching { profileStore.exportShareUri("branch-a") }.isFailure)

            val keyed = hubFull.copy(
                name = "keyed",
                carrier = "udp-obfs",
                secrets = hubFull.secrets.copy(obfsKey = ByteArray(32) { 0x55 }),
            )
            val keyDir = profileStore.importShareUri(keyed.encode()).directory
            assertTrue(File(keyDir, "hub-obfs.key.enc").isFile)
            assertFalse(File(keyDir, "hub-obfs.key").exists())
            assertFalse(File(keyDir, "hub.json").readText().contains("55555555"))
            assertTrue(runCatching { profileStore.exportShareUri("keyed") }.isFailure)
            val provisioned = HubShareUri.decode(profileStore.exportShareUri("keyed", includeSecrets = true))
            assertArrayEquals(keyed.secrets.obfsKey, provisioned.secrets.obfsKey)
            val keyedRuntime = secretStore.materializeRuntimeDirectory(keyDir, File(tmpRoot, "runtime/keyed"))
            assertArrayEquals(keyed.secrets.obfsKey, File(keyedRuntime, "hub-obfs.key").readBytes())
            KeystoreSecretStore.scrubDirectory(keyedRuntime)

            // TUN TCP/TLS + ikpsk2 Full Hub URI imports cleanly and seals secrets in Keystore
            val imported = profileStore.importShareUri(hubFullUri)
            assertEquals("laptop-1", imported.id)
            assertTrue("Expected valid Hub profile, got error: ${imported.validationError}", imported.isValid)
            assertTrue(imported.keystoreSealed)
            assertTrue(imported.profile?.isHub == true)
            assertEquals("tcp", imported.profile?.cover)
            assertEquals("203.0.113.10:8443", imported.profile?.udpPeer)
            assertTrue(File(imported.directory, "hub.json").isFile)
            assertTrue(File(imported.directory, "server.cert.der").isFile)
            assertFalse(File(imported.directory, "client.json").exists())
            assertFalse(File(imported.directory, "noise-private.key").exists())
            assertTrue(File(imported.directory, "noise-private.key.enc").isFile)
            assertTrue(File(imported.directory, "member.pk8.enc").isFile)
            assertTrue(File(imported.directory, "noise-psk.key.enc").isFile)

            // Runtime staging materializes hub.json + server.cert.der + decrypted keys, then scrubs cleanly
            val runtimeDir = File(tmpRoot, "runtime/hub-run-1")
            secretStore.materializeRuntimeDirectory(imported.directory, runtimeDir)
            assertTrue(File(runtimeDir, "hub.json").isFile)
            assertTrue(File(runtimeDir, "server.cert.der").isFile)
            assertArrayEquals(hubFull.secrets.noisePrivate, File(runtimeDir, "noise-private.key").readBytes())
            assertArrayEquals(hubFull.secrets.memberPk8, File(runtimeDir, "member.pk8").readBytes())
            assertArrayEquals(hubFull.secrets.noisePsk, File(runtimeDir, "noise-psk.key").readBytes())
            KeystoreSecretStore.scrubDirectory(runtimeDir)
            assertFalse(runtimeDir.exists())

            // Export defaults to public Hub URI (no secrets), opt-in exports full Hub URI
            val exportedPub = profileStore.exportShareUri("laptop-1", includeSecrets = false)
            assertTrue(exportedPub.startsWith("l2tunnel://v1/hub-connect?"))
            assertFalse(exportedPub.contains("&key="))
            assertFalse(exportedPub.contains("&member="))
            assertFalse(exportedPub.contains("&psk="))
            val exportedFull = profileStore.exportShareUri("laptop-1", includeSecrets = true)
            assertTrue(exportedFull.startsWith("l2tunnel://v1/hub-connect?"))
            assertTrue(exportedFull.contains("&key=2222"))
            assertTrue(exportedFull.contains("&member="))
            assertTrue(exportedFull.contains("&psk=4444"))
        } finally {
            tmpRoot.deleteRecursively()
        }
    }
}
