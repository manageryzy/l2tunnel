package dev.l2tunnel.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException

class LocalApiV5CodecTest {
    @Test
    fun enforcesTheRustV5ResponseLimitBeforeDecoding() {
        fun read(size: Int): JSONObject {
            val body = "{}".padEnd(size).toByteArray()
            val wire = ByteArrayOutputStream()
            java.io.DataOutputStream(wire).apply {
                writeInt(body.size)
                write(body)
            }
            return LocalApiV5Codec.readFrame(ByteArrayInputStream(wire.toByteArray()))
        }
        assertEquals(0, read(32768).length())
        assertTrue(runCatching { read(32769) }.exceptionOrNull() is IOException)
    }

    @Test
    fun advisoryKeysMustBeExactRequestOrdinals() {
        fun key(raw: Any): Long? {
            val status = JSONObject().put("next_request_key", raw)
            return LocalApiV5Codec.parseStatus(JSONObject().put("status", status)).nextRequestKey
        }
        assertEquals(1L, key(1))
        assertEquals((1L shl 52) - 1, key((1L shl 52) - 1))
        for (raw in listOf(0, -1, 1.5, "1", 1L shl 52)) assertEquals(null, key(raw))
    }

    @Test
    fun tuningRequiresExplicitSettingsAndBoundsTheCatalog() {
        val row = JSONObject("""{"repair":"off","device_mtu":1500,"path_mtu":1500}""")
        val rows = org.json.JSONArray().put(row)
        val tuning = JSONObject().put("entries", rows)
        val reply = JSONObject().put("ok", true).put("tuning", tuning)
        assertEquals(null, LocalApiV5Codec.parseTuning(reply))
        tuning.put("current", row)
        assertEquals(1, LocalApiV5Codec.parseTuning(reply)?.entries?.size)
        rows.put(JSONObject("""{"repair":"off","device_mtu":1500}"""))
        assertEquals(null, LocalApiV5Codec.parseTuning(reply))
        rows.put(1, row)
        repeat(62) { rows.put(row) }
        assertEquals(64, LocalApiV5Codec.parseTuning(reply)?.entries?.size)
        rows.put(row)
        assertEquals(null, LocalApiV5Codec.parseTuning(reply))
    }

    @Test
    fun hubDisconnectShowsTheRightSequenceAndReason() {
        val event = JSONObject().put("type", "hub_disconnected").put("detail", "shutdown")
        val row = JSONObject().put("sequence", 7).put("seq", 7).put("event", event)
        val page = JSONObject().put("next", 7).put("events", org.json.JSONArray().put(row))
        val reply = JSONObject().put("ok", true).put("events", page)
        assertEquals(7L to listOf("#7 hub_disconnected shutdown"), LocalApiV5Codec.parseEvents(reply))
    }

    @Test
    fun changeRefusalsAndIncompleteRepliesAreErrors() {
        val reply = JSONObject().put("code", "peer_refused").put("ok", false)
        assertEquals("peer_refused", runCatching { LocalApiV5Codec.requireChangeReply(reply) }.exceptionOrNull()?.message)
        assertTrue(runCatching { LocalApiV5Codec.requireChangeReply(JSONObject().put("ok", true)) }.isFailure)
        reply.put("code", "accepted").put("ok", true)
        assertEquals("accepted", LocalApiV5Codec.requireChangeReply(reply))
    }

    @Test
    fun hubRateWithFractionalBytesCannotBecomeAnImplicitBudget() {
        val hub = JSONObject().put("rate_budget_bps", 1_000_001)
        val status = JSONObject().put("observation", JSONObject().put("hub", hub))
        val view = LocalApiV5Codec.parseStatus(JSONObject().put("status", status).put("ok", true))
        assertEquals(null, view.sendRateBytesPerSec)
    }

    @Test
    fun noLiveUdpChoiceMeansNoSwitch() {
        val reply = JSONObject(
            """{"ok":true,"carrier_switch":{"current_carrier":"tcp","choices":[
                {"id":"media-like","available":false,"reason":"Reconnect"},
                {"id":"future-lane","available":true}
            ]}}""",
        )
        val view = LocalApiV5Codec.parseCarrier(reply)
        assertEquals(false, view?.supported)
        assertEquals("Reconnect", view?.refusal)
        assertEquals("tcp", view?.currentCarrier)
    }

    @Test
    fun nestedHubCarrierAndPeerOverrideProfileFields() {
        val reply = JSONObject(
            """{"ok":true,"status":{"observation":{"carrier":"quic-like","peer":"old",
                "hub":{"carrier":"media-like","peer":"active"}}}}""",
        )
        val status = LocalApiV5Codec.parseStatus(reply)
        assertEquals("media-like", status.carrier)
        assertEquals("media-like", status.cover)
        assertEquals("active", status.peer)
    }

    @Test
    fun hubRatesUseBothNegotiatedDirectionsAndConvertBitsOnlyOnce() {
        for (source in listOf("hub", "negotiated")) {
            val negotiated = JSONObject().put("rate_budget_bps", 1000000).put("receive_rate_budget_bps", 24000000)
            val status = JSONObject().put("observation", JSONObject().put(source, negotiated))
            val view = LocalApiV5Codec.parseStatus(JSONObject().put("status", status).put("ok", true))
            assertTrue(view.hubSession)
            assertEquals(125000L, view.sendRateBytesPerSec)
            assertEquals(3000000L, view.receiveRateBytesPerSec)
        }
    }

    @Test
    fun roundTripsLengthDelimitedRequestAndStatusReply() {
        val reqBytes = LocalApiV5Codec.encodeRequest(JSONObject().put("command", "status"))
        val wire = ByteArrayOutputStream()
        LocalApiV5Codec.writeFrame(wire, reqBytes)
        val decodedReq = LocalApiV5Codec.readFrame(ByteArrayInputStream(wire.toByteArray()))
        assertEquals(5, decodedReq.getInt("version"))
        assertEquals("status", decodedReq.getJSONObject("action").getString("command"))

        val replyJson = JSONObject(
            """
            {
              "version": 5,
              "ok": true,
              "status": {
                "phase": "connected",
                "next_request_key": 4,
                "connected_ms": 12450,
                "observation": {
                  "peer": "198.51.100.10:24461",
                  "carrier": "udp",
                  "udp_cover": "quic-like"
                },
                "recovery": {
                  "active": false,
                  "attempt": 0,
                  "max_attempts": 8,
                  "total_recoveries": 1
                }
              }
            }
            """.trimIndent(),
        )
        val status = LocalApiV5Codec.parseStatus(replyJson)
        assertTrue(status.ok)
        assertFalse(status.hubSession)
        assertEquals("connected", status.phase)
        assertEquals(4L, status.nextRequestKey)
        assertEquals("198.51.100.10:24461", status.peer)
        assertEquals("quic-like", status.cover)
        assertEquals(12450L, status.connectedMs)
        assertNotNull(status.recovery)
        assertFalse(status.recovery!!.active)
        assertEquals(1L, status.recovery!!.totalRecoveries)
    }

    @Test
    fun carrierChoicesAndAcknowledgementUseTheActualTarget() {
        val reply = JSONObject(
            """{"ok":true,"carrier_switch":{"current_carrier":"udp","current_cover":"media-like","choices":[
                {"id":"quic-like","available":true},{"id":"media-like","available":false},
                {"id":"future-cover","available":true}
            ]}}""",
        )
        val view = LocalApiV5Codec.confirmCarrierSwitch(reply, "media-like") { error("unexpected fallback") }
        assertEquals(setOf("quic-like"), view.availableCovers)
        val legacy = JSONObject().put("ok", true)
        assertEquals(view, LocalApiV5Codec.confirmCarrierSwitch(legacy, "media-like") { view })
        val denied = JSONObject().put("ok", false).put("code", "unsupported_carrier")
        val failure = runCatching {
            LocalApiV5Codec.confirmCarrierSwitch(denied, "media-like") { error("refusal cannot fall back") }
        }.exceptionOrNull()
        assertTrue(failure is IOException)
        assertEquals("unsupported_carrier", failure?.message)
        assertTrue(runCatching {
            LocalApiV5Codec.confirmCarrierSwitch(legacy, "tls-like") { view }
        }.exceptionOrNull() is IOException)
    }

    @Test
    fun nonUdpCarriersNeverBecomeUdpCovers() {
        for (name in AndroidVpnProfile.SUPPORTED_HUB_CARRIERS - AndroidVpnProfile.SUPPORTED_COVERS.toSet()) {
            val carrier = JSONObject().put("carrier", name).put("udp_cover", name)
            for (obs in listOf(carrier, JSONObject().put("common", carrier), JSONObject().put("hub", carrier))) {
                val reply = JSONObject().put("ok", true).put("status", JSONObject().put("observation", obs))
                val status = LocalApiV5Codec.parseStatus(reply)
                assertEquals(name, status.carrier)
                assertEquals(null, status.cover)
            }
        }
    }

    @Test(expected = IOException::class)
    fun refusedTestIsNotReportedAsStarted() {
        LocalApiV5Codec.requireTestReply(JSONObject().put("ok", false).put("code", "unsupported_streams"))
    }

    @Test(expected = IOException::class)
    fun rejectsOversizedReplyFrame() {
        val bad = byteArrayOf(0x01, 0x00, 0x00, 0x00) // 16 MiB > RESPONSE_LIMIT
        LocalApiV5Codec.readFrame(ByteArrayInputStream(bad))
    }

    @Test
    fun hubMetricsUseOnlyThisSamplesLocalCounters() {
        val reply = JSONObject(
            """
            {"ok":true,"metrics":{"generation":2,"sampled_ms":1500},
              "meters":{"generation":2,"sampled_ms":1500,"side":"local","entries":[
                {"path":"runtime.wire.hub.sent_bytes","value":1234},
                {"path":"runtime.wire.hub.received_packets","value":22},
                {"path":"runtime.device.read_packets","value":0},
                {"path":"hub.tx.drops","value":4},
                {"path":"swift.fec.duplicates","value":11}
              ]}}
            """.trimIndent(),
        )
        val metrics = requireNotNull(LocalApiV5Codec.parseMetrics(reply))
        assertEquals(1234L, metrics.wireSentBytes)
        assertEquals(22L, metrics.wireReceivedPackets)
        assertEquals(0L, metrics.nativeReadPackets)
        assertEquals(null, metrics.nativeWrittenPackets)
        assertEquals(null, metrics.wireSendDrops)
        assertEquals(null, metrics.wireReplayRejections)
        val previous = metrics.copy(sampledMs = 1000, wireSentBytes = 234, wireReceivedPackets = 20)
        val sample = requireNotNull(metrics.sampleSince(previous, 123))
        assertEquals(2000f, sample.txBytesPerSec)
        assertEquals(4f, sample.rxPacketsPerSec)
        assertEquals(null, metrics.sampleSince(metrics, 234))
        assertEquals(null, metrics.sampleSince(previous.copy(generation = 1), 234))
        assertEquals(null, metrics.sampleSince(previous.copy(service = "old"), 234))
        assertEquals(null, metrics.sampleSince(previous.copy(wireSentBytes = 2000), 234))
        val page = reply.getJSONObject("meters")
        for ((key, value) in listOf("generation" to 1, "sampled_ms" to 1700, "side" to "remote")) {
            val old = page.get(key)
            page.put(key, value)
            val unmatched = requireNotNull(LocalApiV5Codec.parseMetrics(reply))
            assertEquals(null, unmatched.wireSentBytes)
            assertEquals(null, unmatched.nativeReadPackets)
            page.put(key, old)
        }
    }

    @Test
    fun parsesCarrierSwitchAndMetricsReplies() {
        val carrier = LocalApiV5Codec.parseCarrier(
            JSONObject(
                """
                {
                  "ok": true,
                  "carrier_switch": {
                    "supported": true,
                    "current_cover": "media-like",
                    "local": "0.0.0.0:45100",
                    "peer": "198.51.100.10:24462",
                    "switches": 2
                  }
                }
                """.trimIndent(),
            ),
        )
        assertNotNull(carrier)
        assertTrue(carrier!!.supported)
        assertEquals("media-like", carrier.currentCover)
        assertEquals(2L, carrier.switches)

        val metrics = LocalApiV5Codec.parseMetrics(
            JSONObject(
                """
                {
                  "ok": true,
                  "metrics": {
                    "wire": {
                      "sent_bytes": 1048576,
                      "received_packets": 1800
                    },
                    "device": {
                      "read_packets": 900,
                      "written_packets": 1750
                    },
                    "rtt_micros": 31200
                  }
                }
                """.trimIndent(),
            ),
        )
        assertNotNull(metrics)
        assertEquals(1048576L, metrics!!.wireSentBytes)
        assertEquals(1800L, metrics.wireReceivedPackets)
        assertEquals(31200L, metrics.rttMicros)
    }
}
