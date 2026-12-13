package dev.l2tunnel.android

import android.net.LocalSocket
import android.net.LocalSocketAddress
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets

internal val LIVE_RATE_RANGE = 125_000L..1_250_000_000L

/**
 * Pure length-delimited JSON framing matching `crates/l2tunnel-client-core/src/local/framing.rs`:
 * big-endian `u32` byte length followed by UTF-8 JSON (`version: 5`).
 */
object LocalApiV5Codec {
    const val VERSION: Int = 5
    const val REQUEST_LIMIT: Int = 4096
    const val RESPONSE_LIMIT: Int = 65536

    fun encodeRequest(action: JSONObject): ByteArray {
        val envelope = JSONObject()
            .put("version", VERSION)
            .put("action", action)
        val payload = envelope.toString().toByteArray(StandardCharsets.UTF_8)
        if (payload.isEmpty() || payload.size > REQUEST_LIMIT) {
            throw IOException("Local API v5 request exceeds bound (${payload.size} bytes)")
        }
        return payload
    }

    fun writeFrame(out: OutputStream, payload: ByteArray) {
        if (payload.isEmpty() || payload.size > REQUEST_LIMIT) {
            throw IOException("Local API v5 frame exceeds request bound")
        }
        val data = DataOutputStream(out)
        data.writeInt(payload.size)
        data.write(payload)
        data.flush()
    }

    fun readFrame(input: InputStream, maxBytes: Int = RESPONSE_LIMIT): JSONObject {
        val data = DataInputStream(input)
        val len = data.readInt()
        if (len <= 0 || len > maxBytes) {
            throw IOException("Local API v5 reply exceeds bound ($len bytes)")
        }
        val buf = ByteArray(len)
        data.readFully(buf)
        return JSONObject(String(buf, StandardCharsets.UTF_8))
    }

    fun parseStatus(reply: JSONObject): ServiceStatusSnapshot {
        val ok = reply.optBoolean("ok", false)
        val code = reply.optString("code", "").ifEmpty { null }
        val status = reply.optJSONObject("status")
        val observation = status?.optJSONObject("observation")
        val common = observation?.optJSONObject("common")
        val daemonHub = observation?.optJSONObject("hub")
        val hub = daemonHub ?: observation?.optJSONObject("negotiated")
        val lane = common ?: daemonHub ?: observation
        val carrier = lane?.text("carrier")
        // Older flat Hub responses repeated the transport name in udp_cover.
        val cover = when (carrier) {
            "udp", "udp-obfs", null -> lane?.text("udp_cover")
            else -> carrier
        }?.takeIf { it in AndroidVpnProfile.SUPPORTED_COVERS }
        // Preserve only exact values that rate_budget_set can send back.
        fun hubBytes(field: String) = hub?.let { optLongOrNull(it, field) }
            ?.takeIf { it > 0L && it % 8L == 0L }?.div(8L)
        val recoveryObj = status?.optJSONObject("recovery")
        val recovery = recoveryObj?.let {
            RecoverySnapshot(
                active = it.optBoolean("active", false),
                attempt = it.optInt("attempt", 0),
                maxAttempts = it.optInt("max_attempts", 0),
                reason = it.optString("reason", "").ifEmpty { null },
                nextRetryMs = optLongOrNull(it, "next_retry_ms"),
                totalRecoveries = it.optLong("total_recoveries", 0L),
            )
        }
        return ServiceStatusSnapshot(
            ok = ok,
            code = code,
            phase = status?.optString("phase", "unknown") ?: "unknown",
            nextRequestKey = status?.let { optLongOrNull(it, "next_request_key") },
            terminalReason = status?.optString("terminal_reason", "")?.ifEmpty { null },
            peer = lane?.text("peer") ?: observation?.text("peer"),
            carrier = carrier,
            cover = cover,
            connectedMs = status?.let { optLongOrNull(it, "connected_ms") },
            sendRateBytesPerSec = common?.let { optLongOrNull(it, "send_rate") } ?: hubBytes("rate_budget_bps"),
            receiveRateBytesPerSec = common?.let { optLongOrNull(it, "receive_rate") } ?: hubBytes("receive_rate_budget_bps"),
            eventCursor = status?.optLong("event_cursor", 0L) ?: 0L,
            recovery = recovery,
            hubSession = hub != null || observation?.optJSONObject("assigned") != null ||
                observation?.has("requested_carrier") == true,
        )
    }

    fun parseMetrics(reply: JSONObject): MetricsSnapshot? {
        if (!reply.optBoolean("ok", false)) return null
        val m = reply.optJSONObject("metrics") ?: return null
        val wire = m.optJSONObject("wire")
        val dev = m.optJSONObject("device")
        val generation = optLongOrNull(m, "generation")
        val sampled = optLongOrNull(m, "sampled_ms")
        val page = reply.optJSONObject("meters")
        val entries = if (wire == null && generation != null && sampled != null && page != null &&
            page.optString("side") == "local" && optLongOrNull(page, "generation") == generation &&
            optLongOrNull(page, "sampled_ms") == sampled
        ) {
            parseMeters(reply)
        } else {
            emptyList()
        }
        fun register(path: String) = entries.firstOrNull { it.path == path }?.value
        fun packet(name: String) = wire?.let { optLongOrNull(it, name) } ?: register("runtime.wire.hub.$name")
        fun device(name: String) = dev?.let { optLongOrNull(it, name) } ?: register("runtime.device.$name")
        return MetricsSnapshot(
            generation = generation,
            service = reply.optString("service", ""),
            sampledMs = sampled ?: 0L,
            registers = entries,
            wireSentBytes = packet("sent_bytes"),
            wireSentPackets = packet("sent_packets"),
            wireReceivedPackets = packet("received_packets"),
            wireSendDrops = wire?.let { optLongOrNull(it, "send_drops") },
            wireReceiveErrors = wire?.let { optLongOrNull(it, "receive_errors") },
            wireRejectedPackets = wire?.let { optLongOrNull(it, "rejected_packets") },
            wireReplayRejections = wire?.let { optLongOrNull(it, "replay_rejections") },
            nativeReadPackets = device("read_packets"),
            nativeWrittenPackets = device("written_packets"),
            nativeBackpressureDrops = dev?.let { optLongOrNull(it, "backpressure_drops") },
            rttMicros = optLongOrNull(m, "rtt_micros"),
        )
    }

    fun parseCarrier(reply: JSONObject): CarrierSnapshot? {
        if (!reply.optBoolean("ok", false)) return null
        val c = reply.optJSONObject("carrier_switch") ?: return null
        val known = AndroidVpnProfile.SUPPORTED_COVERS
        val choices = c.optJSONArray("choices")
        val allowed = mutableSetOf<String>()
        var reason: String? = null
        if (choices != null) {
            for (index in 0 until choices.length()) {
                val item = choices.optJSONObject(index) ?: continue
                val id = item.text("id")?.takeIf { it in known } ?: continue
                if (item.optBoolean("available", false)) {
                    allowed.add(id)
                } else if (reason == null) {
                    reason = item.text("reason")
                }
            }
        } else if (!c.has("choices") && c.optBoolean("supported", false)) {
            // Legacy replies carried one explicit permission for all UDP covers.
            allowed.addAll(known)
        }
        return CarrierSnapshot(
            currentCarrier = c.text("current_carrier"),
            currentCover = c.text("current_cover")?.takeIf { it in known },
            local = c.text("local"),
            peer = c.text("peer"),
            switches = c.optLong("switches", 0L),
            availableCovers = allowed,
            refusal = reason.takeIf { allowed.isEmpty() },
        )
    }

    fun confirmCarrierSwitch(reply: JSONObject, target: String, readCurrent: () -> CarrierSnapshot?): CarrierSnapshot {
        if (!reply.optBoolean("ok", false)) {
            throw IOException(reply.text("code") ?: "Cover switch refused")
        }
        // Older Hub services acknowledged without returning a view.
        val result = parseCarrier(reply) ?: readCurrent()
        if (result == null || result.currentCover != target) {
            throw IOException("The active cover did not confirm the requested change")
        }
        return result
    }

    private fun JSONObject.text(key: String): String? =
        if (isNull(key)) null else optString(key, "").ifEmpty { null }

    fun parseTuning(reply: JSONObject): TuningViewSnapshot? {
        if (!reply.optBoolean("ok", false)) return null
        val t = reply.optJSONObject("tuning") ?: return null
        val current = t.optJSONObject("current")?.let(::parseTuningSetting) ?: return null
        val rows = t.optJSONArray("entries") ?: return null
        if (rows.length() > 64) return null // l2tunnel::live_tuning::MAX_ENTRIES
        val entries = (0 until rows.length()).map { index ->
            rows.optJSONObject(index)?.let(::parseTuningSetting) ?: return null
        }
        return TuningViewSnapshot(t.optBoolean("live", false), current, entries)
    }

    private fun parseTuningSetting(obj: JSONObject): TuningSettingSnapshot? {
        fun mtu(name: String): Int? = (obj.opt(name) as? Int)?.takeIf { it in 1..65535 }
        return TuningSettingSnapshot(
            repair = (obj.opt("repair") as? String)?.takeIf { it.isNotBlank() } ?: return null,
            deviceMtu = mtu("device_mtu") ?: return null,
            pathMtu = mtu("path_mtu") ?: return null,
        )
    }

    fun requireChangeReply(reply: JSONObject): String {
        val code = reply.text("code") ?: throw IOException("Missing change result")
        if (reply.opt("ok") != true) throw IOException(code)
        return code
    }

    fun requireTestReply(reply: JSONObject): TunnelTestSnapshot =
        parseTunnelTest(reply) ?: throw IOException(reply.optString("code", "Missing tunnel test result"))

    fun parseTunnelTest(reply: JSONObject): TunnelTestSnapshot? {
        if (!reply.optBoolean("ok", false)) return null
        val outer = reply.optJSONObject("test") ?: return null
        val t = outer.optJSONObject("test") ?: return null
        val pingObj = t.optJSONObject("ping")
        val ping = pingObj?.let {
            PingTestResult(
                sent = it.optInt("sent", 0),
                received = it.optInt("received", 0),
                minUs = optLongOrNull(it, "min_us"),
                avgUs = optLongOrNull(it, "avg_us"),
                maxUs = optLongOrNull(it, "max_us"),
            )
        }
        return TunnelTestSnapshot(
            id = t.optLong("id", 0L),
            kind = t.optString("kind", ""),
            state = t.optString("state", "unknown"),
            direction = t.optString("direction", "").ifEmpty { null },
            streams = if (t.has("streams") && !t.isNull("streams")) t.optInt("streams") else null,
            elapsedMs = t.optLong("elapsed_ms", 0L),
            bytes = t.optLong("bytes", 0L),
            bitsPerSecond = t.optLong("bits_per_second", 0L),
            ping = ping,
            error = t.optString("error", "").ifEmpty { null },
        )
    }

    fun parseMeters(reply: JSONObject): List<MeterEntrySnapshot> {
        if (!reply.optBoolean("ok", false)) return emptyList()
        val page = reply.optJSONObject("meters") ?: return emptyList()
        val arr = page.optJSONArray("entries") ?: return emptyList()
        val out = ArrayList<MeterEntrySnapshot>(arr.length())
        for (i in 0 until arr.length()) {
            val e = arr.optJSONObject(i) ?: continue
            val path = e.optString("path", "").takeIf { it.isNotEmpty() } ?: continue
            val value = e.opt("value")?.toString()?.toLongOrNull()?.takeIf { it >= 0 } ?: continue
            out.add(MeterEntrySnapshot(path, value))
        }
        return out
    }

    fun parseEvents(reply: JSONObject): Pair<Long, List<String>>? {
        if (!reply.optBoolean("ok", false)) return null
        val batch = reply.optJSONObject("events") ?: return null
        val next = batch.optLong("next", 0L)
        val arr = batch.optJSONArray("events")
        val out = mutableListOf<String>()
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val item = arr.getJSONObject(i)
                val seq = item.optLong("sequence", 0L)
                val body = item.optJSONObject("event")
                val type = body?.optString("type", "event") ?: "event"
                val detail = when (type) {
                    "lifecycle" -> "phase=${body?.optString("phase", "?")}"
                    "operation_accepted" -> "op#${body?.optLong("operation")} ${body?.optString("kind")} accepted"
                    "operation_progress" -> "op#${body?.optLong("operation")} stage=${body?.optString("stage")}"
                    "operation_completed" -> "op#${body?.optLong("operation")} outcome=${body?.optString("outcome")}"
                    "hub_disconnected" -> "hub_disconnected " + body.optString("detail", "")
                    else -> type
                }
                out.add("#$seq $detail")
            }
        }
        return next to out
    }

    private fun optLongOrNull(obj: JSONObject, key: String): Long? =
        if (obj.has(key) && !obj.isNull(key)) obj.optLong(key) else null
}

data class RecoverySnapshot(
    val active: Boolean,
    val attempt: Int,
    val maxAttempts: Int,
    val reason: String?,
    val nextRetryMs: Long?,
    val totalRecoveries: Long,
)

data class ServiceStatusSnapshot(
    val ok: Boolean,
    val code: String?,
    val phase: String,
    val nextRequestKey: Long?,
    val terminalReason: String?,
    val peer: String?,
    val carrier: String?,
    val cover: String?,
    val connectedMs: Long?,
    val sendRateBytesPerSec: Long? = null,
    val receiveRateBytesPerSec: Long? = null,
    val eventCursor: Long = 0L,
    val recovery: RecoverySnapshot?,
    val hubSession: Boolean = false,
)

data class MetricsSnapshot(
    val service: String,
    val generation: Long?,
    val sampledMs: Long,
    val registers: List<MeterEntrySnapshot>,
    val wireSentBytes: Long?,
    val wireSentPackets: Long?,
    val wireReceivedPackets: Long?,
    val wireSendDrops: Long?,
    val wireReceiveErrors: Long?,
    val wireRejectedPackets: Long?,
    val wireReplayRejections: Long?,
    val nativeReadPackets: Long?,
    val nativeWrittenPackets: Long?,
    val nativeBackpressureDrops: Long?,
    val rttMicros: Long?,
) {
    /** Rate intervals use service sample time. The chart label uses display time. */
    fun sampleSince(previous: MetricsSnapshot?, nowMs: Long): TelemetrySample? {
        if (previous == null || previous.service != service || generation == null ||
            previous.generation != generation || previous.sampledMs < 0 || sampledMs <= previous.sampledMs
        ) return null
        val elapsed = (sampledMs - previous.sampledMs) / 1000f
        fun rate(current: Long?, last: Long?): Float? {
            if (last == null || current == null || last < 0 || current < last) return null
            return (current - last) / elapsed
        }
        return TelemetrySample(
            timestampMs = nowMs,
            txBytesPerSec = rate(wireSentBytes, previous.wireSentBytes) ?: return null,
            rxPacketsPerSec = rate(wireReceivedPackets, previous.wireReceivedPackets) ?: return null,
            rttMs = rttMicros?.let { it / 1000f },
        )
    }
}

data class CarrierSnapshot(
    val currentCarrier: String?,
    val currentCover: String?,
    val local: String?,
    val peer: String?,
    val switches: Long,
    val availableCovers: Set<String>,
    val refusal: String?,
) {
    val supported: Boolean get() = availableCovers.isNotEmpty()
}

data class TuningSettingSnapshot(
    val repair: String,
    val deviceMtu: Int,
    val pathMtu: Int,
)

data class TuningViewSnapshot(
    val live: Boolean,
    val current: TuningSettingSnapshot,
    val entries: List<TuningSettingSnapshot>,
)

data class PingTestResult(
    val sent: Int,
    val received: Int,
    val minUs: Long?,
    val avgUs: Long?,
    val maxUs: Long?,
)

data class TunnelTestSnapshot(
    val id: Long,
    val kind: String,
    val state: String,
    val direction: String?,
    val streams: Int?,
    val elapsedMs: Long,
    val bytes: Long,
    val bitsPerSecond: Long,
    val ping: PingTestResult?,
    val error: String?,
)

data class MeterEntrySnapshot(
    val path: String,
    val value: Long,
)

/**
 * Blocking Local API v5 client over the app-private Unix domain socket (`filesDir/run/service.sock`).
 * Callers run methods on `Dispatchers.IO`.
 */
class LocalApiV5Client(
    private val socketPath: File,
    private val timeoutMs: Int = 4000,
) {
    fun request(action: JSONObject): JSONObject {
        val socket = LocalSocket(LocalSocket.SOCKET_STREAM)
        return socket.use { s ->
            s.connect(
                LocalSocketAddress(
                    socketPath.absolutePath,
                    LocalSocketAddress.Namespace.FILESYSTEM,
                ),
            )
            // Android's LocalSocket only allocates the native FD inside connect().
            s.soTimeout = timeoutMs
            val encoded = LocalApiV5Codec.encodeRequest(action)
            LocalApiV5Codec.writeFrame(s.outputStream, encoded)
            LocalApiV5Codec.readFrame(s.inputStream)
        }
    }

    fun status(): ServiceStatusSnapshot =
        LocalApiV5Codec.parseStatus(request(JSONObject().put("command", "status")))

    fun metrics(): MetricsSnapshot? =
        LocalApiV5Codec.parseMetrics(request(JSONObject().put("command", "metrics")))

    fun carrierShow(): CarrierSnapshot? =
        LocalApiV5Codec.parseCarrier(request(JSONObject().put("command", "carrier_switch_get")))

    fun carrierSwitch(target: String): CarrierSnapshot =
        LocalApiV5Codec.confirmCarrierSwitch(
            request(JSONObject().put("command", "carrier_switch").put("target", target)),
            target,
            ::carrierShow,
        )

    fun tuningGet(): TuningViewSnapshot? =
        LocalApiV5Codec.parseTuning(request(JSONObject().put("command", "tuning_get")))

    fun tuningSwitch(setting: TuningSettingSnapshot): String {
        val key = status().nextRequestKey
            ?: throw IOException("Local API v5 status did not supply next_request_key")
        return request(
            JSONObject()
                .put("command", "tuning_switch")
                .put("request_key", key)
                .put(
                    "setting",
                    JSONObject()
                        .put("repair", setting.repair)
                        .put("device_mtu", setting.deviceMtu)
                        .put("path_mtu", setting.pathMtu),
                ),
        ).let(LocalApiV5Codec::requireChangeReply)
    }

    fun rateBudgetSet(sendBytesPerSec: Long, receiveBytesPerSec: Long): String =
        request(
            JSONObject()
                .put("command", "rate_budget_set")
                .put("send_rate", sendBytesPerSec)
                .put("receive_rate", receiveBytesPerSec),
        ).let(LocalApiV5Codec::requireChangeReply)

    fun testStartPing(count: Int = 5, intervalMs: Int = 150): TunnelTestSnapshot =
        LocalApiV5Codec.requireTestReply(
            request(
                JSONObject()
                    .put("command", "test_start")
                    .put(
                        "test",
                        JSONObject()
                            .put("kind", "ping")
                            .put("count", count)
                            .put("interval_ms", intervalMs),
                    ),
            ),
        )

    fun testStartSpeed(
        direction: String = "download",
        streams: Int = 4,
        durationMs: Int = 4000,
    ): TunnelTestSnapshot =
        LocalApiV5Codec.requireTestReply(
            request(
                JSONObject()
                    .put("command", "test_start")
                    .put(
                        "test",
                        JSONObject()
                            .put("kind", "speed")
                            .put("direction", direction)
                            .put("streams", streams)
                            .put("duration_ms", durationMs),
                    ),
            ),
        )

    fun testGet(id: Long? = null, timeoutMs: Int = 0): TunnelTestSnapshot? {
        val req = JSONObject()
            .put("command", "test_get")
            .put("timeout_ms", timeoutMs)
        if (id != null) req.put("id", id)
        return LocalApiV5Codec.parseTunnelTest(request(req))
    }

    fun testCancel(id: Long): TunnelTestSnapshot =
        LocalApiV5Codec.requireTestReply(
            request(JSONObject().put("command", "test_cancel").put("id", id)),
        )

    fun metersRead(prefix: String = "", limit: Int = 32): List<MeterEntrySnapshot> =
        LocalApiV5Codec.parseMeters(
            request(
                JSONObject()
                    .put("command", "meters_read")
                    .put("side", "local")
                    .put("prefix", prefix)
                    .put("limit", limit),
            ),
        )

    fun events(after: Long, limit: Int = 32): Pair<Long, List<String>>? =
        LocalApiV5Codec.parseEvents(
            request(
                JSONObject()
                    .put("command", "events")
                    .put("after", after)
                    .put("limit", limit)
                    .put("timeout_ms", 0),
            ),
        )

    fun reconnect(): JSONObject {
        val key = status().nextRequestKey
            ?: throw IOException("Local API v5 status did not supply next_request_key")
        return request(JSONObject().put("command", "reconnect").put("request_key", key))
            .also { LocalApiV5Codec.requireChangeReply(it) }
    }

    fun disconnect(): JSONObject {
        val key = status().nextRequestKey
            ?: throw IOException("Local API v5 status did not supply next_request_key")
        return request(JSONObject().put("command", "disconnect").put("request_key", key))
            .also { LocalApiV5Codec.requireChangeReply(it) }
    }
}
