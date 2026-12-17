package dev.l2tunnel.android

import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

internal val LOCAL_SERVICE_ID = Regex("[0-9a-f]{16}")

internal fun JSONObject.integer(name: String): Long? = when (val value = opt(name)) {
    is Int -> value.toLong()
    is Long -> value
    else -> null
}

internal sealed interface LocalChange {
    data object Reconnect : LocalChange
    data class Tune(val setting: TuningSettingSnapshot) : LocalChange
    data class Budget(val send: Long, val receive: Long) : LocalChange
}

/** One blocking v5 submission on the IO dispatcher. Only read-only waits repeat. */
internal class LocalChanges(
    private val request: (JSONObject) -> JSONObject,
    private val nowMs: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    private val watching = AtomicBoolean(false)

    fun run(change: LocalChange, current: () -> Boolean, report: (String) -> Unit) =
        runChecked(change, current, null, report)

    fun reconnectIfCurrent(expected: ServiceStatusSnapshot, current: () -> Boolean, report: (String) -> Unit) =
        runChecked(LocalChange.Reconnect, current, expected, report)

    private fun runChecked(
        change: LocalChange,
        current: () -> Boolean,
        expected: ServiceStatusSnapshot?,
        report: (String) -> Unit,
    ) {
        if (!current()) return
        // Do not let repeated taps fill the service with long polls.
        // Inline rate updates do not reserve a key or hold a watch.
        val keyed = change !is LocalChange.Budget
        if (keyed && !watching.compareAndSet(false, true)) {
            report("another change is pending")
            return
        }
        var submitted = false
        try {
            val command = JSONObject()
            val status = if (keyed) request(JSONObject().put("command", "status")) else null
            if (!current()) return
            val key = status?.let {
                check(it.opt("version") == LocalApiV5Codec.VERSION && it.opt("ok") == true)
                val snapshot = LocalApiV5Codec.parseStatus(it)
                // A wake signal can be stale by the time this IO job runs.
                if (expected != null && (
                        !snapshot.canReconnectAutomatically() || snapshot.service != expected.service ||
                            snapshot.generation != expected.generation || snapshot.phase != expected.phase ||
                            snapshot.nextRequestKey != expected.nextRequestKey
                        )
                ) return
                checkNotNull(snapshot.nextRequestKey)
            }
            val instance = status?.opt("service")
            check(instance == null || instance is String && LOCAL_SERVICE_ID.matches(instance))
            when (change) {
                LocalChange.Reconnect -> command.put("command", "reconnect")
                is LocalChange.Tune -> command.put("command", "tuning_switch").put(
                    "setting",
                    JSONObject().put("repair", change.setting.repair)
                        .put("device_mtu", change.setting.deviceMtu)
                        .put("path_mtu", change.setting.pathMtu),
                )
                is LocalChange.Budget -> command.put("command", "rate_budget_set")
                    .put("send_rate", change.send).put("receive_rate", change.receive)
            }
            if (key != null) command.put("request_key", key)
            if (!current()) return
            submitted = true
            val start = nowMs()
            val reply = request(command)
            if (!current()) return
            check(reply.opt("version") == LocalApiV5Codec.VERSION)
            if (reply.opt("ok") == false) {
                report("refused (${reply.reason("code")})")
                return
            }
            check(reply.opt("ok") == true)
            if (status != null) check(instance == reply.opt("service"))
            if (reply.opt("code") == "ok" && reply.isNull("operation")) {
                when (change) {
                    is LocalChange.Budget -> report("acknowledged")
                    is LocalChange.Tune -> {
                        check(reply.confirmsHubSetting(change.setting, status?.optJSONObject("status")?.integer("generation")))
                        report("confirmed by Hub")
                    }
                    LocalChange.Reconnect -> report("outcome unknown")
                }
                return
            }
            check(reply.opt("code") == "accepted" && key != null)
            // Legacy Android Hub acknowledged reconnect without a watchable ID.
            if (instance == null && reply.isNull("operation") && change == LocalChange.Reconnect) {
                report("submitted, completion unavailable")
                return
            }
            check(instance is String)
            follow(reply, change, key, instance, start, current, report)
        } catch (_: Exception) {
            if (current()) report(if (submitted) "outcome unknown" else "could not read service status")
        } finally {
            if (keyed) watching.set(false)
        }
    }

    private fun follow(
        accepted: JSONObject,
        change: LocalChange,
        key: Long,
        instance: String,
        start: Long,
        current: () -> Boolean,
        report: (String) -> Unit,
    ) {
        var reply = accepted
        var lookedUp = false
        var lookupReply = false
        val kind = accepted.optJSONObject("operation")?.opt("kind")
        when (change) {
            LocalChange.Reconnect -> check(kind == "connect" || kind == "reconnect")
            is LocalChange.Tune -> check(kind == "common_switch")
            is LocalChange.Budget -> error("Budget updates are inline")
        }
        // Both Android profiles allow up to 120 seconds for authentication.
        // This bounds observation only. The service owns the original deadline.
        repeat(MAX_WAITS + 1) { turn ->
            if (!current()) return
            check(reply.opt("version") == LocalApiV5Codec.VERSION)
            if (turn > 0 && reply.opt("ok") == false) {
                report("operation #$key outcome unknown (${reply.reason("code")})")
                return
            }
            check(reply.opt("service") == instance && reply.opt("ok") == true)
            val code = reply.opt("code")
            if (lookupReply) check(code == "ok")
            val operation = checkNotNull(reply.optJSONObject("operation"))
            check(operation.integer("id") == key && operation.opt("kind") == kind)
            when (operation.opt("state")) {
                "completed" -> {
                    // A timeout and completion may race. The retained result wins.
                    check(turn == 0 || lookupReply || code == "running" || code == "completed" || code == "closed")
                    val result = checkNotNull(operation.optJSONObject("result"))
                    report(result.describe(change))
                    return
                }
                "pending" -> {
                    check(operation.isNull("result") && (turn == 0 || lookupReply || code == "running"))
                    if (turn == 0) report("accepted as operation #$key")
                }
                else -> error("Invalid operation state")
            }
            val remaining = WATCH_MS - (nowMs() - start)
            if (remaining <= 0 || turn == MAX_WAITS) {
                report("operation #$key still pending")
                return
            }
            if (!current()) return
            val query = JSONObject().put("service", instance).put("operation", key)
            lookupReply = false
            reply = try {
                request(query.put("command", "operation_wait").put("timeout_ms", minOf(WAIT_MS, remaining)))
            } catch (lost: IOException) {
                // The submission was acknowledged. Read that same result once
                // on a fresh socket without repeating the original mutation.
                if (!current()) return
                if (lookedUp || nowMs() - start >= WATCH_MS) throw lost
                lookedUp = true
                lookupReply = true
                request(JSONObject().put("command", "operation_get").put("service", instance).put("operation", key))
            }
        }
    }

    private fun JSONObject.describe(change: LocalChange): String = when (opt("outcome")) {
        "connected" -> {
            check(change == LocalChange.Reconnect)
            val generation = checkNotNull(integer("generation")?.takeIf { it in 1L until (1L shl 53) })
            "connected on generation $generation"
        }
        "common_committed" -> {
            check(change is LocalChange.Tune)
            val epoch = checkNotNull(integer("epoch")?.takeIf { it >= 0 })
            "committed at epoch $epoch"
        }
        "common_refused" -> {
            check(change is LocalChange.Tune)
            "refused (${reason("reason")})"
        }
        "cancelled" -> "cancelled"
        "failed" -> "failed (${reason("error_kind")})"
        else -> "outcome unknown"
    }

    private fun JSONObject.reason(name: String): String =
        (opt(name) as? String)?.takeIf { CODE.matches(it) } ?: "unspecified"

    // Same inline contract as OperationReply::confirms_hub_tuning, scoped
    // to the generation from which this client obtained its request key.
    private fun JSONObject.confirmsHubSetting(wanted: TuningSettingSnapshot, generation: Long?): Boolean {
        val status = optJSONObject("status") ?: return false
        val observation = status.optJSONObject("observation") ?: return false
        val hub = observation.optJSONObject("hub") ?: return false
        return generation != null && generation > 0 && status.integer("generation") == generation &&
            status.opt("phase") == "connected" && observation.opt("phase") != "stopped" &&
            hub.opt("role") == "hub-client" && hub.isNull("exit_reason") &&
            LocalApiV5Codec.parseTuning(this)?.current == wanted
    }

    private companion object {
        val CODE = Regex("[a-zA-Z0-9_]{1,64}")
        const val WAIT_MS = 2_000L
        const val WATCH_MS = 125_000L
        const val MAX_WAITS = 64
    }
}
