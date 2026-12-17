package dev.l2tunnel.android

import org.json.JSONObject

/** Called by the IO status poller. Read at most one event pair and one retained operation per failure. */
internal class SetupFailureDiagnostics(private val request: (JSONObject) -> JSONObject) {
    private var lastFailure: Pair<String, Long>? = null
    private var detail: String? = null

    @Synchronized
    fun describe(reply: JSONObject): String? {
        val service = (reply.opt("service") as? String)?.takeIf(LOCAL_SERVICE_ID::matches) ?: return null
        val status = reply.optJSONObject("status") ?: return null
        if (!reply.matches(service) || status.opt("phase") != "failed" || !status.isNull("operation")) return null
        val cursor = status.integer("event_cursor")?.takeIf { it >= 2 } ?: return null
        val failure = service to cursor
        if (failure != lastFailure) {
            lastFailure = failure
            detail = try {
                lookup(service, cursor)
            } catch (_: Exception) {
                // A lost or retired observation cannot identify a setup cause.
                null
            }
        }
        return detail
    }

    private fun JSONObject.matches(service: String): Boolean =
        opt("version") == LocalApiV5Codec.VERSION && opt("ok") == true &&
            opt("code") == "ok" && opt("service") == service

    private fun lookup(service: String, cursor: Long): String? {
        // The v5 owner records completion immediately before the resulting lifecycle event.
        // Read that exact pair even if the regular event poll already consumed it.
        val page = request(
            JSONObject().put("command", "events").put("service", service)
                .put("after", cursor - 2).put("limit", 2).put("timeout_ms", 0),
        )
        if (!page.matches(service)) return null
        val batch = page.optJSONObject("events") ?: return null
        if (batch.opt("gap") != false || batch.integer("next") != cursor) return null
        val rows = batch.optJSONArray("events") ?: return null
        if (rows.length() != 2) return null
        val completed = rows.optJSONObject(0)?.takeIf { it.integer("sequence") == cursor - 1 }
            ?.optJSONObject("event") ?: return null
        val lifecycle = rows.optJSONObject(1)?.takeIf { it.integer("sequence") == cursor }
            ?.optJSONObject("event") ?: return null
        if (lifecycle.opt("type") != "lifecycle" || lifecycle.opt("phase") != "failed" ||
            !lifecycle.isNull("operation") || completed.opt("type") != "operation_completed" ||
            completed.opt("outcome") != "failed"
        ) return null
        val id = completed.integer("operation")?.takeIf { it in 1L until (1L shl 52) } ?: return null
        val reply = request(JSONObject().put("command", "operation_get").put("service", service).put("operation", id))
        if (!reply.matches(service)) return null
        val op = reply.optJSONObject("operation") ?: return null
        if (op.integer("id") != id || op.opt("state") != "completed" ||
            (op.opt("kind") != "connect" && op.opt("kind") != "reconnect")
        ) return null
        val setup = op.optJSONObject("setup") ?: return null
        val result = op.optJSONObject("result") ?: return null
        if (setup.opt("outcome") != "failed" || result.opt("outcome") != "failed") return null
        val kind = result.opt("error_kind") as? String ?: return null
        val failure = setup.opt("failure") as? String ?: return null
        if (kind.isBlank() || !failure.startsWith("$kind:")) return null
        val elapsed = setup.integer("elapsed_micros")?.takeIf { it >= 0 } ?: return null
        val stage = when (setup.opt("stage")) {
            "accepted" -> "startup"
            "socket_bind" -> "socket binding or protection"
            "socket_connect" -> "socket connection"
            "admission_owner", "admission" -> "admission"
            "configuration" -> "configuration"
            "noise" -> "the Noise handshake"
            "membership" -> "membership verification"
            "attachment" -> "interface attachment"
            "driver_readiness", "ready_publication" -> "runtime startup"
            else -> return null
        }
        // Only render known categories. Error text, addresses and provider details stay out of the UI.
        val cause = when (failure.substringAfter(':')) {
            "OriginalDeadline", "Runtime(OriginalDeadline)" -> "The setup deadline expired."
            "Runtime(BootstrapDeadline)" -> "The bootstrap deadline expired."
            "Runtime(MembershipDeadline)" -> "The membership deadline expired."
            "Runtime(AdmissionAttempts)" -> "Admission retries were exhausted."
            "Runtime(BootstrapAttempts)" -> "Bootstrap retries were exhausted."
            "Runtime(JoiningAttempts)" -> "Join retries were exhausted."
            "Runtime(Authentication)" -> "Authentication failed."
            "Runtime(Configuration)" -> "The configuration was rejected."
            "Runtime(Protocol)" -> "Protocol validation failed."
            "ReadinessEnded" -> "The runtime stopped before it was ready."
            "LocalIo", "Runtime(LocalIo)" -> "A local I/O operation failed."
            else -> "No further cause was confirmed."
        }
        val duration = if (elapsed < 1000) "less than 1 ms" else "${elapsed / 1000} ms"
        return "Setup #$id failed during $stage after $duration. $cause"
    }
}
