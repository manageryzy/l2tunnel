package dev.l2tunnel.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class SetupFailureDiagnosticsTest {
    private class Trace {
        val service = "0011223344556677"
        private fun reply() = JSONObject().put("version", 5).put("service", service).put("ok", true).put("code", "ok")
        val status = reply().put("status", JSONObject("""{"phase":"failed","event_cursor":19,"next_request_key":88}"""))
        val events = reply().put("events", JSONObject(
            """
            {"gap":false,"next":19,"events":[
              {"sequence":18,"event":{"type":"operation_completed","operation":6,"outcome":"failed"}},
              {"sequence":19,"event":{"type":"lifecycle","phase":"failed","operation":null}}
            ]}
            """.trimIndent(),
        ))
        val operation = reply().put("operation", JSONObject(
            """
            {"id":6,"kind":"connect","state":"completed",
             "setup":{"stage":"admission","outcome":"failed","elapsed_micros":1350900,
                      "failure":"timed_out:Runtime(AdmissionAttempts)"},
             "result":{"outcome":"failed","error_kind":"timed_out"}}
            """.trimIndent(),
        ))
        val op = operation.getJSONObject("operation")
        val setup = op.getJSONObject("setup")
        val commands = mutableListOf<JSONObject>()
        val diagnostics = SetupFailureDiagnostics { action ->
            commands.add(action)
            when (action.getString("command")) {
                "events" -> events
                "operation_get" -> operation
                else -> error("Unexpected command")
            }
        }
        fun read() = diagnostics.describe(status)
    }

    @Test
    fun exactFailedOperationIsReadOnceEvenWhenStatusRepeats() {
        val trace = Trace()
        repeat(5) {
            assertEquals("Setup #6 failed during admission after 1350 ms. Admission retries were exhausted.", trace.read())
        }
        assertEquals(listOf("events", "operation_get"), trace.commands.map { it.getString("command") })
        trace.commands.forEach { assertEquals(trace.service, it.getString("service")) }
        val page = trace.commands.first()
        assertEquals(17L, page.getLong("after"))
        assertEquals(2, page.getInt("limit"))
        assertEquals(0, page.getInt("timeout_ms"))
        assertEquals(6L, trace.commands.last().getLong("operation"))
    }

    @Test
    fun refusesStaleOrInconsistentEvidence() {
        val changes = listOf<Trace.() -> Unit>(
            { status.put("version", 4) },
            { status.getJSONObject("status").put("phase", "connected") },
            { status.getJSONObject("status").put("event_cursor", 19.5) },
            { events.put("service", "1111222233334444") },
            { events.getJSONObject("events").put("gap", true) },
            { events.getJSONObject("events").put("next", 20) },
            { events.getJSONObject("events").getJSONArray("events").getJSONObject(0).put("sequence", 17) },
            { events.getJSONObject("events").getJSONArray("events").getJSONObject(1)
                .getJSONObject("event").put("phase", "connected") },
            { operation.put("service", "1111222233334444") },
            { operation.put("ok", false).put("code", "expired") },
            { op.put("id", 7) },
            { op.put("id", "6") },
            { op.put("kind", "disconnect") },
            { op.put("state", "pending") },
            { op.getJSONObject("result").put("outcome", "cancelled") },
            { setup.put("outcome", "ready") },
            { setup.put("failure", "permission_denied:Runtime(Authentication)") },
        )
        changes.forEachIndexed { index, mutate ->
            assertNull("Inconsistent response $index", Trace().apply(mutate).read())
        }
    }

    @Test
    fun retryExhaustionAfterChallengeDoesNotBlameCredentialsOrTheVpnPermission() {
        // Actual v5 result when a new listener no longer recognizes the outstanding cookie.
        val trace = Trace()
        trace.setup.put("stage", "noise").put("elapsed_micros", 16_919_480)
            .put("failure", "permission_denied:Runtime(AdmissionAttempts)")
        trace.op.getJSONObject("result").put("error_kind", "permission_denied")
        assertEquals(
            "Setup #6 failed during the Noise handshake after 16919 ms. Admission retries were exhausted.",
            trace.read(),
        )
    }

    @Test
    fun aNewServiceWithTheSameCursorRequiresItsOwnReconnectResult() {
        val trace = Trace()
        assertTrue(checkNotNull(trace.read()).contains("admission"))
        for (reply in listOf(trace.status, trace.events, trace.operation)) reply.put("service", "1111222233334444")
        trace.op.put("kind", "reconnect")
        trace.setup.put("stage", "attachment").put("failure", "timed_out:OriginalDeadline")
        val detail = checkNotNull(trace.read())
        assertTrue(detail.contains("interface attachment"))
        assertTrue(detail.contains("setup deadline expired"))
        assertEquals(4, trace.commands.size)
    }

    @Test
    fun unknownProvenanceAndFailedLookupsNeverExposeRawTextOrInferTimeouts() {
        val trace = Trace()
        trace.setup.put("failure", "timed_out:private provider message")
        val detail = checkNotNull(trace.read())
        assertFalse(detail.contains("private"))
        assertFalse(detail.contains("timed"))
        assertFalse(detail.contains("deadline"))
        var reads = 0
        val lost = SetupFailureDiagnostics {
            reads++
            if (reads == 1) trace.events else throw IOException("private provider message")
        }
        repeat(4) { assertNull(lost.describe(trace.status)) }
        assertEquals(2, reads)
    }
}
