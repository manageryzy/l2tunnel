package dev.l2tunnel.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class LocalChangesTest {
    private val examples = checkNotNull(javaClass.getResourceAsStream("/local-changes-v5.json")).use {
        JSONObject(it.bufferedReader().readText())
    }

    private class Trace(val example: JSONObject) {
        val accepted = example.getJSONObject("accepted")
        val completed = example.getJSONObject("completed")
        val status = JSONObject().put("ok", true).put("version", 5)
            .put("service", accepted.getString("service"))
            .put("status", JSONObject().put("generation", 1).put("next_request_key", example.getJSONObject("submit").getLong("request_key")))
        val messages = mutableListOf<String>()
        val commands = mutableListOf<String>()
        var current = true
        var now = 0L
        var wait: () -> JSONObject = { completed }
        var lookup: () -> JSONObject = { completed.put("code","ok") }
        val client = LocalChanges({ action ->
            val command = action.getString("command")
            commands.add(command)
            when (command) {
                "status" -> status
                "operation_get" -> {
                    assertEquals(accepted.getString("service"), action.getString("service"))
                    assertEquals(accepted.getJSONObject("operation").getLong("id"), action.getLong("operation"))
                    assertTrue(!action.has("timeout_ms"))
                    lookup()
                }
                "operation_wait" -> {
                    assertTrue(action.toString(), example.getJSONObject("wait").similar(action))
                    wait()
                }
                else -> {
                    assertTrue(action.toString(), example.getJSONObject("submit").similar(action))
                    accepted
                }
            }
        }, { now })

        fun run(change: LocalChange = LocalChange.Reconnect) {
            client.run(change, { current }, messages::add)
        }
    }

    private fun reconnect() = Trace(JSONObject(examples.getJSONObject("reconnect").toString()))

    @Test
    fun wakeReconnectRequiresTheSameIdleServiceGenerationAndRequestKey() {
        fun attempt(mutate: (JSONObject) -> Unit): List<String> {
            val trace = reconnect()
            trace.status.getJSONObject("status").put("phase", "connected")
            val expected = LocalApiV5Codec.parseStatus(trace.status)
            mutate(trace.status)
            trace.client.reconnectIfCurrent(expected, { true }, trace.messages::add)
            return trace.commands
        }
        assertEquals(listOf("status", "reconnect", "operation_wait"), attempt {})
        assertEquals(listOf("status"), attempt { it.put("service", "eeeeeeeeeeeeeeee") })
        assertEquals(listOf("status"), attempt { it.getJSONObject("status").put("generation", 9) })
        assertEquals(listOf("status"), attempt { it.getJSONObject("status").put("next_request_key", 999) })
        assertEquals(listOf("status"), attempt { it.getJSONObject("status").put("operation", 7) })
        assertEquals(listOf("status"), attempt { it.getJSONObject("status").put("phase", "failed") })
        assertEquals(listOf("status"), attempt {
            it.getJSONObject("status").put("recovery", JSONObject().put("active", true))
        })
    }

    @Test
    fun reconnectFollowsSameKeyAcrossTimeoutAndIdleConnect() {
        for (kind in listOf("connect", "reconnect")) {
            val trace = reconnect()
            trace.accepted.getJSONObject("operation").put("kind", kind)
            trace.completed.getJSONObject("operation").put("kind", kind)
            trace.wait = {
                trace.wait = { trace.completed }
                trace.accepted.put("code", "running")
            }
            trace.run()
            assertEquals(listOf("status", "reconnect", "operation_wait", "operation_wait"), trace.commands)
            assertEquals(listOf("accepted as operation #1", "connected on generation 2"), trace.messages)
        }
    }

    @Test
    fun replayAndTimeoutRaceUseTheRetainedResult() {
        val replay = reconnect()
        replay.accepted.put("operation", replay.completed.getJSONObject("operation"))
        replay.run()
        assertEquals(listOf("status", "reconnect"), replay.commands)
        assertEquals(listOf("connected on generation 2"), replay.messages)
        val timeout = reconnect()
        timeout.completed.put("code", "running")
        timeout.run()
        assertEquals("connected on generation 2", timeout.messages.last())
    }

    @Test
    fun mismatchedOrLostCompletionNeverResubmits() {
        val mutations = listOf<(JSONObject) -> Unit>(
            { it.put("service", "00000000000000ff") },
            { it.put("version", 4) },
            { it.getJSONObject("operation").put("kind", "common_switch") },
            { it.getJSONObject("operation").put("id", 2) },
            { it.getJSONObject("operation").put("id", "1") },
            { it.getJSONObject("operation").remove("result") },
            { it.getJSONObject("operation").getJSONObject("result").put("generation", 1.5) },
        )
        for (mutate in mutations) {
            val trace = reconnect()
            trace.wait = { trace.completed.also(mutate) }
            trace.run()
            assertEquals(listOf("status", "reconnect", "operation_wait"), trace.commands)
            assertEquals("outcome unknown", trace.messages.last())
        }
    }

    @Test
    fun lostWaitOnlyLooksUpTheOriginalOperationOnce() {
        val trace = reconnect()
        trace.wait = { throw IOException("lost wait") }
        trace.run()
        assertEquals(listOf("status", "reconnect", "operation_wait", "operation_get"), trace.commands)
        assertEquals("connected on generation 2", trace.messages.last())
        val lostAgain = reconnect()
        lostAgain.wait = { throw IOException("unreachable") }
        lostAgain.lookup = { lostAgain.accepted.put("code", "ok") }
        lostAgain.run()
        assertEquals(listOf("status", "reconnect", "operation_wait", "operation_get", "operation_wait"), lostAgain.commands)
        assertEquals("outcome unknown", lostAgain.messages.last())
        for (code in listOf("expired", "service_restarted")) {
            val stale = reconnect()
            stale.wait = { stale.completed.put("ok", false).put("code", code) }
            stale.run()
            assertEquals("operation #1 outcome unknown ($code)", stale.messages.last())
        }
    }

    @Test
    fun deadlineBoundsOnlyObservationAndOldSessionsStopReporting() {
        val trace = reconnect()
        trace.wait = {
            trace.now = 125_000
            trace.accepted.put("code", "running")
        }
        trace.run()
        assertEquals("operation #1 still pending", trace.messages.last())
        assertEquals(listOf("status", "reconnect", "operation_wait"), trace.commands)
        val stale = reconnect()
        stale.wait = {
            stale.current = false
            stale.completed
        }
        stale.run()
        assertEquals(listOf("accepted as operation #1"), stale.messages)
    }

    @Test
    fun refusalFailureCancellationAndLegacyAcceptanceStayDistinct() {
        val refused = reconnect()
        refused.accepted.put("ok", false).put("code", "busy")
        refused.run()
        assertEquals(listOf("refused (busy)"), refused.messages)
        for ((outcome, expected) in listOf("cancelled" to "cancelled", "failed" to "failed (timed_out)", "outcome_unknown" to "outcome unknown")) {
            val trace = reconnect()
            trace.completed.getJSONObject("operation").put("result", JSONObject().put("outcome", outcome).put("error_kind", "timed_out"))
            trace.run()
            assertEquals(expected, trace.messages.last())
        }
        val legacy = reconnect()
        legacy.accepted.remove("operation")
        legacy.status.remove("service")
        legacy.accepted.remove("service")
        legacy.run()
        assertEquals(listOf("submitted, completion unavailable"), legacy.messages)
    }

    @Test
    fun commonTuningWaitsForThePeerEpoch() {
        val tune = LocalChange.Tune(TuningSettingSnapshot("3/2", 1600, 1500))
        val trace = Trace(examples.getJSONObject("common"))
        trace.run(tune)
        assertEquals(listOf("status", "tuning_switch", "operation_wait"), trace.commands)
        assertEquals(listOf("accepted as operation #2", "committed at epoch 2"), trace.messages)
        val refusal = Trace(examples.getJSONObject("common"))
        refusal.completed.getJSONObject("operation").getJSONObject("result")
            .put("outcome", "common_refused").put("reason", "PeerBusy")
        refusal.run(tune)
        assertEquals("refused (PeerBusy)", refusal.messages.last())
    }

    @Test
    fun hubTuningRequiresTheSameLiveGenerationAndExactSettings() {
        val mutations = listOf<(JSONObject) -> Unit>(
            { it.getJSONObject("status").put("generation", 2) },
            { it.getJSONObject("status").put("phase", "failed") },
            { it.getJSONObject("status").getJSONObject("observation").getJSONObject("hub").put("role", "hub-server") },
            { it.getJSONObject("status").getJSONObject("observation").getJSONObject("hub").put("exit_reason", "closed") },
            { it.getJSONObject("tuning").getJSONObject("current").put("path_mtu", 1401) },
            { it.remove("tuning") },
            { it.put("operation", JSONObject()) },
        )
        fun run(mutate: (JSONObject) -> Unit): String {
            val hub = JSONObject(examples.getJSONObject("hub").toString())
            val reply = hub.getJSONObject("completed").also(mutate)
            val trace = Trace(hub.put("accepted", reply))
            trace.run(LocalChange.Tune(TuningSettingSnapshot("1/4", 4096, 1400)))
            assertEquals(listOf("status", "tuning_switch"), trace.commands)
            return trace.messages.single()
        }
        assertEquals("confirmed by Hub", run {})
        for (mutation in mutations) assertEquals("outcome unknown", run(mutation))
    }

    @Test
    fun boundsAnImmediateRunningLoopAndReleasesTheObserver() {
        val trace = reconnect()
        trace.wait = { JSONObject(trace.accepted.toString()).put("code", "running") }
        trace.run()
        assertEquals(64, trace.commands.count { it == "operation_wait" })
        assertEquals(1, trace.commands.count { it == "reconnect" })
        assertEquals("operation #1 still pending", trace.messages.last())
        trace.wait = { trace.completed }
        trace.run()
        assertEquals("connected on generation 2", trace.messages.last())
    }

    @Test
    fun simultaneousReconnectCannotStartAnotherWaitAndStaleStatusCannotSubmit() {
        val trace = reconnect()
        trace.wait = {
            trace.run()
            trace.completed
        }
        trace.run()
        assertEquals(listOf("status", "reconnect", "operation_wait"), trace.commands)
        assertEquals("another change is pending", trace.messages[1])
        assertEquals("connected on generation 2", trace.messages.last())

        var active = true
        val calls = mutableListOf<String>()
        val client = LocalChanges({ action ->
            calls.add(action.getString("command"))
            active = false
            trace.status
        })
        client.run(LocalChange.Reconnect, { active }) { throw AssertionError(it) }
        assertEquals(listOf("status"), calls)
    }

    @Test
    fun budgetIsInlineAndUnkeyed() {
        val actions = mutableListOf<JSONObject>()
        val client = LocalChanges({ action ->
            actions.add(action)
            JSONObject().put("ok", true).put("code", "ok").put("version", 5)
        })
        val messages = mutableListOf<String>()
        client.run(LocalChange.Budget(250_000, 125_000), { true }, messages::add)
        assertEquals("acknowledged", messages.single())
        val action = actions.single()
        assertEquals("rate_budget_set", action.getString("command"))
        assertEquals(250_000L, action.getLong("send_rate"))
        assertEquals(125_000L, action.getLong("receive_rate"))
        assertTrue(action.isNull("request_key"))
    }

    @Test
    fun serviceReplacementAndUncertainSubmissionDoNotRepeatTheWrite() {
        val trace = reconnect()
        trace.accepted.put("service", "0123456789abcdef")
        trace.run()
        assertEquals("outcome unknown", trace.messages.single())
        val messages = mutableListOf<String>()
        val calls = mutableListOf<String>()
        val lost = LocalChanges({ action ->
            calls.add(action.getString("command"))
            if (calls.size == 1) trace.status else throw IOException("private path")
        })
        lost.run(LocalChange.Reconnect, { true }, messages::add)
        assertEquals(listOf("status", "reconnect"), calls)
        assertEquals(listOf("outcome unknown"), messages)
    }
}
