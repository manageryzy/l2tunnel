package dev.l2tunnel.android

import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class StickyProfileTest {
    @get:Rule val profiles = TemporaryFolder()
    private val connected = LocalApiV5Codec.parseStatus(
        JSONObject().put("ok", true).put("status", JSONObject().put("phase", "connected")),
    )

    @Test
    fun restoreWaitsForTheLinkWithinOneWindowAndHonorsStopOrRevoke() = runBlocking {
        var now = 0L
        assertTrue(awaitRestoreNetwork({ true }, { now >= 2_400L }, { now }) { now += it })
        assertEquals(2_400L, now)
        now = 0L
        assertFalse(awaitRestoreNetwork({ true }, { false }, { now }) { now += it })
        assertEquals(30_000L, now)
        var current = true
        assertFalse(awaitRestoreNetwork({ current }, { false }, { now }) { current = false })
        current = true
        assertFalse(awaitRestoreNetwork({ current }, { current = false; true }, { now }))
    }

    @Test
    fun restartUsesTheConfirmedProfileOnceEvenIfSelectionChanged() {
        val running = profiles.newFolder("work-vpn")
        StickyProfile(profiles.root).observe(running, connected) { true }
        profiles.newFolder("default")
        profiles.newFile(".active_profile").writeText("default")
        assertEquals(running, StickyProfile(profiles.root).take())
        assertNull(StickyProfile(profiles.root).take())
    }

    @Test
    fun stopOrRevokeWinsAgainstLatePoll() {
        val running = profiles.newFolder("work-vpn")
        val hint = StickyProfile(profiles.root)
        hint.observe(running, connected) { true }
        hint.clear()
        hint.observe(running, connected) { false }
        assertNull(StickyProfile(profiles.root).take())
        var current = true
        hint.observe(running, connected) { current.also { current = false } }
        assertNull(StickyProfile(profiles.root).take())
    }

    @Test
    fun liveRecoveryKeepsTheProfileButAuthenticationFailureDisarmsIt() {
        val running = profiles.newFolder("work-vpn")
        val hint = StickyProfile(profiles.root)
        val auth = connected.copy(phase = "authenticating")
        val failed = connected.copy(phase = "failed", setupFailure = "Authentication failed.")
        hint.observe(running, auth) { true }
        hint.observe(running, failed) { true }
        assertNull(StickyProfile(profiles.root).take())
        hint.observe(running, connected) { true }
        hint.observe(running, auth.copy(recovery = RecoverySnapshot(true, 2, 8, "peer_timeout", null, 0))) { true }
        assertEquals(running, hint.take())
        hint.observe(running, connected) { true }
        hint.observe(running, failed) { true }
        assertNull(StickyProfile(profiles.root).take())
    }

    @Test
    fun noFallbackOnRemovedUntrustedOrMissingProfile() {
        val hint = StickyProfile(profiles.root)
        val running = profiles.newFolder("work")
        profiles.newFolder("default")
        hint.observe(running, connected) { true }
        running.delete()
        assertNull(hint.take())
        for (id in listOf("../default", "DEFAULT", ".", "", "a".repeat(41))) {
            File(profiles.root, ".running_profile").writeText(id)
            assertNull(hint.take())
        }
        hint.observe(profiles.root.parentFile!!, connected) { true }
        assertNull(hint.take())
    }
}
