package dev.l2tunnel.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkChangeCoordinatorTest {
    private val connected = LocalApiV5Codec.parseStatus(
        JSONObject().put("ok", true).put("service", "0123456789abcdef")
            .put("status", JSONObject().put("generation", 4).put("phase", "connected").put("next_request_key", 5)),
    )
    private val exhausted = connected.copy(
        phase = "failed",
        terminalReason = "recovery_exhausted",
        recovery = RecoverySnapshot(false, 8, 8, "peer_timeout", null, 0L),
    )

    private fun NetworkChangeCoordinator.poll(
        now: Long,
        status: ServiceStatusSnapshot = connected,
        asleep: Long = 0L,
        idle: Boolean = false,
        received: Long? = 10L,
    ) = shouldReconnect(status, now, asleep, idle, received)

    private fun online(): NetworkChangeCoordinator = NetworkChangeCoordinator().also {
        it.onCapabilities(100, internet = true, validated = true)
        assertFalse(it.poll(0))
    }

    @Test
    fun unvalidatedWifiCanRecoverAStaleHubAfterDozeEvenWithAnExcludedVpn() {
        val hub = connected.copy(hubSession = true)
        val coord = NetworkChangeCoordinator()
        coord.onCapabilities(115, internet = true, validated = false)
        coord.onCapabilities(116, internet = false, validated = true)
        assertTrue(coord.online())
        assertFalse(coord.poll(0, hub, received = 41))
        assertFalse(coord.poll(5_000, hub, idle = true, received = 41))
        assertFalse(coord.poll(20_000, hub, received = 41))
        assertFalse(coord.poll(37_999, hub, received = 41))
        assertTrue(coord.poll(38_000, hub, received = 41))
        assertFalse(coord.poll(58_000, hub, received = 41))
    }

    @Test
    fun olderAndroidTracksStandbyWithoutTriggeringAnUnnecessaryHandoff() {
        val coord = NetworkChangeCoordinator(bestOnly = false)
        coord.onCapabilities(100, true, true)
        assertFalse(coord.poll(0))
        coord.onCapabilities(200, true, true)
        coord.onCapabilities(300, true, false)
        coord.onNetworkLost(300)
        assertFalse(coord.poll(2_000, exhausted))
        coord.onNetworkLost(100)
        assertTrue(coord.online())
        assertTrue(coord.poll(4_000, exhausted))
        coord.onNetworkLost(200)
        assertFalse(coord.online())
        assertFalse(coord.poll(6_000, exhausted))
    }

    @Test
    fun debouncesTransitionsAndEnforcesSlidingWindowBudget() {
        val coord = NetworkChangeCoordinator(windowMs = 60_000L, maxReconnectsPerWindow = 2)
        coord.onCapabilities(100, true, true)
        assertFalse(coord.poll(0))
        fun change(now: Long, network: Long): Boolean {
            coord.onCapabilities(network, true, true)
            return coord.poll(now, exhausted)
        }
        assertFalse(change(5_000, 100))
        assertTrue(change(10_000, 200))
        assertEquals(1, coord.remainingBudget(10_000))
        assertFalse(change(11_000, 300))
        assertTrue(change(13_000, 400))
        assertEquals(0, coord.remainingBudget(13_000))
        assertFalse(change(20_000, 500))
        assertTrue(change(75_000, 600))
    }

    @Test
    fun lossBlockedAndValidationOutagesRecoverOnTheSameHandleOnceOnline() {
        val coord = online()
        coord.onNetworkLost(100)
        assertFalse(coord.poll(1_000, exhausted))
        coord.onCapabilities(100, true, true)
        assertTrue(coord.poll(2_000, exhausted))
        assertFalse(coord.poll(4_000, exhausted))
        coord.onBlocked(100, true)
        assertFalse(coord.poll(5_000, exhausted))
        coord.onBlocked(100, false)
        assertTrue(coord.poll(6_000, exhausted))
        coord.onCapabilities(100, true, false)
        assertFalse(coord.poll(7_000, exhausted))
        coord.onCapabilities(100, true, true)
        assertTrue(coord.poll(8_000, exhausted))
    }

    @Test
    fun detachedHubCanRecoverWithoutGenerationOnlyAfterAConnectionToTheSameService() {
        // Android Hub deliberately removes generation/observation.hub while disconnected.
        val detached = LocalApiV5Codec.parseStatus(
            JSONObject().put("ok", true).put("service", connected.service)
                .put("status", JSONObject().put("phase", "failed").put("next_request_key", 5)
                    .put("terminal_reason", "recovery_exhausted")
                    .put("observation", JSONObject().put("requested_carrier", "quic-like"))
                    .put("recovery", JSONObject().put("active", false).put("attempt", 8)
                        .put("max_attempts", 8).put("reason", "peer_closed"))),
        )
        val hub = connected.copy(hubSession = true)
        val coord = NetworkChangeCoordinator()
        coord.onCapabilities(100, true, true)
        coord.onCapabilities(200, true, true)
        assertFalse(coord.poll(0, detached))
        assertFalse(coord.poll(1_000, hub))
        coord.onNetworkLost(200)
        assertFalse(coord.poll(2_000, detached.copy(recovery = detached.recovery!!.copy(active = true))))
        assertFalse(coord.poll(3_000, detached))
        coord.onCapabilities(200, true, true)
        assertTrue(coord.poll(4_000, detached))
        assertFalse(coord.poll(5_000, detached))
        coord.onCapabilities(300, true, true)
        assertFalse(coord.poll(6_000, detached.copy(service = "1111111111111111")))
    }

    @Test
    fun hubKeepsItsDefaultFifteenSecondHeartbeatGraceAfterWake() {
        val hub = connected.copy(hubSession = true)
        val coord = online()
        assertFalse(coord.poll(10_000, hub, asleep = 8_000))
        assertFalse(coord.poll(17_000, hub, asleep = 8_000))
        assertFalse(coord.poll(25_000, hub, asleep = 8_000, received = 12))
        assertFalse(coord.poll(35_000, hub, asleep = 8_000, received = 12))
        assertEquals(6, coord.remainingBudget(35_000))
    }

    @Test
    fun healthyTunnelSurvivesSleepAndNewNetworkWithoutReconnect() {
        val coord = online()
        assertFalse(coord.poll(10_000, asleep = 8_000))
        assertFalse(coord.poll(12_000, asleep = 8_000, received = 11))
        assertFalse(coord.poll(20_000, asleep = 8_000, received = 11))
        coord.onCapabilities(200, true, false)
        coord.onNetworkLost(100)
        assertTrue(coord.online())
        assertFalse(coord.poll(23_000, asleep = 8_000, received = 11))
        assertFalse(coord.poll(30_000, asleep = 8_000, received = 12))
        assertEquals(6, coord.remainingBudget(30_000))
    }

    @Test
    fun unavailableTelemetryDoesNotProveAConnectedTunnelIsStale() {
        val coord = online()
        coord.onCapabilities(200, true, true)
        assertFalse(coord.poll(1_000))
        assertFalse(coord.poll(10_000, received = null))
        assertFalse(coord.poll(20_000, received = null))
        assertFalse(coord.poll(30_000))
        assertFalse(coord.poll(35_000, received = 11))
        assertEquals(6, coord.remainingBudget(35_000))
    }

    @Test
    fun staleTunnelAfterSuspendOrDozeGetsOneBoundedReconnectPerWake() {
        val coord = online()
        assertFalse(coord.poll(21_000, asleep = 20_000))
        assertFalse(coord.poll(26_999, asleep = 20_000))
        assertTrue(coord.poll(27_000, asleep = 20_000))
        assertFalse(coord.poll(40_000, asleep = 20_000))
        assertFalse(coord.poll(41_000, asleep = 20_000, idle = true))
        assertFalse(coord.poll(50_000, asleep = 20_000, idle = true))
        assertFalse(coord.poll(51_000, asleep = 20_000))
        assertTrue(coord.poll(57_000, asleep = 20_000))
        assertFalse(coord.poll(65_000, asleep = 20_000))
    }

    @Test
    fun liveNativeRecoveryOrNewGenerationCancelsTheOldWake() {
        val coord = online()
        coord.onNetworkLost(100)
        coord.onCapabilities(100, true, true)
        val recovering = exhausted.copy(recovery = exhausted.recovery!!.copy(active = true))
        assertFalse(coord.poll(5_000, recovering))
        assertFalse(coord.poll(10_000, exhausted))
        assertFalse(coord.poll(11_000, connected.copy(generation = 6)))
        coord.onCapabilities(200, true, true)
        assertFalse(coord.poll(12_000, connected.copy(generation = 7)))
        assertFalse(coord.poll(20_000, connected.copy(generation = 7)))
        assertEquals(6, coord.remainingBudget(20_000))
    }

    @Test
    fun noAutomaticReconnectOnStartupAuthenticationFailureOrExplicitShutdown() {
        val initial = NetworkChangeCoordinator()
        initial.onCapabilities(100, true, true)
        assertFalse(initial.poll(0, connected.copy(phase = "authenticating")))
        initial.onCapabilities(200, true, true)
        assertFalse(initial.poll(1_000, exhausted))
        for (status in listOf(
            exhausted.copy(setupFailure = "Authentication failed"),
            exhausted.copy(terminalReason = "permission_denied"),
            exhausted.copy(recovery = exhausted.recovery!!.copy(attempt = 0)),
            exhausted.copy(recovery = exhausted.recovery!!.copy(reason = "lease_expired")),
            exhausted.copy(recovery = null),
            connected.copy(phase = "stopping"),
            connected.copy(phase = "disconnected"),
            connected.copy(operationPending = true),
        )) {
            val coord = online()
            coord.onCapabilities(200, true, true)
            assertFalse(coord.poll(5_000, status))
            assertFalse(coord.poll(20_000, status))
            assertFalse(coord.poll(30_000, exhausted))
        }
    }
}
