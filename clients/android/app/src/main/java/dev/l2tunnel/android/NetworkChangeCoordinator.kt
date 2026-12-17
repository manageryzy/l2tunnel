package dev.l2tunnel.android

/** A failed setup may retain the previous terminal reason. Only CL-38 exhaustion on a
 * transport outage, with an actual exhausted retry record, can re-arm on a fresh link. */
internal fun ServiceStatusSnapshot.exhaustedOffline(): Boolean {
    val episode = recovery ?: return false
    return phase == "failed" && setupFailure == null && terminalReason == "recovery_exhausted" &&
        !episode.active && episode.attempt > 0 && episode.attempt == episode.maxAttempts &&
        episode.reason in setOf("peer_closed", "peer_timeout", "io_error")
}

internal fun ServiceStatusSnapshot.canReconnectAutomatically(): Boolean =
    ok && service != null && nextRequestKey != null && !operationPending &&
        recovery?.active != true && setupFailure == null &&
        ((phase == "connected" && generation != null) ||
            (exhaustedOffline() && (generation != null || hubSession)))

/**
 * One instance per native owner. Physical network callbacks only record edges, including
 * outages shorter than the status poll. The IO poll owns all recovery decisions (CL-30).
 */
internal class NetworkChangeCoordinator(
    private val debounceMs: Long = 1_500L,
    private val windowMs: Long = 300_000L,
    private val maxReconnectsPerWindow: Int = 6,
    private val bestOnly: Boolean = true,
) {
    private class Link {
        var wasValidated = false
        var available = false
        var blocked = false
        val usable get() = available && !blocked
    }

    private val links = linkedMapOf<Long, Link>()
    private var networkId: Long? = null
    private var seenNetwork = false
    private var idle = false
    private var lastSuspendMs: Long? = null
    private var confirmedService: String? = null
    private var confirmedGeneration: Long? = null
    private var pending = false
    private var checkingSince: Long? = null
    private var received: Long? = null
    private val recentTriggers = ArrayDeque<Long>()

    @Synchronized
    fun onCapabilities(id: Long, internet: Boolean, validated: Boolean) {
        if (!internet) {
            onNetworkLost(id)
            return
        }
        if (bestOnly && id !in links) links.clear()
        val link = links.getOrPut(id) { Link() }
        // A private link need not pass an Internet probe. After it does, loss of
        // validation signals a same-handle outage until validation returns.
        link.wasValidated = link.wasValidated || validated
        link.available = !link.wasValidated || validated
        selectLink()
    }

    @Synchronized
    fun onNetworkLost(id: Long) {
        if (links.remove(id) != null) selectLink()
    }

    @Synchronized
    fun onBlocked(id: Long, isBlocked: Boolean) {
        val link = links[id] ?: return
        link.blocked = isBlocked
        selectLink()
    }

    private fun selectLink() {
        // API 26–30 reports every matching network. A standby appearing or
        // disappearing must not displace a usable link or consume a retry.
        if (links[networkId]?.usable == true) return
        val previous = networkId
        networkId = links.entries.firstOrNull { it.value.usable }?.key
        if (previous != networkId && seenNetwork) markChange()
        if (networkId != null) seenNetwork = true
    }

    private fun markChange() {
        pending = true
        checkingSince = null
    }

    @Synchronized
    fun online(): Boolean = networkId != null && !idle

    /** Both clocks are monotonic. Their difference grows only while the device is suspended. */
    @Synchronized
    fun shouldReconnect(
        status: ServiceStatusSnapshot,
        nowMs: Long,
        suspendedMs: Long,
        deviceIdle: Boolean,
        receivedPackets: Long?,
    ): Boolean {
        val slept = lastSuspendMs?.let { suspendedMs - it >= 5_000L } == true
        lastSuspendMs = suspendedMs
        if (slept || idle != deviceIdle) markChange()
        idle = deviceIdle
        if (!status.ok) return false
        if (status.recovery?.active == true || status.operationPending) {
            // The native owner has its own bounded recovery. Never start a parallel round.
            pending = false
            checkingSince = null
            return false
        }
        // Hub deliberately omits generation when detached. Only an observed connection
        // on this same v5 service can authorize recovery of that exhausted episode.
        val sameOwner = confirmedService == status.service && confirmedGeneration != null &&
            (confirmedGeneration == status.generation || status.hubSession && status.generation == null)
        if (!status.canReconnectAutomatically() || !sameOwner) {
            confirmedService = status.service
            confirmedGeneration = if (status.phase == "connected") status.generation else null
            pending = false
            checkingSince = null
            return false
        }
        if (!pending || !online()) return false
        if (status.phase == "connected") {
            // A live session can survive sleep. Give its ordinary heartbeat a chance to
            // arrive before disrupting it, measuring progress only after the wake edge.
            if (receivedPackets == null) {
                // An unavailable or mismatched meter is not evidence of a stale session.
                checkingSince = null
                return false
            }
            val since = checkingSince
            if (since == null) {
                checkingSince = nowMs
                received = receivedPackets
                return false
            }
            if (received != receivedPackets) {
                pending = false
                checkingSince = null
                return false
            }
            // A default Hub keepalive can be 15 seconds apart.
            val graceMs = if (status.hubSession) 18_000L else 6_000L
            if (nowMs - since < graceMs) return false
        }
        pending = false
        checkingSince = null
        pruneWindow(nowMs)
        if (recentTriggers.size >= maxReconnectsPerWindow ||
            recentTriggers.lastOrNull()?.let { nowMs - it < debounceMs } == true
        ) return false
        recentTriggers.addLast(nowMs)
        return true
    }

    @Synchronized
    fun remainingBudget(nowMs: Long): Int {
        pruneWindow(nowMs)
        return (maxReconnectsPerWindow - recentTriggers.size).coerceAtLeast(0)
    }

    private fun pruneWindow(nowMs: Long) {
        while (recentTriggers.isNotEmpty() && nowMs - recentTriggers.first() >= windowMs) {
            recentTriggers.removeFirst()
        }
    }
}
