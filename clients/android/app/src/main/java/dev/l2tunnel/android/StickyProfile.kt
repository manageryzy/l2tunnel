package dev.l2tunnel.android

import kotlinx.coroutines.delay
import java.io.File
import java.io.IOException

/** Wait only before a cold restore. Never loop a failed authentication or extend its deadline. */
internal suspend fun awaitRestoreNetwork(
    current: () -> Boolean,
    online: () -> Boolean,
    nowMs: () -> Long,
    pause: suspend (Long) -> Unit = { delay(it) },
): Boolean {
    val start = nowMs()
    while (current()) {
        val remaining = 30_000L - (nowMs() - start)
        if (remaining <= 0L) return false
        if (online()) return current()
        pause(minOf(1_200L, remaining))
    }
    return false
}

/** One-shot START_STICKY hint. The profile selected for editing may be a different one. */
internal class StickyProfile(private val root: File) {
    private val marker = File(root, ".running_profile")
    private var remembered: File? = null

    private fun resolve(id: String): File? {
        if (runCatching { ProfileStore.sanitizeProfileId(id) }.getOrNull() != id) return null
        val dir = File(root, id)
        return dir.takeIf { it.isDirectory && it.canonicalFile == File(root.canonicalFile, id) }
    }

    // A stop/revoke racing the IO poll must always win, even if the poll has a connected snapshot.
    @Synchronized
    fun observe(profileDir: File, status: ServiceStatusSnapshot, current: () -> Boolean) {
        if (!current() || !status.ok) return
        if (status.phase != "connected") {
            if (remembered != null && status.recovery?.active != true && !status.exhaustedOffline()) clear()
            return
        }
        if (remembered == profileDir) return
        val temp = File(root, ".running_profile.tmp")
        try {
            if (resolve(profileDir.name) != profileDir) return
            KeystoreSecretStore.writeOwnerOnlyBytes(temp, profileDir.name.toByteArray())
            if (current() && temp.renameTo(marker)) remembered = profileDir
        } catch (_: IOException) {
            // A full disk must not take down a working VPN.
        } finally {
            temp.delete()
        }
    }

    @Synchronized
    fun clear() {
        remembered = null
        marker.delete()
    }

    /** Consume before setup. A crash or authentication failure cannot create a restart loop. */
    @Synchronized
    fun take(): File? {
        remembered = null
        val id = try {
            if (marker.isFile && marker.length() in 1L..40L) marker.readText() else null
        } catch (_: IOException) {
            null
        }
        if (!marker.delete() || id == null) return null
        return try {
            resolve(id)
        } catch (_: IOException) {
            null
        }
    }
}
