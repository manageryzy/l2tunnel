package dev.l2tunnel.android

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import android.util.Log
import rikka.shizuku.Shizuku
import java.io.File
import java.io.IOException
import java.util.ArrayDeque
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** User-selectable privilege elevation backend for root-required Android features (L2 TAP, Fake TCP). */
enum class PrivilegeBackend(val wire: String, val label: String) {
    /** Prefer Shizuku (UID 0 root mode) when authorized, otherwise fall back to `su`. */
    AUTO("auto", "Auto (Shizuku -> su)"),

    /** Explicitly require Shizuku running in Root mode (UID 0). */
    SHIZUKU("shizuku", "Shizuku (Root)"),

    /** Explicitly require a `su` root binary (Magisk / KernelSU / APatch / SuperSU). */
    SU("su", "su (Root)"),
    ;

    companion object {
        fun parse(raw: String?): PrivilegeBackend = when (raw?.trim()?.lowercase()) {
            null, "", "auto" -> AUTO
            "shizuku", "suzuku" -> SHIZUKU
            "su", "root" -> SU
            else -> throw IllegalArgumentException("Unsupported privilege_backend: $raw")
        }
    }
}

/** Resolved effective privilege backend or explicit refusal reason. */
sealed class ResolvedRootBackend {
    data object ShizukuRoot : ResolvedRootBackend()
    data class SuRoot(val suPath: String) : ResolvedRootBackend()
    data class Unavailable(val reason: String) : ResolvedRootBackend()
}

/** Snapshot of detected root privilege capabilities on this device. */
data class PrivilegeStatus(
    val shizukuInstalled: Boolean = false,
    val shizukuBinderAlive: Boolean = false,
    val shizukuPermissionGranted: Boolean = false,
    /** Effective UID reported by Shizuku (`0` = Root, `2000` = ADB shell, `null` = unavailable). */
    val shizukuUid: Int? = null,
    val suAvailable: Boolean = false,
    val suBinaryPath: String? = null,
    /** Detected root manager app name (e.g. `"KernelSU"`, `"APatch"`, `"Magisk"`), if installed. */
    val rootManagerName: String? = null,
    /** Package name of detected root manager app, if installed. */
    val rootManagerPackage: String? = null,
) {
    /** True only when Shizuku is running as Root (UID 0) AND permission has been granted. */
    val shizukuIsRoot: Boolean
        get() = shizukuBinderAlive && shizukuPermissionGranted && shizukuUid == 0

    /** True when Shizuku is reachable, running in Root mode, and awaiting user permission grant. */
    val shizukuNeedsPermission: Boolean
        get() = shizukuBinderAlive && !shizukuPermissionGranted && (shizukuUid == null || shizukuUid == 0)

    /** True when Shizuku is active in ADB/shell mode (UID 2000), which lacks CAP_NET_ADMIN / CAP_NET_RAW. */
    val shizukuIsAdbOnly: Boolean
        get() = shizukuBinderAlive && shizukuUid != null && shizukuUid != 0

    val hasAnyRoot: Boolean
        get() = shizukuIsRoot || suAvailable

    fun resolve(requested: PrivilegeBackend): ResolvedRootBackend = when (requested) {
        PrivilegeBackend.AUTO -> when {
            shizukuIsRoot -> ResolvedRootBackend.ShizukuRoot
            suAvailable && suBinaryPath != null -> ResolvedRootBackend.SuRoot(suBinaryPath)
            shizukuNeedsPermission -> ResolvedRootBackend.Unavailable(
                "Shizuku permission not granted (tap 'Grant Shizuku' or install su root).",
            )
            shizukuIsAdbOnly -> ResolvedRootBackend.Unavailable(
                "Shizuku is running in ADB shell mode (UID $shizukuUid), which cannot open L2 TAP or raw sockets. Start Shizuku with Root or grant su in ${rootManagerName ?: "your root manager"}.",
            )
            rootManagerName != null -> ResolvedRootBackend.Unavailable(
                "$rootManagerName is installed, but Superuser access is not yet granted to l2tunnel. Open $rootManagerName, enable Superuser for l2tunnel, then tap Refresh Root.",
            )
            else -> ResolvedRootBackend.Unavailable(
                "Root privilege required: neither Shizuku (Root UID 0) nor su is available on this device.",
            )
        }

        PrivilegeBackend.SHIZUKU -> when {
            shizukuIsRoot -> ResolvedRootBackend.ShizukuRoot
            !shizukuBinderAlive -> ResolvedRootBackend.Unavailable(
                "Shizuku service is not running. Open Shizuku and start it with Root.",
            )
            !shizukuPermissionGranted -> ResolvedRootBackend.Unavailable(
                "Shizuku permission not granted. Tap 'Grant Shizuku' to authorize l2tunnel.",
            )
            else -> ResolvedRootBackend.Unavailable(
                "Shizuku is running as UID $shizukuUid (ADB shell). L2 TAP and Fake TCP require Shizuku in Root mode (UID 0).",
            )
        }

        PrivilegeBackend.SU -> when {
            suAvailable && suBinaryPath != null -> ResolvedRootBackend.SuRoot(suBinaryPath)
            rootManagerName != null -> ResolvedRootBackend.Unavailable(
                "$rootManagerName detected, but Superuser is not granted to l2tunnel yet. Open $rootManagerName -> Superuser -> enable l2tunnel.",
            )
            else -> ResolvedRootBackend.Unavailable(
                "su root binary not available or root access denied (Magisk / KernelSU / APatch required).",
            )
        }
    }

    fun summaryLabel(): String = when {
        shizukuIsRoot && suAvailable -> "Root ready: Shizuku (UID 0) & su"
        shizukuIsRoot -> "Root ready: Shizuku (UID 0)"
        suAvailable -> "Root ready: su (${suBinaryPath ?: "su"})"
        shizukuNeedsPermission -> "Shizuku detected — tap Grant Permission"
        shizukuIsAdbOnly -> "Shizuku is ADB (UID $shizukuUid) — Root (UID 0) required for L2/Fake TCP"
        rootManagerName != null -> "$rootManagerName detected — grant Superuser to l2tunnel, then tap Refresh Root"
        shizukuInstalled -> "Shizuku installed (service stopped); no su detected"
        else -> "No root backend detected (standard L3 TUN works unprivileged)"
    }
}

// The app closes the monitor before calling stop. Give the native owner
// time to release its session, routes and socket within the old 1.5 s cap.
internal fun Process.stopNativeOwner(): Int {
    try {
        if (!waitFor(1000L, TimeUnit.MILLISECONDS)) {
            destroy()
            if (!waitFor(250L, TimeUnit.MILLISECONDS)) {
                destroyForcibly()
                if (!waitFor(250L, TimeUnit.MILLISECONDS)) return -1
            }
        }
        return exitValue()
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    } catch (_: Exception) {
        // A failed wait must not leave the supervised process running.
    }
    runCatching { destroyForcibly() }
    return -1
}

/** Unified lifecycle handle for unprivileged, `su`, and Shizuku-hosted native service processes. */
interface ManagedNativeProcess {
    val backendLabel: String
    val isPrivileged: Boolean
    fun isAlive(): Boolean
    fun waitForExit(): Int
    fun drainOutputLines(): List<String>
    fun stop()
}

/** Standard unprivileged app-UID child process (`VpnService` TUN mode). */
class UnprivilegedNativeProcess(
    private val process: Process,
) : ManagedNativeProcess {
    override val backendLabel: String = "Unprivileged VpnService"
    override val isPrivileged: Boolean = false
    private val outputLock = Any()
    private val lines = ArrayDeque<String>(200)

    init {
        val reader = Thread({
            try {
                process.inputStream.bufferedReader().forEachLine { line ->
                    val trimmed = line.trim()
                    if (trimmed.isNotEmpty()) {
                        synchronized(outputLock) {
                            while (lines.size >= 200) lines.removeFirst()
                            lines.addLast(trimmed)
                        }
                    }
                    Log.i("L2TunnelRust", line)
                }
            } catch (_: Exception) {
            }
        }, "l2t-rust-io")
        reader.isDaemon = true
        reader.start()
    }

    override fun isAlive(): Boolean = process.isAlive

    override fun waitForExit(): Int = process.waitFor()

    override fun drainOutputLines(): List<String> = synchronized(outputLock) {
        if (lines.isEmpty()) return emptyList()
        val out = ArrayList<String>(lines.size)
        while (lines.isNotEmpty()) out.add(lines.removeFirst())
        out
    }

    override fun stop() {
        process.stopNativeOwner()
    }
}

/** `su`-launched UID 0 process (`Magisk`, `KernelSU`, `APatch`, `SuperSU`). */
class SuNativeProcess(
    suPath: String,
    binaryPath: String,
    args: List<String>,
) : ManagedNativeProcess {
    override val backendLabel: String = "su (Root UID 0)"
    override val isPrivileged: Boolean = true
    private val process: Process
    private val outputLock = Any()
    private val lines = ArrayDeque<String>(200)

    init {
        val shellCmd = PrivilegeManager.buildSafeExecCommand(binaryPath, args)
        process = ProcessBuilder(suPath, "-c", shellCmd)
            .redirectErrorStream(true)
            .start()
        val reader = Thread({
            try {
                process.inputStream.bufferedReader().forEachLine { line ->
                    val trimmed = line.trim()
                    if (trimmed.isNotEmpty()) {
                        synchronized(outputLock) {
                            while (lines.size >= 200) lines.removeFirst()
                            lines.addLast(trimmed)
                        }
                    }
                    Log.i("L2TunnelRustRoot", line)
                }
            } catch (_: Exception) {
            }
        }, "l2t-su-io")
        reader.isDaemon = true
        reader.start()
    }

    override fun isAlive(): Boolean = process.isAlive

    override fun waitForExit(): Int = process.waitFor()

    override fun drainOutputLines(): List<String> = synchronized(outputLock) {
        if (lines.isEmpty()) return emptyList()
        val out = ArrayList<String>(lines.size)
        while (lines.isNotEmpty()) out.add(lines.removeFirst())
        out
    }

    override fun stop() {
        process.stopNativeOwner()
    }
}

/** Shizuku `UserService`-hosted UID 0 process (official Shizuku v13 AIDL binding, zero reflection). */
class ShizukuNativeProcess(
    applicationId: String,
    binaryPath: String,
    args: List<String>,
) : ManagedNativeProcess {
    override val backendLabel: String = "Shizuku (Root UID 0)"
    override val isPrivileged: Boolean = true

    private val stopped = AtomicBoolean(false)
    private val userServiceArgs = Shizuku.UserServiceArgs(
        ComponentName(applicationId, RootRunnerUserService::class.java.name),
    )
        .daemon(false)
        .processNameSuffix("root_runner")
        .debuggable(BuildConfig.DEBUG)
        .version(BuildConfig.VERSION_CODE)

    @Volatile
    private var remote: IRootRunnerService? = null

    private val connectedLatch = CountDownLatch(1)
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            if (service != null && service.pingBinder()) {
                remote = IRootRunnerService.Stub.asInterface(service)
            }
            connectedLatch.countDown()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            remote = null
        }
    }

    init {
        Shizuku.bindUserService(userServiceArgs, connection)
        if (!connectedLatch.await(5000L, TimeUnit.MILLISECONDS)) {
            unbindQuietly()
            throw IOException("Timed out binding Shizuku RootRunnerUserService")
        }
        val svc = remote ?: run {
            unbindQuietly()
            throw IOException("Shizuku RootRunnerUserService binder disconnected")
        }
        val uid = try {
            svc.uid
        } catch (e: Exception) {
            unbindQuietly()
            throw IOException("Failed to query Shizuku UserService UID: ${e.message}", e)
        }
        if (uid != 0) {
            unbindQuietly()
            throw SecurityException(
                "Shizuku UserService is running as UID $uid (ADB shell). Start Shizuku with Root (UID 0) for L2 TAP / Fake TCP.",
            )
        }
        val rc = try {
            svc.startNativeProcess(binaryPath, args.toTypedArray())
        } catch (e: Exception) {
            unbindQuietly()
            throw IOException("Shizuku startNativeProcess IPC failed: ${e.message}", e)
        }
        if (rc != 0) {
            val detail = try { svc.drainOutput() } catch (_: Exception) { "" }
            unbindQuietly()
            throw IOException("Shizuku failed to launch native owner (rc=$rc): $detail")
        }
    }

    override fun isAlive(): Boolean {
        if (stopped.get()) return false
        return try {
            remote?.isProcessAlive == true
        } catch (_: Exception) {
            false
        }
    }

    override fun waitForExit(): Int {
        while (!stopped.get()) {
            val alive = try {
                remote?.isProcessAlive == true
            } catch (_: Exception) {
                return -1
            }
            if (!alive) {
                return try {
                    remote?.exitCode ?: -1
                } catch (_: Exception) {
                    -1
                }
            }
            try {
                Thread.sleep(200L)
            } catch (_: InterruptedException) {
                break
            }
        }
        return try {
            remote?.exitCode ?: 0
        } catch (_: Exception) {
            0
        }
    }

    override fun drainOutputLines(): List<String> {
        val raw = try {
            remote?.drainOutput()
        } catch (_: Exception) {
            null
        } ?: return emptyList()
        if (raw.isEmpty()) return emptyList()
        return raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
    }

    override fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        try {
            remote?.stopNativeProcess()
        } catch (_: Exception) {
        }
        unbindQuietly()
    }

    private fun unbindQuietly() {
        try {
            Shizuku.unbindUserService(userServiceArgs, connection, true)
        } catch (_: Exception) {
        }
        remote = null
    }
}

/**
 * Probes and launches root privilege backends (`Shizuku` UID 0 and `su`) with strict argument
 * sanitization and clean fallback / explicit error reporting.
 */
object PrivilegeManager {
    private const val TAG = "L2TunnelPrivilege"
    const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    const val SHIZUKU_PERMISSION_REQUEST_CODE = 0x4C32

    private val ROOT_MANAGERS = listOf(
        "me.weishu.kernelsu" to "KernelSU",
        "com.rifsxd.ksunext" to "KernelSU Next",
        "me.bmax.apatch" to "APatch",
        "com.topjohnwu.magisk" to "Magisk",
    )

    private val CANDIDATE_SU_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/su/bin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
    )

    /** Probe both Shizuku and `su` root capabilities without blocking the UI thread. */
    fun probe(context: Context): PrivilegeStatus {
        val shizukuInstalled = isPackageInstalled(context, SHIZUKU_PACKAGE)
        val detectedManager = ROOT_MANAGERS.firstOrNull { (pkg, _) -> isPackageInstalled(context, pkg) }
        var binderAlive = false
        var permGranted = false
        var shizukuUid: Int? = null
        try {
            binderAlive = Shizuku.pingBinder()
            if (binderAlive) {
                shizukuUid = try {
                    Shizuku.getUid()
                } catch (_: Throwable) {
                    null
                }
                permGranted = try {
                    !Shizuku.isPreV11() &&
                        Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
                } catch (_: Throwable) {
                    false
                }
            }
        } catch (_: Throwable) {
            // Shizuku provider unavailable (e.g. Robolectric JVM unit test or non-Shizuku device).
        }
        val suPath = findWorkingSuBinary()
        return PrivilegeStatus(
            shizukuInstalled = shizukuInstalled,
            shizukuBinderAlive = binderAlive,
            shizukuPermissionGranted = permGranted,
            shizukuUid = shizukuUid,
            suAvailable = suPath != null,
            suBinaryPath = suPath,
            rootManagerName = detectedManager?.second,
            rootManagerPackage = detectedManager?.first,
        )
    }

    /** Request Shizuku runtime permission if Shizuku binder is alive and permission is not yet granted. */
    fun requestShizukuPermission(): Boolean {
        return try {
            if (!Shizuku.pingBinder() || Shizuku.isPreV11()) {
                false
            } else if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                true
            } else {
                Shizuku.requestPermission(SHIZUKU_PERMISSION_REQUEST_CODE)
                true
            }
        } catch (e: Throwable) {
            Log.w(TAG, "requestShizukuPermission failed: ${e.message}")
            false
        }
    }

    /** Launch the native service binary via the resolved root backend (`Shizuku` UID 0 or `su`). */
    fun launchPrivileged(
        context: Context,
        requested: PrivilegeBackend,
        binaryPath: String,
        args: List<String>,
    ): ManagedNativeProcess {
        val status = probe(context)
        return when (val resolved = status.resolve(requested)) {
            is ResolvedRootBackend.ShizukuRoot -> ShizukuNativeProcess(
                applicationId = context.packageName,
                binaryPath = binaryPath,
                args = args,
            )

            is ResolvedRootBackend.SuRoot -> SuNativeProcess(
                suPath = resolved.suPath,
                binaryPath = binaryPath,
                args = args,
            )

            is ResolvedRootBackend.Unavailable -> throw SecurityException(resolved.reason)
        }
    }

    private fun isPackageInstalled(context: Context, pkg: String): Boolean {
        return try {
            context.packageManager.getPackageInfo(pkg, 0)
            true
        } catch (_: Exception) {
            false
        }
    }

    internal fun findWorkingSuBinary(): String? {
        // KernelSU and APatch hook execve("/system/bin/su") directly in the kernel for granted
        // UIDs even when stat()/canExecute() hides the file, so always try "/system/bin/su" and
        // "su" directly first before checking secondary paths.
        val candidates = LinkedHashSet<String>()
        candidates.add("/system/bin/su")
        candidates.add("su")
        for (path in CANDIDATE_SU_PATHS) {
            val f = File(path)
            if (f.isFile && f.canExecute()) {
                candidates.add(path)
            }
        }
        for (candidate in candidates) {
            if (verifySuGrantsRoot(candidate)) {
                return candidate
            }
        }
        return null
    }

    private fun verifySuGrantsRoot(suCmd: String): Boolean {
        return try {
            val proc = ProcessBuilder(suCmd, "-c", "id")
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(2500L, TimeUnit.MILLISECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return false
            }
            val out = proc.inputStream.bufferedReader().readText()
            proc.exitValue() == 0 && out.contains("uid=0")
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Builds a strictly single-quoted POSIX `exec` command for `su -c`.
     * Rejects NUL bytes, newlines, or non-absolute/unsafe binary paths so argument injection
     * is impossible even when profile directory names contain spaces or shell metacharacters.
     */
    internal fun buildSafeExecCommand(binaryPath: String, args: List<String>): String {
        require(RootRunnerUserService.isSafeBinaryPath(binaryPath)) {
            "Unsafe native binary path for root execution: $binaryPath"
        }
        val tokens = ArrayList<String>(1 + args.size)
        tokens.add(shellSingleQuote(binaryPath))
        for (arg in args) {
            tokens.add(shellSingleQuote(arg))
        }
        return "exec " + tokens.joinToString(" ")
    }

    internal fun shellSingleQuote(token: String): String {
        require(token.none { it == '\u0000' || it == '\n' || it == '\r' }) {
            "Refused control character in privileged process argument"
        }
        return "'" + token.replace("'", "'\"'\"'") + "'"
    }
}
