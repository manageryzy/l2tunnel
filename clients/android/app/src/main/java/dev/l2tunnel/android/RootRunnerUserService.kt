package dev.l2tunnel.android

import android.os.Process
import androidx.annotation.Keep
import java.io.File
import java.util.ArrayDeque
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Shizuku UserService implementation running inside Shizuku's privileged process.
 *
 * Security invariants:
 * - Only launches an explicit absolute `libl2tunnel_android_service.so` binary path via
 *   `ProcessBuilder` (zero shell interpolation, no `..` traversal, no NUL/control characters).
 * - Bounded stdout/stderr ring buffer (max 200 lines).
 * - Cleans up the supervised child process on both `stopNativeProcess()` and Shizuku `destroy()`.
 */
@Keep
class RootRunnerUserService : IRootRunnerService.Stub() {
    private val lock = Any()
    private var child: java.lang.Process? = null
    private var lastExitCode: Int = -1
    private val outputRing = ArrayDeque<String>(MAX_OUTPUT_LINES)

    override fun destroy() {
        stopNativeProcess()
        exitProcess(0)
    }

    override fun getUid(): Int = Process.myUid()

    override fun startNativeProcess(binaryPath: String?, args: Array<out String>?): Int {
        if (binaryPath.isNullOrBlank() || !isSafeBinaryPath(binaryPath)) {
            appendOutput("Refused unsafe native binary path")
            return -2
        }
        val file = File(binaryPath)
        if (!file.isFile || !file.canExecute()) {
            appendOutput("Native binary missing or non-executable: $binaryPath")
            return -3
        }
        val argv = ArrayList<String>(1 + (args?.size ?: 0))
        argv.add(file.absolutePath)
        if (args != null) {
            for (arg in args) {
                if (arg.any { it == '\u0000' || it == '\n' || it == '\r' }) {
                    appendOutput("Refused control character in native argument")
                    return -4
                }
                argv.add(arg)
            }
        }
        synchronized(lock) {
            stopLocked()
            outputRing.clear()
            lastExitCode = -1
            return try {
                val proc = ProcessBuilder(argv)
                    .redirectErrorStream(true)
                    .start()
                child = proc
                val readerThread = Thread({
                    try {
                        proc.inputStream.bufferedReader().forEachLine { line ->
                            appendOutput(line)
                        }
                    } catch (_: Exception) {
                    }
                    try {
                        val code = proc.waitFor()
                        synchronized(lock) {
                            if (child === proc) {
                                lastExitCode = code
                            }
                        }
                    } catch (_: Exception) {
                    }
                }, "l2t-shizuku-io")
                readerThread.isDaemon = true
                readerThread.start()
                0
            } catch (e: Exception) {
                appendOutput("ProcessBuilder launch failed: ${e.message}")
                -5
            }
        }
    }

    override fun isProcessAlive(): Boolean = synchronized(lock) {
        child?.isAlive == true
    }

    override fun getExitCode(): Int = synchronized(lock) {
        val p = child
        if (p != null && !p.isAlive) {
            try {
                lastExitCode = p.exitValue()
            } catch (_: IllegalThreadStateException) {
            }
        }
        lastExitCode
    }

    override fun drainOutput(): String = synchronized(lock) {
        if (outputRing.isEmpty()) return ""
        val sb = StringBuilder()
        while (outputRing.isNotEmpty()) {
            if (sb.isNotEmpty()) sb.append('\n')
            sb.append(outputRing.removeFirst())
        }
        sb.toString()
    }

    override fun stopNativeProcess() {
        synchronized(lock) {
            stopLocked()
        }
    }

    private fun stopLocked() {
        val proc = child ?: return
        child = null
        try {
            proc.destroy()
            if (!proc.waitFor(1500L, TimeUnit.MILLISECONDS)) {
                proc.destroyForcibly()
                proc.waitFor(500L, TimeUnit.MILLISECONDS)
            }
            lastExitCode = try {
                proc.exitValue()
            } catch (_: IllegalThreadStateException) {
                -1
            }
        } catch (_: Exception) {
        }
    }

    private fun appendOutput(line: String) {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return
        synchronized(lock) {
            while (outputRing.size >= MAX_OUTPUT_LINES) {
                outputRing.removeFirst()
            }
            outputRing.addLast(trimmed.take(512))
        }
    }

    companion object {
        private const val MAX_OUTPUT_LINES = 200

        internal fun isSafeBinaryPath(path: String): Boolean {
            if (!path.startsWith("/")) return false
            if (path.contains("..")) return false
            if (path.any { it == '\u0000' || it == '\n' || it == '\r' }) return false
            return path.endsWith("/libl2tunnel_android_service.so")
        }
    }
}
