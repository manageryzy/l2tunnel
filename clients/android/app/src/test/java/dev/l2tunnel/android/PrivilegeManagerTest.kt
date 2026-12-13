package dev.l2tunnel.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class PrivilegeManagerTest {
    private class Owner(private val exitOn: Int) : Process() {
        val actions = mutableListOf<String>()
        private var waits = 0
        override fun waitFor(timeout: Long, unit: java.util.concurrent.TimeUnit): Boolean {
            actions.add("wait " + unit.toMillis(timeout))
            return ++waits >= exitOn
        }

        override fun destroy() { actions.add("terminate") }
        override fun destroyForcibly(): Process {
            actions.add("force")
            return this
        }

        override fun exitValue() = 7
        override fun waitFor(): Int = error("unbounded wait")
        override fun getOutputStream(): java.io.OutputStream = error("unexpected pipe")
        override fun getInputStream(): java.io.InputStream = error("unexpected pipe")
        override fun getErrorStream(): java.io.InputStream = error("unexpected pipe")
    }

    @Test
    fun monitorClosePrecedesBoundedTerminationAndReaping() {
        val steps = listOf("wait 1000", "terminate", "wait 250", "force", "wait 250")
        for (exitOn in 1..4) {
            val owner = Owner(exitOn)
            assertEquals(if (exitOn <= 3) 7 else -1, owner.stopNativeOwner())
            assertEquals(steps.take(2 * exitOn - 1), owner.actions)
        }
    }


    @Test
    fun autoBackendPrefersShizukuRootOverSuAndFallsBackCleanly() {
        val both = PrivilegeStatus(
            shizukuInstalled = true,
            shizukuBinderAlive = true,
            shizukuPermissionGranted = true,
            shizukuUid = 0,
            suAvailable = true,
            suBinaryPath = "/system/bin/su",
        )
        assertTrue(both.shizukuIsRoot)
        assertTrue(both.hasAnyRoot)
        assertEquals(ResolvedRootBackend.ShizukuRoot, both.resolve(PrivilegeBackend.AUTO))
        assertEquals(ResolvedRootBackend.ShizukuRoot, both.resolve(PrivilegeBackend.SHIZUKU))
        assertEquals(ResolvedRootBackend.SuRoot("/system/bin/su"), both.resolve(PrivilegeBackend.SU))

        // Shizuku in ADB shell mode (UID 2000) cannot open TAP/SOCK_RAW -> AUTO falls back to su
        val adbPlusSu = PrivilegeStatus(
            shizukuInstalled = true,
            shizukuBinderAlive = true,
            shizukuPermissionGranted = true,
            shizukuUid = 2000,
            suAvailable = true,
            suBinaryPath = "/sbin/su",
        )
        assertFalse(adbPlusSu.shizukuIsRoot)
        assertTrue(adbPlusSu.shizukuIsAdbOnly)
        assertEquals(ResolvedRootBackend.SuRoot("/sbin/su"), adbPlusSu.resolve(PrivilegeBackend.AUTO))
        val explicitShizuku = adbPlusSu.resolve(PrivilegeBackend.SHIZUKU)
        assertTrue(explicitShizuku is ResolvedRootBackend.Unavailable)
        assertTrue((explicitShizuku as ResolvedRootBackend.Unavailable).reason.contains("UID 2000"))

        // Shizuku ADB-only with no su -> explicit refusal explaining Root UID 0 requirement
        val adbOnly = adbPlusSu.copy(suAvailable = false, suBinaryPath = null)
        assertFalse(adbOnly.hasAnyRoot)
        val res = adbOnly.resolve(PrivilegeBackend.AUTO)
        assertTrue(res is ResolvedRootBackend.Unavailable)
        assertTrue((res as ResolvedRootBackend.Unavailable).reason.contains("ADB shell"))

        // Shizuku root awaiting user permission grant
        val needsPerm = PrivilegeStatus(
            shizukuInstalled = true,
            shizukuBinderAlive = true,
            shizukuPermissionGranted = false,
            shizukuUid = 0,
            suAvailable = false,
            suBinaryPath = null,
        )
        assertTrue(needsPerm.shizukuNeedsPermission)
        val permRes = needsPerm.resolve(PrivilegeBackend.SHIZUKU)
        assertTrue(permRes is ResolvedRootBackend.Unavailable)
        assertTrue((permRes as ResolvedRootBackend.Unavailable).reason.contains("Grant Shizuku"))

        // KernelSU installed (default-deny until user enables l2tunnel in KernelSU Manager)
        val ksuPending = PrivilegeStatus(
            suAvailable = false,
            rootManagerName = "KernelSU",
            rootManagerPackage = "me.weishu.kernelsu",
        )
        assertTrue(ksuPending.summaryLabel().contains("KernelSU"))
        val ksuAuto = ksuPending.resolve(PrivilegeBackend.AUTO)
        assertTrue(ksuAuto is ResolvedRootBackend.Unavailable)
        assertTrue((ksuAuto as ResolvedRootBackend.Unavailable).reason.contains("KernelSU"))
        val ksuSu = ksuPending.resolve(PrivilegeBackend.SU)
        assertTrue(ksuSu is ResolvedRootBackend.Unavailable)
        assertTrue((ksuSu as ResolvedRootBackend.Unavailable).reason.contains("Superuser"))
    }

    @Test
    fun backendWireParsingAcceptsSuzukuAliasAndRejectsUnknown() {
        assertEquals(PrivilegeBackend.AUTO, PrivilegeBackend.parse(null))
        assertEquals(PrivilegeBackend.AUTO, PrivilegeBackend.parse("auto"))
        assertEquals(PrivilegeBackend.SHIZUKU, PrivilegeBackend.parse("shizuku"))
        assertEquals(PrivilegeBackend.SHIZUKU, PrivilegeBackend.parse("suzuku"))
        assertEquals(PrivilegeBackend.SU, PrivilegeBackend.parse("su"))
        try {
            PrivilegeBackend.parse("magic-exploit")
            fail("Unknown privilege backend must throw")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun safeExecCommandSanitizesPathsAndQuotesShellMetacharacters() {
        val bin = "/data/app/dev.l2tunnel.android/lib/arm64/libl2tunnel_android_service.so"
        val cmd = PrivilegeManager.buildSafeExecCommand(
            bin,
            listOf("/data/user/0/dev.l2tunnel.android/no_backup/runtime/run'1;id", "/tmp/s.sock", "broker", "--privileged"),
        )
        assertTrue(cmd.startsWith("exec '$bin' "))
        assertTrue(cmd.contains("'\"'\"'"))
        assertTrue(cmd.endsWith(" '--privileged'"))

        // Reject unsafe binary paths and control characters
        for (badBin in listOf(
            "libl2tunnel_android_service.so",
            "/data/../system/bin/sh",
            "/system/bin/sh",
            "$bin\nid",
        )) {
            assertFalse("Expected unsafe path to be rejected: $badBin", RootRunnerUserService.isSafeBinaryPath(badBin))
        }
        try {
            PrivilegeManager.buildSafeExecCommand(bin, listOf("bad\narg"))
            fail("Newline in argument must be refused")
        } catch (_: IllegalArgumentException) {
        }
        try {
            PrivilegeManager.buildSafeExecCommand(bin, listOf("bad\u0000arg"))
            fail("NUL in argument must be refused")
        } catch (_: IllegalArgumentException) {
        }
    }
}
