package dev.l2tunnel.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process as AndroidProcess
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// A VpnService can receive its own VPN as the default callback even when its UID is excluded.
internal fun physicalNetworkRequest(): NetworkRequest = NetworkRequest.Builder()
    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
    .build()

/** One bounded chart sample for the Overview/Stats live throughput & RTT plots. */
data class TelemetrySample(
    val timestampMs: Long,
    val txBytesPerSec: Float,
    val rxPacketsPerSec: Float,
    val rttMs: Float?,
)

/** One bounded redacted event entry for the Stats & Logs screen. */
data class UiEventEntry(
    val timestampMs: Long,
    val source: String,
    val message: String,
)

data class VpnUiState(
    val running: Boolean = false,
    val phase: String = "disconnected",
    val headline: String = "Disconnected",
    val detail: String? = null,
    val peer: String? = null,
    val cover: String? = null,
    val carrierSwitches: Long = 0L,
    val availableCovers: Set<String> = emptySet(),
    val coverRefusal: String? = null,
    val metrics: MetricsSnapshot? = null,
    val txBytesPerSec: Float = 0f,
    val rxPacketsPerSec: Float = 0f,
    val rttMicros: Long? = null,
    val sendRateBytesPerSec: Long? = null,
    val receiveRateBytesPerSec: Long? = null,
    val profileName: String? = null,
    val effectiveLayer: String? = null,
    val effectiveCarrier: String? = null,
    val effectivePrivilege: String? = null,
    val recoveryAttempt: Int = 0,
    val recoveryMaxAttempts: Int = 0,
    val tuning: TuningViewSnapshot? = null,
    val tunnelTest: TunnelTestSnapshot? = null,
    val hubSession: Boolean = false,
    val meters: List<MeterEntrySnapshot> = emptyList(),
    val history: List<TelemetrySample> = emptyList(),
    val events: List<UiEventEntry> = emptyList(),
)

/**
 * Android `VpnService` owning the single tunnel lifecycle (CL-28, CL-29, CL-30, CL-31).
 *
 * - Runs as a foreground service (`specialUse`) with explicit `onRevoke()` cleanup and always
 *   calls `startForeground()` immediately on start to satisfy Android's FGS timing contract.
 * - Decrypts Keystore-sealed profile secrets into an ephemeral `0700`/`0600` runtime directory
 *   under `noBackupFilesDir/runtime/`, launches `libl2tunnel_android_service.so`, and immediately
 *   zeroes & deletes the ephemeral secret files once the Rust owner signals readiness (`R`) or stops.
 * - Brokers `VpnService.protect()` and `VpnService.Builder.establish()` (with per-app split
 *   tunneling and mandatory anti-loop self-exclusion) over `FdBrokerServer`.
 */
class L2TunnelVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleLock = Any()
    private val active = AtomicBoolean(false)
    private val sessionToken = AtomicLong(0L)
    private val lastStartId = AtomicInteger(-1)
    private val lastRustOutput = AtomicReference<String?>(null)
    private val stickyProfile by lazy { StickyProfile(File(noBackupFilesDir, "profiles")) }
    private val secretStore = KeystoreSecretStore()

    private var broker: FdBrokerServer? = null
    private var childProcess: ManagedNativeProcess? = null
    @Volatile private var apiClient: LocalApiV5Client? = null
    private var apiSocketFile: File? = null
    private var ephemeralRuntimeDir: File? = null
    private var pollJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var activeProfile: AndroidVpnProfile? = null
    private var lastEventCursor: Long = 0L

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
        // Crash-recovery sweep: zero and delete any leftover ephemeral runtime secret dirs.
        val runtimeBase = File(noBackupFilesDir, "runtime")
        if (runtimeBase.exists()) {
            KeystoreSecretStore.scrubDirectory(runtimeBase)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId.set(startId)
        if (intent == null) {
            if (active.get()) return START_STICKY
            val runningProfile = stickyProfile.take()
            if (runningProfile == null) {
                stopSelf(startId)
                return START_NOT_STICKY
            }
            startTunnel(runningProfile, restoring = true)
            return START_STICKY
        }
        when (intent.action) {
            ACTION_STOP -> {
                requestStopTunnel("Disconnected", failed = false, detail = null)
                return START_NOT_STICKY
            }
            ACTION_RECONNECT -> {
                triggerReconnect("manual")
                return START_STICKY
            }
            ACTION_SWITCH_COVER -> {
                val target = intent.getStringExtra(EXTRA_COVER) ?: return START_STICKY
                triggerCarrierSwitch(target)
                return START_STICKY
            }
            ACTION_TUNE_SWITCH -> {
                val repair = intent.getStringExtra(EXTRA_TUNE_REPAIR) ?: return START_STICKY
                val devMtu = intent.getIntExtra(EXTRA_TUNE_DEV_MTU, 0)
                val pathMtu = intent.getIntExtra(EXTRA_TUNE_PATH_MTU, 0)
                triggerTuningSwitch(TuningSettingSnapshot(repair, devMtu, pathMtu))
                return START_STICKY
            }
            ACTION_RATE_BUDGET -> {
                val sendBps = intent.getLongExtra(EXTRA_SEND_RATE_BPS, 0L)
                val recvBps = intent.getLongExtra(EXTRA_RECV_RATE_BPS, 0L)
                if (sendBps > 0L && recvBps > 0L) {
                    triggerRateBudget(sendBps, recvBps)
                }
                return START_STICKY
            }
            ACTION_TEST_PING -> {
                val count = intent.getIntExtra(EXTRA_TEST_COUNT, 5)
                triggerTestPing(count)
                return START_STICKY
            }
            ACTION_TEST_SPEED -> {
                val direction = intent.getStringExtra(EXTRA_TEST_DIRECTION) ?: "download"
                val streams = intent.getIntExtra(EXTRA_TEST_STREAMS, if (_uiState.value.hubSession) 1 else 4)
                val durationMs = intent.getIntExtra(EXTRA_TEST_DURATION_MS, 4000)
                triggerTestSpeed(direction, streams, durationMs)
                return START_STICKY
            }
            ACTION_TEST_CANCEL -> {
                val id = intent.getLongExtra(EXTRA_TEST_ID, 0L)
                if (id > 0L) triggerTestCancel(id)
                return START_STICKY
            }
            ACTION_START -> {
                val dirPath = intent.getStringExtra(EXTRA_PROFILE_DIR)
                    ?: File(noBackupFilesDir, "profiles/default").absolutePath
                startTunnel(File(dirPath))
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN permission revoked by system; tearing down immediately")
        appendEvent("android", "VPN permission revoked by system")
        requestStopTunnel("VPN permission revoked", failed = false, detail = null)
        super.onRevoke()
    }

    override fun onDestroy() {
        teardownSessionSync(expectedToken = null, reason = "Stopped", failed = false, detail = null, stopService = false)
        serviceScope.cancel()
        super.onDestroy()
    }

    // A killed previous child can leave a socket in the app's private run
    // directory. Never remove a regular file, symlink or another UID's entry.
    private fun prepareSocketPath(file: File): Boolean {
        val entry = try {
            Os.lstat(file.absolutePath)
        } catch (error: ErrnoException) {
            return error.errno == OsConstants.ENOENT
        }
        return entry.st_uid == AndroidProcess.myUid() &&
            OsConstants.S_ISSOCK(entry.st_mode) && file.delete()
    }

    private fun NetworkCapabilities.canCarryTunnel(): Boolean =
        hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

    private fun restoreNetworkAvailable(): Boolean {
        if (getSystemService(PowerManager::class.java)?.isDeviceIdleMode == true) return false
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        return try {
            cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }?.canCarryTunnel() == true
        } catch (_: SecurityException) {
            false
        }
    }

    private fun startTunnel(profileDir: File, restoring: Boolean = false) {
        // Android requires startForeground() synchronously on every startForegroundService()
        // entry path (even if we abort immediately), otherwise API 26+ throws
        // ForegroundServiceDidNotStartInTimeException and kills the app process.
        startForegroundServiceNotification(if (restoring) "Restoring l2tunnel…" else "Starting l2tunnel…")
        if (active.get()) {
            Log.i(TAG, "Ignoring duplicate start request while tunnel is active")
            return
        }
        val token = sessionToken.incrementAndGet()
        stickyProfile.clear()
        serviceScope.launch {
            if (restoring) {
                fun current() = isActive && sessionToken.get() == token
                if (!current()) return@launch
                val waiting = VpnUiState(
                    running = true,
                    phase = "preparing",
                    headline = "Restoring VPN",
                    detail = "Waiting for a network connection.",
                    profileName = profileDir.name,
                )
                publishState(waiting)
                if (!awaitRestoreNetwork(::current, ::restoreNetworkAvailable, SystemClock::elapsedRealtime)) {
                    if (current()) {
                        publishState(
                            waiting.copy(
                                running = false,
                                phase = "failed",
                                headline = "VPN restore timed out",
                                detail = "No network was available. Connect again when online.",
                            ),
                        )
                        stopForegroundIfCurrent(token)
                    }
                    return@launch
                }
            }
            startTunnelLocked(profileDir, token)
        }
    }

    private fun startTunnelLocked(profileDir: File, token: Long) {
        synchronized(lifecycleLock) {
            if (sessionToken.get() != token) return
            if (!active.compareAndSet(false, true)) {
                Log.i(TAG, "Ignoring duplicate start request while tunnel is active")
                return
            }
            val profile = try {
                AndroidVpnProfile.loadFromDirectory(profileDir)
            } catch (e: Exception) {
                active.set(false)
                publishState(
                    _uiState.value.copy(
                        running = false,
                        phase = "failed",
                        headline = "Invalid or missing profile",
                        detail = e.message,
                        profileName = profileDir.name,
                    ),
                )
                stopForegroundIfCurrent(token)
                return
            }
            // Only invoke VpnService.prepare() when this profile uses Android's L3 TUN VpnService
            // (including Hybrid Root Fake TCP + TUN). Root L2 TAP and Driverless VXLAN L2 do not
            // create an Android VpnService TUN interface.
            if (profile.usesVpnServiceTun && VpnService.prepare(this) != null) {
                active.set(false)
                Log.w(TAG, "VPN permission not granted; user authorization via MainActivity required")
                publishState(
                    _uiState.value.copy(
                        running = false,
                        phase = "failed",
                        headline = "VPN permission required",
                        detail = "Grant VPN authorization in the app before connecting.",
                        profileName = profileDir.name,
                    ),
                )
                stopForegroundIfCurrent(token)
                return
            }
            activeProfile = profile
            lastEventCursor = 0L
            lastRustOutput.set(null)
            appendEvent(
                "android",
                "Starting profile '${profileDir.name}' (${profile.layerDisplayLabel()} · ${profile.carrierDisplayLabel()})",
            )
            updateNotification("Connecting to ${profile.udpPeer}…")
            publishState(
                VpnUiState(
                    running = true,
                    phase = "authenticating",
                    headline = "Connecting…",
                    peer = profile.udpPeer,
                    cover = null,
                    profileName = profileDir.name,
                    effectiveLayer = profile.layerDisplayLabel(),
                    effectiveCarrier = null,
                    effectivePrivilege = if (profile.requiresRoot) {
                        "Acquiring root (${profile.privilegeBackend.label})…"
                    } else {
                        "Unprivileged VpnService"
                    },
                ),
            )

            val runDir = File(filesDir, "run").apply {
                mkdirs()
                KeystoreSecretStore.setOwnerOnlyDir(this)
            }
            val sockFile = File(runDir, "service.sock")
            if (!prepareSocketPath(sockFile)) {
                teardownLocked(token, "Local control socket path is occupied", true, null, true)
                return
            }
            apiSocketFile = sockFile
            apiClient = LocalApiV5Client(sockFile)

            // Materialize decrypted ephemeral secrets in `noBackupFilesDir/runtime/<run-id>/`
            // and scrub them immediately upon Rust readiness (`R`) or teardown.
            val runtimeStage = File(
                File(noBackupFilesDir, "runtime"),
                "run-${AndroidProcess.myPid()}-${BROKER_SEQ.incrementAndGet()}",
            )
            val materializedDir = try {
                secretStore.materializeRuntimeDirectory(profileDir, runtimeStage)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to decrypt Keystore profile secrets: ${e.message}")
                KeystoreSecretStore.scrubDirectory(runtimeStage)
                teardownLocked(
                    expectedToken = token,
                    reason = "Keystore decryption failed",
                    failed = true,
                    detail = e.message,
                    stopService = true,
                )
                return
            }
            ephemeralRuntimeDir = materializedDir

            val nonceBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val nonceHex = nonceBytes.joinToString("") { "%02x".format(it) }
            val brokerName = "l2tunnel-vpn-${AndroidProcess.myPid()}-${BROKER_SEQ.incrementAndGet()}-$nonceHex"
            val fdBroker = FdBrokerServer(
                abstractName = brokerName,
                protectFd = { rawFd -> protect(rawFd) },
                establishTun = {
                    if (profile.usesVpnServiceTun) buildTunInterface(profile) else null
                },
                onReady = {
                    // Rust has already read all keys into memory; zero and delete plaintext copies now.
                    scrubEphemeralSecrets()
                    appendEvent("android", "Tunnel established; ephemeral secret staging wiped")
                    updateNotification("Connected · ${profile.udpPeer}")
                },
                allowRootPeer = profile.requiresRoot,
                lookup = { host ->
                    if (profile.isHub && profile.usesVpnServiceTun && profile.cover == "quic" &&
                        !profile.requiresRoot && host == hubDnsHost(profile.udpPeer)
                    ) getSystemService(ConnectivityManager::class.java)?.let { underlyingLookup(it, host) }
                    else null
                },
            )
            broker = fdBroker
            fdBroker.start()

            val binary = File(applicationInfo.nativeLibraryDir, NATIVE_BINARY_NAME)
            if (!binary.isFile || !binary.canExecute()) {
                teardownLocked(
                    expectedToken = token,
                    reason = "Missing native binary",
                    failed = true,
                    detail = "Missing executable ${binary.name}",
                    stopService = true,
                )
                return
            }

            val nativeArgs = ArrayList<String>().apply {
                add(materializedDir.absolutePath)
                add(sockFile.absolutePath)
                add(brokerName)
                if (profile.requiresRoot) {
                    add("--broker-uid")
                    add(AndroidProcess.myUid().toString())
                    add("--privileged")
                }
                if (!profile.usesVpnServiceTun) {
                    add("--no-vpn-broker")
                }
            }

            try {
                val managed: ManagedNativeProcess = if (profile.requiresRoot) {
                    PrivilegeManager.launchPrivileged(
                        context = this,
                        requested = profile.privilegeBackend,
                        binaryPath = binary.absolutePath,
                        args = nativeArgs,
                    )
                } else {
                    val proc = ProcessBuilder(listOf(binary.absolutePath) + nativeArgs)
                        .redirectErrorStream(true)
                        .start()
                    UnprivilegedNativeProcess(proc)
                }
                childProcess = managed
                appendEvent("android", "Launched native owner via ${managed.backendLabel}")
                publishState(
                    _uiState.value.copy(
                        effectivePrivilege = managed.backendLabel,
                    ),
                )
                val network = NetworkChangeCoordinator(bestOnly = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
                registerNetworkCallback(network)
                startSupervisionLoops(managed, profile, token, network)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to start Rust Android service: ${e.message}")
                val headline = if (profile.requiresRoot && e is SecurityException) {
                    "Root required (su or Shizuku UID 0)"
                } else {
                    "Service launch failed"
                }
                teardownLocked(
                    expectedToken = token,
                    reason = headline,
                    failed = true,
                    detail = e.message,
                    stopService = true,
                )
            }
        }
    }

    private fun buildTunInterface(profile: AndroidVpnProfile): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("l2tunnel-${profile.profileDir.name}")
            .setMtu(profile.tunMtu)
            .addAddress(profile.tunAddress, profile.tunPrefixLength)
        for ((dest, prefix) in profile.resolveEffectiveRoutes()) {
            builder.addRoute(dest, prefix)
        }
        for (dns in profile.dnsServers) {
            builder.addDnsServer(dns)
        }
        val (allowed, disallowed) = profile.resolveSplitTunnelPackages(packageName)
        if (allowed.isNotEmpty()) {
            for (pkg in allowed) {
                try {
                    builder.addAllowedApplication(pkg)
                } catch (e: Exception) {
                    Log.w(TAG, "Skipping unknown allowed package $pkg: ${e.message}")
                }
            }
        } else {
            for (pkg in disallowed) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (e: Exception) {
                    Log.w(TAG, "Skipping unknown disallowed package $pkg: ${e.message}")
                }
            }
        }
        return builder.establish()
    }

    private fun registerNetworkCallback(coordinator: NetworkChangeCoordinator) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                coordinator.onCapabilities(
                    network.networkHandle,
                    capabilities.canCarryTunnel(),
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                )
            }

            override fun onLost(network: Network) {
                coordinator.onNetworkLost(network.networkHandle)
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                coordinator.onBlocked(network.networkHandle, blocked)
            }
        }
        try {
            val request = physicalNetworkRequest()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                cm.registerBestMatchingNetworkCallback(request, cb, Handler(mainLooper))
            } else {
                cm.registerNetworkCallback(request, cb)
            }
            networkCallback = cb
        } catch (e: Exception) {
            Log.w(TAG, "Could not register NetworkCallback: ${e.message}")
        }
    }

    private fun startSupervisionLoops(
        proc: ManagedNativeProcess,
        profile: AndroidVpnProfile,
        token: Long,
        network: NetworkChangeCoordinator,
    ) {
        pollJob?.cancel()
        pollJob = serviceScope.launch {
            fun flushOutput() {
                for (line in proc.drainOutputLines()) {
                    lastRustOutput.set(line)
                    appendEvent("rust", line)
                }
            }
            launch {
                val exit = proc.waitForExit()
                delay(150L)
                flushOutput()
                if (sessionToken.get() == token && active.get()) {
                    val rustMsg = lastRustOutput.get()
                    Log.w(TAG, "Rust Android service exited unexpectedly (code=$exit): $rustMsg")
                    appendEvent("rust", "Service exited unexpectedly (code=$exit)")
                    teardownSessionSync(
                        expectedToken = token,
                        reason = if (exit == 0) "Disconnected" else "Tunnel service failed (exit $exit)",
                        failed = exit != 0,
                        detail = rustMsg,
                        stopService = true,
                    )
                }
            }
            val power = getSystemService(PowerManager::class.java)
            fun current() = isActive && active.get() && sessionToken.get() == token
            var pollFailures = 0
            var pollTick = 0
            var previous: MetricsSnapshot? = null
            while (isActive && active.get() && sessionToken.get() == token) {
                flushOutput()
                val client = apiClient
                if (client != null && apiSocketFile?.exists() == true) {
                    try {
                        val st = client.status()
                        val connected = st.ok && st.phase == "connected"
                        stickyProfile.observe(profile.profileDir, st, ::current)
                        val m = if (connected) try { client.metrics() } catch (_: Exception) { null } else null
                        val c = try { client.carrierShow() } catch (_: Exception) { null }
                        val tuning = when {
                            !connected -> null
                            pollTick % 3 == 0 || _uiState.value.tuning == null ->
                                try { client.tuningGet() } catch (_: Exception) { null }
                            else -> _uiState.value.tuning
                        }
                        val testState = if (_uiState.value.tunnelTest?.state == "running" || pollTick % 4 == 0) {
                            try { client.testGet() } catch (_: Exception) { _uiState.value.tunnelTest }
                        } else {
                            _uiState.value.tunnelTest
                        }
                        val meters = when {
                            !connected -> emptyList()
                            st.hubSession -> m?.registers.orEmpty()
                            pollTick % 3 == 0 || previous?.generation != m?.generation ->
                                try { client.metersRead(limit = 32) } catch (_: Exception) { emptyList() }
                            else -> _uiState.value.meters
                        }
                        try {
                            val ev = client.events(lastEventCursor, limit = 24)
                            if (ev != null) {
                                lastEventCursor = ev.first
                                for (line in ev.second) {
                                    appendEvent("service", line)
                                }
                            }
                        } catch (_: Exception) {
                        }

                        pollFailures = 0
                        pollTick += 1

                        val sample = m?.sampleSince(previous, System.currentTimeMillis())
                        previous = m
                        val updatedHistory = if (sample != null) {
                            (_uiState.value.history + sample).takeLast(MAX_HISTORY_SAMPLES)
                        } else {
                            emptyList()
                        }
                        val headline = formatHeadline(st)
                        if (sessionToken.get() != token || !active.get()) return@launch
                        val now = SystemClock.elapsedRealtime()
                        val received = m?.takeIf { it.service == st.service && it.generation == st.generation }
                            ?.wireReceivedPackets
                        if (network.shouldReconnect(
                                st, now, now - SystemClock.uptimeMillis(), power?.isDeviceIdleMode == true, received,
                            )
                        ) {
                            serviceScope.launch {
                                client.changes.reconnectIfCurrent(st, {
                                    isActive && current() && apiClient === client && network.online() &&
                                        power?.isDeviceIdleMode != true
                                }) { message ->
                                    if (current()) appendEvent("android", "Reconnect (network or wake) $message")
                                }
                            }
                        }
                        val effectiveCover = when {
                            !connected -> null
                            c != null -> c.currentCover
                            else -> st.cover
                        }
                        val effectiveCarrier = if (connected) c?.currentCarrier ?: st.carrier else null
                        val currentState = _uiState.value
                        val effectiveDetail = st.setupFailure ?: st.terminalReason ?: if (
                            st.phase == "failed" && st.recovery?.active != true
                        ) {
                            "See Stats & Logs for connection events."
                        } else {
                            null
                        }
                        if (st.setupFailure != null && st.setupFailure != currentState.detail) {
                            appendEvent("service", st.setupFailure)
                        }
                        publishState(
                            currentState.copy(
                                running = true,
                                phase = st.phase,
                                headline = headline,
                                detail = effectiveDetail,
                                peer = st.peer ?: profile.udpPeer,
                                cover = effectiveCover,
                                effectiveCarrier = effectiveCarrier,
                                carrierSwitches = c?.switches ?: 0L,
                                availableCovers = if (connected) c?.availableCovers.orEmpty() else emptySet(),
                                coverRefusal = c?.refusal,
                                metrics = m,
                                txBytesPerSec = sample?.txBytesPerSec ?: 0f,
                                rxPacketsPerSec = sample?.rxPacketsPerSec ?: 0f,
                                rttMicros = m?.rttMicros,
                                sendRateBytesPerSec = if (connected) st.sendRateBytesPerSec else null,
                                receiveRateBytesPerSec = if (connected) st.receiveRateBytesPerSec else null,
                                profileName = profile.profileDir.name,
                                recoveryAttempt = st.recovery?.attempt ?: 0,
                                recoveryMaxAttempts = st.recovery?.maxAttempts ?: 0,
                                tuning = tuning,
                                tunnelTest = testState,
                                hubSession = st.hubSession,
                                meters = meters,
                                history = updatedHistory,
                            ),
                        )
                        updateNotification(listOfNotNull(headline, effectiveCover ?: effectiveCarrier).joinToString(" · "))
                    } catch (e: Exception) {
                        previous = null
                        if (sessionToken.get() == token && active.get()) {
                            publishState(
                                _uiState.value.copy(
                                    metrics = null,
                                    meters = emptyList(),
                                    history = emptyList(),
                                    rttMicros = null,
                                    txBytesPerSec = 0f,
                                    rxPacketsPerSec = 0f,
                                    availableCovers = emptySet(),
                                    coverRefusal = null,
                                    tuning = null,
                                    sendRateBytesPerSec = null,
                                    receiveRateBytesPerSec = null,
                                ),
                            )
                        }
                        pollFailures += 1
                        if (pollFailures <= 3 || pollFailures % 10 == 0) {
                            Log.w(TAG, "Local API v5 poll failed (#$pollFailures): ${e.javaClass.simpleName}: ${e.message}")
                        }
                    }
                }
                delay(1200L)
            }
        }
    }

    private fun triggerReconnect(reason: String) {
        requestChange("Reconnect ($reason)", LocalChange.Reconnect)
    }

    private fun triggerCarrierSwitch(target: String) {
        val client = apiClient ?: return
        val state = _uiState.value
        if (!state.running || state.phase != "connected" || target !in state.availableCovers || state.cover == target) return
        val token = sessionToken.get()
        serviceScope.launch {
            try {
                val res = client.carrierSwitch(target)
                if (sessionToken.get() != token) return@launch
                appendEvent("android", "Active UDP cover is ${res.currentCover}")
                Log.i(TAG, "Carrier switch -> $target result=${res.currentCover}")
            } catch (e: Exception) {
                if (sessionToken.get() != token) return@launch
                appendEvent("android", "Cover switch to $target failed: ${e.message}")
                Log.w(TAG, "Carrier switch to $target failed: ${e.message}")
            }
        }
    }

    private fun triggerTuningSwitch(setting: TuningSettingSnapshot) {
        val tuning = _uiState.value.tuning ?: return
        if (setting == tuning.current || setting !in tuning.entries) return
        requestChange("Tuning ${setting.repair} MTU ${setting.deviceMtu}/${setting.pathMtu}", LocalChange.Tune(setting))
    }

    private fun triggerRateBudget(sendBytes: Long, receiveBytes: Long) {
        if (sendBytes !in LIVE_RATE_RANGE || receiveBytes !in LIVE_RATE_RANGE) return
        requestChange("Budget $sendBytes/$receiveBytes B/s", LocalChange.Budget(sendBytes, receiveBytes))
    }

    private fun requestChange(label: String, change: LocalChange) {
        val token = sessionToken.get()
        val client = apiClient ?: return
        serviceScope.launch {
            fun current() = isActive && sessionToken.get() == token && active.get() && apiClient === client
            if (change != LocalChange.Reconnect && _uiState.value.phase != "connected") return@launch
            client.changes.run(change, ::current) { message ->
                if (current()) appendEvent("android", "$label $message")
            }
        }
    }

    private fun triggerTestPing(count: Int) {
        val client = apiClient ?: return
        serviceScope.launch {
            try {
                val snap = client.testStartPing(count = count)
                publishState(_uiState.value.copy(tunnelTest = snap))
                appendEvent("android", "Started in-process tunnel ping ($count probes)")
            } catch (e: Exception) {
                appendEvent("android", "Tunnel ping start failed: ${e.message}")
            }
        }
    }

    private fun triggerTestSpeed(direction: String, streams: Int, durationMs: Int) {
        val client = apiClient ?: return
        serviceScope.launch {
            try {
                val snap = client.testStartSpeed(direction, streams, durationMs)
                publishState(_uiState.value.copy(tunnelTest = snap))
                appendEvent("android", "Started in-process tunnel $direction test ($streams streams)")
            } catch (e: Exception) {
                appendEvent("android", "Tunnel speed start failed: ${e.message}")
            }
        }
    }

    private fun triggerTestCancel(id: Long) {
        val client = apiClient ?: return
        serviceScope.launch {
            try {
                val snap = client.testCancel(id)
                publishState(_uiState.value.copy(tunnelTest = snap))
                appendEvent("android", "Tunnel test #$id is ${snap.state}")
            } catch (e: Exception) {
                appendEvent("android", "Tunnel test cancel failed: ${e.message}")
            }
        }
    }

    private fun scrubEphemeralSecrets() {
        val dir = ephemeralRuntimeDir
        ephemeralRuntimeDir = null
        if (dir != null) {
            KeystoreSecretStore.scrubDirectory(dir)
        }
    }

    private fun requestStopTunnel(reason: String, failed: Boolean, detail: String?) {
        // Advance token immediately so any concurrent start or exit watcher yields,
        // and run process/broker teardown off the main thread to avoid UI stalls.
        val stopToken = sessionToken.incrementAndGet()
        stickyProfile.clear()
        serviceScope.launch {
            teardownSessionSync(
                expectedToken = stopToken,
                reason = reason,
                failed = failed,
                detail = detail,
                stopService = true,
            )
        }
    }

    private fun stopForegroundIfCurrent(token: Long) {
        if (sessionToken.get() == token) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            val id = lastStartId.get()
            if (id >= 0) {
                stopSelf(id)
            } else {
                stopSelf()
            }
        }
    }

    private fun teardownSessionSync(
        expectedToken: Long?,
        reason: String,
        failed: Boolean,
        detail: String?,
        stopService: Boolean,
    ) {
        synchronized(lifecycleLock) {
            teardownLocked(expectedToken, reason, failed, detail, stopService)
        }
    }

    private fun teardownLocked(
        expectedToken: Long?,
        reason: String,
        failed: Boolean,
        detail: String?,
        stopService: Boolean,
    ) {
        if (expectedToken != null && sessionToken.get() != expectedToken) {
            return
        }
        val wasActive = active.getAndSet(false)
        if (stopService) stickyProfile.clear()
        pollJob?.cancel()
        pollJob = null

        networkCallback?.let { cb ->
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {
            }
        }
        networkCallback = null

        // Closing the FD broker closes the 'M' monitor socket and the owned TUN FD,
        // signaling l2tunnel-android-service to shut down cleanly with zero leaked FDs.
        try {
            broker?.close()
        } catch (_: Exception) {
        }
        broker = null

        childProcess?.let { proc ->
            try {
                proc.stop()
            } catch (_: Exception) {
            }
        }
        childProcess = null

        scrubEphemeralSecrets()

        // Rust removes its own socket by inode. A forced exit is handled
        // on the next start after checking the remaining entry's type.
        apiSocketFile = null
        apiClient = null

        if (wasActive || _uiState.value.running) {
            appendEvent("android", "Tunnel stopped ($reason)")
            publishState(
                VpnUiState(
                    running = false,
                    phase = if (failed) "failed" else "disconnected",
                    headline = reason,
                    detail = detail,
                    profileName = activeProfile?.profileDir?.name,
                ),
            )
        }
        if (stopService && (expectedToken == null || sessionToken.get() == expectedToken)) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            val id = lastStartId.get()
            if (id >= 0) {
                stopSelf(id)
            } else {
                stopSelf()
            }
        }
    }

    private fun appendEvent(source: String, message: String) {
        val entry = UiEventEntry(System.currentTimeMillis(), source, message)
        _uiState.update { it.copy(events = (it.events + entry).takeLast(MAX_EVENT_ENTRIES)) }
    }

    private fun formatHeadline(st: ServiceStatusSnapshot): String {
        val rec = st.recovery
        if (rec != null && rec.active) {
            return "Reconnecting (${rec.attempt}/${rec.maxAttempts})…"
        }
        if (st.setupFailure != null) return "Connection failed"
        return when (st.phase) {
            "connected" -> "Connected"
            "authenticating", "preparing" -> "Connecting…"
            "stopping" -> "Disconnecting…"
            "failed" -> when (st.terminalReason) {
                "lease_expired" -> "Session lease expired"
                "counter_exhausted" -> "Key counter limit reached"
                "peer_timeout" -> "Peer unreachable"
                "recovery_exhausted" -> "Reconnect attempts exhausted"
                else -> "Connection failed"
            }
            else -> "Disconnected"
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_channel_desc)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, L2TunnelVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.action_disconnect), stopIntent)
            .build()
    }

    private fun startForegroundServiceNotification(text: String) {
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun publishState(state: VpnUiState) {
        // A status poll may have started before an operation completed.
        _uiState.update { state.copy(events = it.events) }
    }

    companion object {
        private const val TAG = "L2TunnelVpnService"
        private const val CHANNEL_ID = "l2tunnel_vpn_status"
        private const val NOTIFICATION_ID = 1001
        private const val NATIVE_BINARY_NAME = "libl2tunnel_android_service.so"
        private const val MAX_HISTORY_SAMPLES = 60
        private const val MAX_EVENT_ENTRIES = 200
        private val BROKER_SEQ = AtomicLong(0L)

        const val ACTION_START = "dev.l2tunnel.android.action.START"
        const val ACTION_STOP = "dev.l2tunnel.android.action.STOP"
        const val ACTION_RECONNECT = "dev.l2tunnel.android.action.RECONNECT"
        const val ACTION_SWITCH_COVER = "dev.l2tunnel.android.action.SWITCH_COVER"
        const val ACTION_TUNE_SWITCH = "dev.l2tunnel.android.action.TUNE_SWITCH"
        const val ACTION_RATE_BUDGET = "dev.l2tunnel.android.action.RATE_BUDGET"
        const val ACTION_TEST_PING = "dev.l2tunnel.android.action.TEST_PING"
        const val ACTION_TEST_SPEED = "dev.l2tunnel.android.action.TEST_SPEED"
        const val ACTION_TEST_CANCEL = "dev.l2tunnel.android.action.TEST_CANCEL"

        const val EXTRA_PROFILE_DIR = "profile_dir"
        const val EXTRA_COVER = "cover"
        const val EXTRA_TUNE_REPAIR = "tune_repair"
        const val EXTRA_TUNE_DEV_MTU = "tune_dev_mtu"
        const val EXTRA_TUNE_PATH_MTU = "tune_path_mtu"
        const val EXTRA_SEND_RATE_BPS = "send_rate_bps"
        const val EXTRA_RECV_RATE_BPS = "recv_rate_bps"
        const val EXTRA_TEST_COUNT = "test_count"
        const val EXTRA_TEST_DIRECTION = "test_direction"
        const val EXTRA_TEST_STREAMS = "test_streams"
        const val EXTRA_TEST_DURATION_MS = "test_duration_ms"
        const val EXTRA_TEST_ID = "test_id"

        private val _uiState = MutableStateFlow(VpnUiState())
        val uiState: StateFlow<VpnUiState> = _uiState.asStateFlow()
    }
}
