package dev.l2tunnel.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.FolderShared
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.core.content.ContextCompat
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import dev.l2tunnel.android.ui.ConnectionScreen
import dev.l2tunnel.android.ui.L2TunnelTheme
import dev.l2tunnel.android.ui.OverviewScreen
import dev.l2tunnel.android.ui.ProfilesScreen
import dev.l2tunnel.android.ui.StatsScreen
import dev.l2tunnel.android.ui.UiTestTags
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.io.File
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/** Android can recreate a task with another copy of its original provisioning intent. */
internal fun takeIncomingShareUri(intent: Intent?, restored: Boolean): String? {
    val data = intent?.data ?: return null
    if (intent.action != Intent.ACTION_VIEW || !data.scheme.equals("l2tunnel", ignoreCase = true)) return null
    // Do not retain a full provisioning URI on the activity or in saved instance state.
    intent.setData(null)
    if (restored || intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return null
    return data.toString()
}

/**
 * Jetpack Compose + Material 3 (Material You) Android client host (CL-28..CL-31).
 *
 * Hosts 4 bottom-navigation tabs mirroring the desktop GUI (Overview, Connection,
 * Profiles & Keys, Stats & Logs) while delegating all tunnel lifecycle, FD protection,
 * Keystore secret materialization, and Local API v5 operations to [L2TunnelVpnService].
 */
class MainActivity : ComponentActivity() {
    private lateinit var profileStore: ProfileStore

    private var profilesState by mutableStateOf<List<StoredProfileSummary>>(emptyList())
    private var activeProfileIdState by mutableStateOf<String?>(null)
    private var overviewErrorState by mutableStateOf<String?>(null)
    private var profileBannerState by mutableStateOf<String?>(null)
    private var pendingIncomingUri by mutableStateOf<String?>(null)
    private var privilegeStatusState by mutableStateOf(PrivilegeStatus())
    private val documents by viewModels<DocumentRequests>()
    private val probeExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "l2t-priv-probe").apply { isDaemon = true }
    }
    private val shizukuBinderListener = Shizuku.OnBinderReceivedListener {
        refreshPrivilegeStatusAsync()
    }
    private val shizukuDeadListener = Shizuku.OnBinderDeadListener {
        refreshPrivilegeStatusAsync()
    }
    private val shizukuPermListener = Shizuku.OnRequestPermissionResultListener { requestCode, _ ->
        if (requestCode == PrivilegeManager.SHIZUKU_PERMISSION_REQUEST_CODE) {
            refreshPrivilegeStatusAsync()
        }
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnServiceForActiveProfile()
        } else {
            overviewErrorState = "VPN authorization declined by user."
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        // Proceed regardless; foreground notification is still posted by VpnService.
    }

    private val importZipLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) handleZipImport(uri)
    }

    private val importSingleFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        val target = documents.takeKeyTarget()
        if (uri != null) {
            if (target != null) {
                handleSingleKeyImport(target.first, target.second, uri)
            } else {
                profileBannerState = "Key import expired. Select the key file again."
            }
        }
    }

    private val exportDiagnosticsLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri: Uri? ->
        // A document provider may block. Do not retain this Activity across rotation.
        val resolver = applicationContext.contentResolver
        val snapshot = L2TunnelVpnService.uiState.value
        val active = snapshot.displayProfile(profilesState, activeProfileIdState)
        val rootAvailable = privilegeStatusState.hasAnyRoot
        documents.finishExport(uri, { resolver.openOutputStream(it) }) { redact ->
            DiagnosticsExporter.buildReportJson(BuildConfig.VERSION_NAME, snapshot, active, redact, rootAvailable)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        profileStore = ProfileStore(
            profilesRoot = File(noBackupFilesDir, "profiles"),
            legacyDefaultDir = File(filesDir, "profiles/default"),
        )
        reloadProfiles()
        pendingIncomingUri = takeIncomingShareUri(intent, restored = savedInstanceState != null)
        try {
            Shizuku.addBinderReceivedListenerSticky(shizukuBinderListener)
            Shizuku.addBinderDeadListener(shizukuDeadListener)
            Shizuku.addRequestPermissionResultListener(shizukuPermListener)
        } catch (_: Throwable) {
        }
        refreshPrivilegeStatusAsync()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        setContent {
            L2TunnelTheme {
                L2TunnelAppRoot()
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeIncomingShareUri(intent, restored = false)?.let { pendingIncomingUri = it }
    }

    override fun onResume() {
        super.onResume()
        reloadProfiles()
        refreshPrivilegeStatusAsync()
    }

    override fun onDestroy() {
        try {
            Shizuku.removeBinderReceivedListener(shizukuBinderListener)
            Shizuku.removeBinderDeadListener(shizukuDeadListener)
            Shizuku.removeRequestPermissionResultListener(shizukuPermListener)
        } catch (_: Throwable) {
        }
        probeExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun refreshPrivilegeStatusAsync() {
        try {
            probeExecutor.execute {
                val probed = PrivilegeManager.probe(applicationContext)
                runOnUiThread {
                    privilegeStatusState = probed
                }
            }
        } catch (_: Exception) {
        }
    }

    @OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
    @Composable
    private fun L2TunnelAppRoot() {
        val vpnState by L2TunnelVpnService.uiState.collectAsStateWithLifecycle()
        var selectedTab by rememberSaveable { mutableIntStateOf(0) }
        val activeSummary = profilesState.firstOrNull { it.id == activeProfileIdState }
        if (pendingIncomingUri != null && selectedTab != 2) {
            selectedTab = 2
        }

        val tabs = listOf(
            Triple("Overview", Icons.Filled.Home, 0),
            Triple("Connection", Icons.Filled.Tune, 1),
            Triple("Profiles", Icons.Filled.FolderShared, 2),
            Triple("Stats", Icons.Filled.Assessment, 3),
        )

        val config = LocalConfiguration.current
        val isWide = config.orientation == Configuration.ORIENTATION_LANDSCAPE || config.screenWidthDp >= 600

        Scaffold(
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            topBar = {
                if (!isWide) {
                    TopAppBar(
                        title = {
                            Text(
                                text = when (selectedTab) {
                                    0 -> "l2tunnel"
                                    1 -> "Connection"
                                    2 -> "Profiles & Keys"
                                    else -> "Stats & Logs"
                                },
                            )
                        },
                    )
                }
            },
            bottomBar = {
                if (!isWide) {
                    NavigationBar {
                        tabs.forEach { (label, icon, index) ->
                            NavigationBarItem(
                                modifier = Modifier.testTag(UiTestTags.navTab(index)),
                                selected = selectedTab == index,
                                onClick = { selectedTab = index },
                                icon = { Icon(icon, contentDescription = label) },
                                label = { Text(label) },
                            )
                        }
                    }
                }
            },
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                if (isWide) {
                    NavigationRail(modifier = Modifier.fillMaxHeight()) {
                        tabs.forEach { (label, icon, index) ->
                            NavigationRailItem(
                                modifier = Modifier.testTag(UiTestTags.navTab(index)),
                                selected = selectedTab == index,
                                onClick = { selectedTab = index },
                                icon = { Icon(icon, contentDescription = label) },
                                label = { Text(label) },
                            )
                        }
                    }
                    VerticalDivider()
                }
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                ) {
                    when (selectedTab) {
                        0 -> OverviewScreen(
                            state = vpnState,
                            profiles = profilesState,
                            activeProfile = activeSummary,
                            inlineError = overviewErrorState,
                            isWideLayout = isWide,
                            privilegeStatus = privilegeStatusState,
                            onSelectProfile = { id -> selectProfile(id) },
                            onConnect = { requestVpnAndStart() },
                            onReconnect = { sendServiceAction(L2TunnelVpnService.ACTION_RECONNECT) },
                            onDisconnect = { sendServiceAction(L2TunnelVpnService.ACTION_STOP) },
                            onOpenProfilesTab = { selectedTab = 2 },
                            onRequestShizukuPermission = {
                                if (!PrivilegeManager.requestShizukuPermission()) {
                                    overviewErrorState = "Shizuku service is not running. Start Shizuku with Root first."
                                }
                                refreshPrivilegeStatusAsync()
                            },
                            onOpenRootManager = { pkg ->
                                val launch = packageManager.getLaunchIntentForPackage(pkg)
                                if (launch != null) {
                                    startActivity(launch)
                                } else {
                                    overviewErrorState = "Could not open root manager ($pkg)."
                                }
                            },
                            onRefreshPrivilege = { refreshPrivilegeStatusAsync() },
                        )
                        1 -> ConnectionScreen(
                            state = vpnState,
                            isWideLayout = isWide,
                            onSwitchCover = { target ->
                                startService(
                                    Intent(this@MainActivity, L2TunnelVpnService::class.java)
                                        .setAction(L2TunnelVpnService.ACTION_SWITCH_COVER)
                                        .putExtra(L2TunnelVpnService.EXTRA_COVER, target),
                                )
                            },
                            onTuningSwitch = { setting ->
                                startService(
                                    Intent(this@MainActivity, L2TunnelVpnService::class.java)
                                        .setAction(L2TunnelVpnService.ACTION_TUNE_SWITCH)
                                        .putExtra(L2TunnelVpnService.EXTRA_TUNE_REPAIR, setting.repair)
                                        .putExtra(L2TunnelVpnService.EXTRA_TUNE_DEV_MTU, setting.deviceMtu)
                                        .putExtra(L2TunnelVpnService.EXTRA_TUNE_PATH_MTU, setting.pathMtu),
                                )
                            },
                            onRateBudgetSet = { sendBps, recvBps ->
                                startService(
                                    Intent(this@MainActivity, L2TunnelVpnService::class.java)
                                        .setAction(L2TunnelVpnService.ACTION_RATE_BUDGET)
                                        .putExtra(L2TunnelVpnService.EXTRA_SEND_RATE_BPS, sendBps)
                                        .putExtra(L2TunnelVpnService.EXTRA_RECV_RATE_BPS, recvBps),
                                )
                            },
                            onTestPing = { count ->
                                startService(
                                    Intent(this@MainActivity, L2TunnelVpnService::class.java)
                                        .setAction(L2TunnelVpnService.ACTION_TEST_PING)
                                        .putExtra(L2TunnelVpnService.EXTRA_TEST_COUNT, count),
                                )
                            },
                            onTestSpeed = { dir, streams, durationMs ->
                                startService(
                                    Intent(this@MainActivity, L2TunnelVpnService::class.java)
                                        .setAction(L2TunnelVpnService.ACTION_TEST_SPEED)
                                        .putExtra(L2TunnelVpnService.EXTRA_TEST_DIRECTION, dir)
                                        .putExtra(L2TunnelVpnService.EXTRA_TEST_STREAMS, streams)
                                        .putExtra(L2TunnelVpnService.EXTRA_TEST_DURATION_MS, durationMs),
                                )
                            },
                            onTestCancel = { id ->
                                startService(
                                    Intent(this@MainActivity, L2TunnelVpnService::class.java)
                                        .setAction(L2TunnelVpnService.ACTION_TEST_CANCEL)
                                        .putExtra(L2TunnelVpnService.EXTRA_TEST_ID, id),
                                )
                            },
                        )
                        2 -> ProfilesScreen(
                            profiles = profilesState,
                            activeProfileId = activeProfileIdState,
                            statusBanner = profileBannerState,
                            isWideLayout = isWide,
                            incomingShareUri = pendingIncomingUri,
                            onConsumeIncomingShareUri = { pendingIncomingUri = null },
                            onSelectProfile = { id -> selectProfile(id) },
                            onImportZip = {
                                importZipLauncher.launch(arrayOf("application/zip", "application/octet-stream", "*/*"))
                            },
                            onImportShareUri = { uriText, customName ->
                                try {
                                    val (isHub, hasFullClientSecrets) = when (val any = AnyShareUri.decode(uriText)) {
                                        is AnyShareUri.Common -> {
                                            val full = any.profile.secrets.admission != null &&
                                                any.profile.secrets.noisePrivate != null &&
                                                any.profile.secrets.memberPk8 != null
                                            any.profile.secrets.zeroize()
                                            false to full
                                        }
                                        is AnyShareUri.Hub -> {
                                            val full = any.profile.secrets.noisePrivate != null &&
                                                any.profile.secrets.memberPk8 != null &&
                                                (any.profile.noise != "ikpsk2" || any.profile.secrets.noisePsk != null)
                                            any.profile.secrets.zeroize()
                                            true to full
                                        }
                                    }
                                    val nativeBin = File(applicationInfo.nativeLibraryDir, "libl2tunnel_android_service.so")
                                    val defaultPlan = resources.openRawResource(R.raw.default_common_plan).use { it.readBytes() }
                                    val defaultTapPlan = resources.openRawResource(R.raw.default_common_plan_tap).use { it.readBytes() }
                                    val imported = profileStore.importShareUri(
                                        uriText = uriText,
                                        overrideName = customName,
                                        nativeBinary = nativeBin,
                                        defaultCommonPlanBytes = defaultPlan,
                                        defaultTapCommonPlanBytes = defaultTapPlan,
                                    )
                                    reloadProfiles()
                                    overviewErrorState = null
                                    profileBannerState = when {
                                        !imported.isValid ->
                                            "Imported '${imported.id}' from Share URI (${imported.validationError})."
                                        isHub && hasFullClientSecrets ->
                                            "Imported Hub profile '${imported.id}' from Full Provisioning URI (Keystore AES-GCM sealed, ready to connect)."
                                        isHub ->
                                            "Imported Hub profile '${imported.id}' from Public URI with new local keys — register noise-client.pub & member.pub in hub-server.json before connecting."
                                        hasFullClientSecrets ->
                                            "Imported '${imported.id}' from Full Provisioning URI (Keystore AES-GCM sealed, ready to connect)."
                                        else ->
                                            "Imported '${imported.id}' from Public URI with new local keys — register noise-client.pub, member.pub & admission.key on the server before connecting (or import a Full Provisioning URI)."
                                    }
                                    null
                                } catch (e: Exception) {
                                    e.message ?: "Invalid share URI"
                                }
                            },
                            onBuildShareUri = { id, includeSecrets ->
                                profileStore.exportShareUri(id, includeSecrets)
                            },
                            onSystemShareText = { text, subject ->
                                val share = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_SUBJECT, subject)
                                    putExtra(Intent.EXTRA_TEXT, text)
                                }
                                startActivity(Intent.createChooser(share, "Share l2tunnel profile URI"))
                            },
                            onCreateProfile = { newId ->
                                try {
                                    val nativeBin = File(applicationInfo.nativeLibraryDir, "libl2tunnel_android_service.so")
                                    val defaultPlan = resources.openRawResource(R.raw.default_common_plan).use { it.readBytes() }
                                    val created = profileStore.createNewProfile(newId, nativeBin, defaultPlan)
                                    reloadProfiles()
                                    profileBannerState = if (created.keystoreSealed) {
                                        "Created '${created.id}' with fresh Keystore AES-GCM keys & default common.json. Add server Peer Noise Pubkey in Edit."
                                    } else {
                                        "Created '${created.id}'. Generate keys or attach key files in Edit."
                                    }
                                    created.id
                                } catch (e: Exception) {
                                    profileBannerState = "Create failed: ${e.message}"
                                    null
                                }
                            },
                            onGenerateKeystoreKeys = { id ->
                                try {
                                    val nativeBin = File(applicationInfo.nativeLibraryDir, "libl2tunnel_android_service.so")
                                    val defaultPlan = resources.openRawResource(R.raw.default_common_plan).use { it.readBytes() }
                                    profileStore.generateKeysIntoKeystore(id, nativeBin, defaultPlan)
                                    reloadProfiles()
                                    profileBannerState = "Generated fresh client keys sealed in Android Keystore AES-GCM for '$id'."
                                } catch (e: Exception) {
                                    profileBannerState = "Keygen failed: ${e.message}"
                                }
                            },
                            onSaveHexKey = { id, fileName, hexText ->
                                try {
                                    profileStore.saveHexKey32(id, fileName, hexText)
                                    reloadProfiles()
                                    profileBannerState = "Saved '$fileName' into profile '$id'."
                                    null
                                } catch (e: Exception) {
                                    e.message ?: "Invalid 64-hex key"
                                }
                            },
                            onSaveProfile = { id, updated ->
                                try {
                                    val defaultPlan = resources.openRawResource(R.raw.default_common_plan).use { it.readBytes() }
                                    val defaultTapPlan = resources.openRawResource(R.raw.default_common_plan_tap).use { it.readBytes() }
                                    profileStore.saveEditedProfile(id, updated, defaultPlan, defaultTapPlan)
                                    reloadProfiles()
                                    profileBannerState = "Saved profile '$id'."
                                } catch (e: Exception) {
                                    profileBannerState = "Save failed: ${e.message}"
                                }
                            },
                            onDuplicateProfile = { src, dst ->
                                try {
                                    val dup = profileStore.duplicateProfile(src, dst)
                                    reloadProfiles()
                                    profileBannerState = "Duplicated '$src' -> '${dup.id}' (Keystore sealed)."
                                } catch (e: Exception) {
                                    profileBannerState = "Duplicate failed: ${e.message}"
                                }
                            },
                            onDeleteProfile = { id ->
                                profileStore.deleteProfile(id)
                                reloadProfiles()
                                profileBannerState = "Wiped and deleted profile '$id'."
                            },
                            onSealKeystore = { id ->
                                try {
                                    profileStore.sealProfileWithKeystore(id)
                                    reloadProfiles()
                                    profileBannerState = "Sealed '$id' private keys with Android Keystore AES-256-GCM."
                                } catch (e: Exception) {
                                    profileBannerState = "Keystore seal failed: ${e.message}"
                                }
                            },
                            onReplaceKeyFile = { id, fileName ->
                                documents.beginKeyImport(id, fileName)
                                importSingleFileLauncher.launch(arrayOf("*/*"))
                            },
                        )
                        else -> StatsScreen(
                            state = vpnState,
                            isWideLayout = isWide,
                            exportStatus = documents.exportStatus,
                            onExportDiagnostics = { redact ->
                                documents.beginExport(redact)
                                val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
                                exportDiagnosticsLauncher.launch("l2tunnel-diagnostics-$ts.json")
                            },
                        )
                    }
                }
            }
        }
    }

    private fun reloadProfiles() {
        val previous = profilesState.firstOrNull { it.id == activeProfileIdState }
        profilesState = profileStore.listProfiles()
        activeProfileIdState = profileStore.activeProfileId()
        val current = profilesState.firstOrNull { it.id == activeProfileIdState }
        if (previous?.id != current?.id || previous?.isValid != current?.isValid ||
            previous?.validationError != current?.validationError
        ) {
            overviewErrorState = null
        }
    }

    private fun selectProfile(id: String) {
        try {
            profileStore.setActiveProfile(id)
            activeProfileIdState = id
            overviewErrorState = null
        } catch (e: Exception) {
            profileBannerState = "Could not select '$id': ${e.message}"
        }
    }

    private fun requestVpnAndStart() {
        reloadProfiles()
        val activeId = activeProfileIdState
        val activeSummary = profilesState.firstOrNull { it.id == activeId }
        if (activeSummary == null || !activeSummary.isValid) {
            overviewErrorState = activeSummary?.validationError
                ?: "No profile installed. Import a .zip profile bundle in Profiles & Keys."
            return
        }
        overviewErrorState = null
        val usesVpnTun = activeSummary.profile?.usesVpnServiceTun != false
        if (usesVpnTun) {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
                return
            }
        }
        startVpnServiceForActiveProfile()
    }

    private fun startVpnServiceForActiveProfile() {
        val activeId = activeProfileIdState ?: return
        val dir = profileStore.profileDir(activeId)
        val intent = Intent(this, L2TunnelVpnService::class.java)
            .setAction(L2TunnelVpnService.ACTION_START)
            .putExtra(L2TunnelVpnService.EXTRA_PROFILE_DIR, dir.absolutePath)
        ContextCompat.startForegroundService(this, intent)
    }

    private fun sendServiceAction(action: String) {
        val intent = Intent(this, L2TunnelVpnService::class.java).setAction(action)
        startService(intent)
    }

    private fun handleZipImport(uri: Uri) {
        try {
            val baseName = resolveDisplayName(uri)
                ?.substringBeforeLast('.')
                ?.ifBlank { "imported" }
                ?: "imported"
            val stream = contentResolver.openInputStream(uri)
                ?: throw IllegalStateException("Cannot open selected file")
            stream.use { input ->
                val imported = profileStore.importZipBundle(baseName, input)
                reloadProfiles()
                overviewErrorState = null
                profileBannerState = "Imported '${imported.id}' and sealed private keys with Android Keystore."
            }
        } catch (e: Exception) {
            profileBannerState = "Import failed: ${e.message}"
        }
    }

    private fun handleSingleKeyImport(profileId: String, fileName: String, uri: Uri) {
        try {
            val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                ?: throw IllegalStateException("Cannot open selected key file")
            try {
                profileStore.saveCredentialFile(profileId, fileName, bytes)
            } finally {
                bytes.fill(0)
            }
            reloadProfiles()
            profileBannerState = "Updated '$fileName' in profile '$profileId'."
        } catch (e: Exception) {
            profileBannerState = "Key update failed: ${e.message}"
        }
    }

    private fun resolveDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        } catch (_: Exception) {
            null
        }
    }
}

/** Save only picker routing metadata. URIs, file contents and reports never enter saved state. */
internal class DocumentRequests(private val saved: SavedStateHandle) : ViewModel() {
    var exportStatus by mutableStateOf<DiagnosticsExportStatus?>(null)
        private set

    fun beginKeyImport(profileId: String, fileName: String) {
        saved["keyTarget"] = arrayOf(profileId, fileName)
    }

    fun takeKeyTarget(): Pair<String, String>? =
        saved.remove<Array<String>>("keyTarget")?.let { (id, file) -> id to file }

    fun beginExport(redact: Boolean) {
        exportStatus = null
        saved["redact"] = redact
    }

    fun finishExport(uri: Uri?, open: (Uri) -> OutputStream?, report: (Boolean) -> String) {
        val redact = saved.remove<Boolean>("redact")
        when {
            uri == null -> exportStatus = DiagnosticsExportStatus.Canceled
            redact == null -> exportStatus = DiagnosticsExportStatus.Failed
            else -> {
                exportStatus = DiagnosticsExportStatus.Writing
                viewModelScope.launch {
                    exportStatus = withContext(Dispatchers.IO) {
                        writeDiagnostics(redact, { open(uri) }, report)
                    }
                }
            }
        }
    }
}

enum class DiagnosticsExportStatus(val message: String) {
    Writing("Saving diagnostics…"),
    Redacted("Diagnostics saved with endpoint redaction."),
    Unredacted("Diagnostics saved without endpoint redaction."),
    Canceled("Diagnostics export canceled."),
    Failed("Could not save diagnostics. Choose a writable location and try again."),
}

internal fun writeDiagnostics(
    redact: Boolean,
    open: () -> OutputStream?,
    report: (Boolean) -> String,
): DiagnosticsExportStatus = try {
    val json = report(redact)
    checkNotNull(open()).bufferedWriter(Charsets.UTF_8).use { it.write(json) }
    if (redact) DiagnosticsExportStatus.Redacted else DiagnosticsExportStatus.Unredacted
} catch (_: Exception) {
    // Provider exceptions can include file paths and URIs. Keep the visible failure generic.
    DiagnosticsExportStatus.Failed
}
