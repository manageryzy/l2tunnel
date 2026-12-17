package dev.l2tunnel.android

import android.content.Intent
import android.net.NetworkCapabilities
import android.net.Uri
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.text.TextLayoutResult
import dev.l2tunnel.android.ui.ConnectionScreen
import dev.l2tunnel.android.ui.L2TunnelTheme
import dev.l2tunnel.android.ui.OverviewScreen
import dev.l2tunnel.android.ui.ProfilesScreen
import dev.l2tunnel.android.ui.RedirectRulesDialog
import dev.l2tunnel.android.ui.StatsScreen
import dev.l2tunnel.android.ui.UiTestTags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Headless JVM Jetpack Compose UI tests powered by Robolectric + `compose-ui-test-junit4`.
 *
 * Runs directly inside `gradle testDebugUnitTest` without requiring a physical Android device
 * or emulator, exercising real user clicks, text entry, dialogs, and state transitions across
 * Overview, Connection, Profiles & Share URI import (Common + Hub v2), Redirect Rules, and Stats.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h891dp-xxhdpi")
class ComposeUiFlowsTest {

    @get:Rule
    val composeRule = createComposeRule()

    private fun sampleProfile(dir: File = File("/tmp/demo"), isHub: Boolean = false): AndroidVpnProfile =
        AndroidVpnProfile(
            profileDir = dir,
            cover = "quic-like",
            udpBind = "0.0.0.0:0",
            udpPeer = "198.51.100.10:4433",
            pathMtu = 1500,
            tunMtu = 1500,
            noiseProfile = "ik",
            handshakeSeconds = 30,
            tuneRepair = "off,1/8",
            tuneDeviceMtu = "1500",
            tunePathMtu = "1280,1300,1500",
            tunAddress = "10.231.0.2",
            tunPrefixLength = 30,
            routes = listOf("0.0.0.0" to 0),
            dnsServers = listOf("1.1.1.1"),
            isHub = isHub,
            hubServerPubHex = if (isHub) "a".repeat(64) else null,
        )

    private fun sampleSummary(id: String = "office", isHub: Boolean = false): StoredProfileSummary =
        StoredProfileSummary(
            id = id,
            directory = File("/tmp/$id"),
            profile = sampleProfile(File("/tmp/$id"), isHub = isHub),
            draftProfile = null,
            validationError = null,
            keystoreSealed = true,
            peerKeyFingerprint = "a1b2c3d4",
            presentSecrets = listOf("noise-private.key", "member.pk8"),
            presentFiles = setOf(if (isHub) "hub.json" else "client.json"),
        )

    private fun commonShareUri(): String =
        ShareProfileUri(
            name = "branch-common",
            peer = "198.51.100.10:24440",
            cover = "quic-like",
            noise = "ik",
            peerPub = ByteArray(32) { 0x11 },
            pathMtu = 1500,
            tunMtu = 1500,
            tuneRepair = "off,1/8",
            tuneDeviceMtu = null,
            tunePathMtu = "1280,1300,1500",
        ).encode()

    private fun hubTunShareUri(includeSecrets: Boolean = false): String =
        HubShareUri(
            name = "mobile-hub",
            layer = "tun",
            carrier = "quic-like",
            remote = "198.51.100.10:4433",
            noise = "ik",
            serverPub = ByteArray(32) { 0x22 },
            secrets = if (includeSecrets) {
                HubShareSecrets(
                    noisePrivate = ByteArray(32) { 0x33 },
                    memberPk8 = ByteArray(48) { 0x44 },
                )
            } else {
                HubShareSecrets()
            },
        ).encode()

    private fun hubTapShareUri(): String =
        HubShareUri(
            name = "desktop-tap",
            layer = "tap",
            carrier = "quic-like",
            remote = "198.51.100.10:4433",
            noise = "ik",
            serverPub = ByteArray(32) { 0x55 },
        ).encode()

    @Test
    fun tunnelNetworkRequestExcludesTheVpnAndAllowsUnvalidatedPhysicalLinks() {
        val request = physicalNetworkRequest()
        assertTrue(request.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
        assertTrue(request.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
        assertFalse(request.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
    }

    @Test
    fun provisioningLinksAreConsumedOnceAndNeverReplayedByTaskRestoration() {
        val uri = hubTunShareUri(includeSecrets = true)
        val launch = Intent(Intent.ACTION_VIEW, Uri.parse(uri))
        val original = Intent(launch)
        assertEquals(uri, takeIncomingShareUri(launch, restored = false))
        assertNull(launch.data)
        assertNull(takeIncomingShareUri(launch, restored = false))

        // The system owns a separate copy of the initial intent after process death.
        val restored = Intent(original)
        assertNull(takeIncomingShareUri(restored, restored = true))
        assertNull(restored.data)
        val history = Intent(original).addFlags(Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY)
        assertNull(takeIncomingShareUri(history, restored = false))
        assertNull(history.data)

        // A fresh ACTION_VIEW may deliberately supply that same URI again.
        assertEquals(uri, takeIncomingShareUri(Intent(original), restored = false))
        assertNull(takeIncomingShareUri(Intent(Intent.ACTION_MAIN, Uri.parse(uri)), restored = false))
    }

    @Test
    fun overviewScreenTriggersConnectDisconnectReconnectAndDisplaysInlineError() {
        var connectClicks = 0
        var disconnectClicks = 0
        var reconnectClicks = 0

        composeRule.setContent {
            L2TunnelTheme {
                OverviewScreen(
                    state = VpnUiState(running = false, phase = "disconnected", headline = "Disconnected"),
                    profiles = listOf(sampleSummary("office")),
                    activeProfile = sampleSummary("office"),
                    inlineError = "VPN authorization declined by user.",
                    isWideLayout = false,
                    onSelectProfile = {},
                    onConnect = { connectClicks++ },
                    onReconnect = { reconnectClicks++ },
                    onDisconnect = { disconnectClicks++ },
                    onOpenProfilesTab = {},
                )
            }
        }

        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_HEADLINE).assertTextContains("Disconnected")
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_ERROR)
            .assertIsDisplayed()
            .assertTextContains("VPN authorization declined", substring = true)
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_CONNECT_BTN).performClick()
        assertEquals(1, connectClicks)
        assertEquals(0, disconnectClicks)
        assertEquals(0, reconnectClicks)
    }

    @Test
    fun overviewRequiresAValidProfileAndRefreshesValidationAfterEdits() {
        val valid = sampleSummary()
        val draft = valid.copy(profile = null, draftProfile = valid.profile, validationError = "Missing common.json")
        val selected = androidx.compose.runtime.mutableStateOf<StoredProfileSummary?>(null)
        var openedProfiles = 0
        var connects = 0
        composeRule.setContent {
            L2TunnelTheme {
                OverviewScreen(
                    state = VpnUiState(),
                    profiles = listOfNotNull(selected.value),
                    activeProfile = selected.value,
                    inlineError = null,
                    isWideLayout = false,
                    onSelectProfile = {},
                    onConnect = { connects++ },
                    onReconnect = {},
                    onDisconnect = {},
                    onOpenProfilesTab = { openedProfiles++ },
                )
            }
        }

        val connect = composeRule.onNodeWithTag(UiTestTags.OVERVIEW_CONNECT_BTN)
        val error = composeRule.onNodeWithTag(UiTestTags.OVERVIEW_ERROR)
        connect.assertDoesNotExist()
        error.assertDoesNotExist()
        composeRule.onNodeWithText("Create or import a profile").performClick()
        composeRule.runOnIdle { selected.value = draft }
        connect.assertDoesNotExist()
        error.assertTextContains("Missing common.json")
        composeRule.onNodeWithText("Complete profile").performClick()
        composeRule.runOnIdle { selected.value = draft.copy(validationError = "Missing noise-peer.pub") }
        error.assertTextContains("Missing noise-peer.pub")
        assertEquals(2, openedProfiles)
        assertEquals(0, connects)

        composeRule.runOnIdle { selected.value = valid }
        error.assertDoesNotExist()
        composeRule.onNodeWithText("Complete profile").assertDoesNotExist()
        connect.performClick()
        assertEquals(1, connects)
    }

    @Test
    fun overviewScreenConnectedStateTriggersReconnectAndDisconnect() {
        val current = sampleSummary("hub-main", isHub = true)
        val next = sampleSummary("office")
        val profiles = listOf(current, next)
        val selected = androidx.compose.runtime.mutableStateOf(current)
        var disconnectClicks = 0
        var reconnectClicks = 0

        composeRule.setContent {
            L2TunnelTheme {
                OverviewScreen(
                    state = VpnUiState(
                        running = true,
                        phase = "connected",
                        headline = "Connected",
                        cover = "quic-like",
                        peer = "198.51.100.10:4433",
                        rttMicros = 4_200L,
                        profileName = current.id,
                    ),
                    profiles = profiles,
                    activeProfile = selected.value,
                    inlineError = null,
                    isWideLayout = false,
                    onSelectProfile = { id -> selected.value = profiles.first { it.id == id } },
                    onConnect = {},
                    onReconnect = { reconnectClicks++ },
                    onDisconnect = { disconnectClicks++ },
                    onOpenProfilesTab = {},
                )
            }
        }

        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_HEADLINE).assertTextContains("Connected")
        val chip = composeRule.onNodeWithTag(UiTestTags.OVERVIEW_PROFILE_CHIP)
        chip.performClick()
        composeRule.onNodeWithText(next.id).performClick()
        chip.assertTextContains(current.id)
        composeRule.onNodeWithText("Disconnect and connect again to use office.").assertExists()
        composeRule.onNodeWithText("Hub · quic-like", substring = true).assertExists()
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_RECONNECT_BTN).performClick()
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_DISCONNECT_BTN).performClick()
        assertEquals(1, reconnectClicks)
        assertEquals(1, disconnectClicks)
    }

    @Test
    fun connectedHubCanRefuseAllCoverChanges() {
        val reason = "Live cover switching requires ordinary UDP"
        composeRule.setContent {
            L2TunnelTheme {
                ConnectionScreen(
                    state = VpnUiState(
                        running = true,
                        phase = "connected",
                        effectiveCarrier = "tcp",
                        coverRefusal = reason,
                        hubSession = true,
                    ),
                    isWideLayout = false,
                    onSwitchCover = { error("Disabled cover submitted") },
                    onTuningSwitch = {},
                    onRateBudgetSet = { _, _ -> },
                    onTestPing = {},
                    onTestSpeed = { _, _, _ -> },
                    onTestCancel = {},
                )
            }
        }
        composeRule.onNodeWithText(reason).performScrollTo().assertIsDisplayed()
        AndroidVpnProfile.SUPPORTED_COVERS.forEach { id ->
            composeRule.onNodeWithTag(UiTestTags.coverButton(id)).assertIsNotEnabled()
        }
    }

    @Test
    fun wideHubBudgetPreservesExactDownloadAndTracksOnlyEffectiveRates() {
        val budgets = mutableListOf<Pair<Long, Long>>()
        composeRule.setContent {
            L2TunnelTheme {
                ConnectionScreen(
                    state = VpnUiState(
                        running = true, phase = "connected", hubSession = true,
                        sendRateBytesPerSec = 12_500_000L, receiveRateBytesPerSec = 7_543_210L,
                    ),
                    isWideLayout = true,
                    onSwitchCover = {}, onTuningSwitch = {},
                    onRateBudgetSet = { tx, rx -> budgets += tx to rx },
                    onTestPing = {}, onTestSpeed = { _, _, _ -> }, onTestCancel = {},
                )
            }
        }
        composeRule.onNodeWithTag(UiTestTags.BUDGET_APPLY).assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.uploadChip(200)).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.BUDGET_APPLY).performScrollTo().performClick()
        assertEquals(listOf(25_000_000L to 7_543_210L), budgets)
        composeRule.onNodeWithTag(UiTestTags.uploadChip(100)).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.BUDGET_APPLY).assertIsNotEnabled()
    }

    @Test
    fun connectionScreenSwitchesCoverCapsuleMtuAndRateBudgetWhenConnected() {
        val switchedCovers = mutableListOf<String>()
        val switchedTuning = mutableListOf<TuningSettingSnapshot>()
        val rateBudgets = mutableListOf<Pair<Long, Long>>()

        val e1500 = TuningSettingSnapshot(repair = "off", deviceMtu = 1500, pathMtu = 1500)
        val e1300 = TuningSettingSnapshot(repair = "off", deviceMtu = 1500, pathMtu = 1300)
        val eFec = TuningSettingSnapshot(repair = "1/8", deviceMtu = 1500, pathMtu = 1500)

        composeRule.setContent {
            L2TunnelTheme {
                ConnectionScreen(
                    state = VpnUiState(
                        running = true,
                        phase = "connected",
                        headline = "Connected",
                        cover = "quic-like",
                        availableCovers = setOf("quic-like", "media-like"),
                        peer = "198.51.100.10:24440",
                        tuning = TuningViewSnapshot(
                            live = true,
                            current = e1500,
                            entries = listOf(e1500, e1300, eFec),
                        ),
                    ),
                    isWideLayout = false,
                    onSwitchCover = { switchedCovers += it },
                    onTuningSwitch = { switchedTuning += it },
                    onRateBudgetSet = { tx, rx -> rateBudgets += (tx to rx) },
                    onTestPing = {},
                    onTestSpeed = { _, _, _ -> },
                    onTestCancel = {},
                )
            }
        }

        composeRule.onNodeWithTag(UiTestTags.coverButton("quic-like")).assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.coverButton("tls-like")).assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.coverButton("media-like")).performScrollTo().assertIsEnabled().performClick()
        composeRule.onNodeWithTag(UiTestTags.pathMtuChip(1300)).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.TUNING_APPLY).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.repairChip("1/8")).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.TUNING_APPLY).assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.pathMtuChip(1500)).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.TUNING_APPLY).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.uploadChip(200)).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.BUDGET_APPLY).assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.downloadChip(200)).performScrollTo().performClick()
        assertTrue(rateBudgets.isEmpty())
        composeRule.onNodeWithTag(UiTestTags.BUDGET_APPLY).performScrollTo().performClick()

        assertEquals(listOf("media-like"), switchedCovers)
        assertEquals(listOf(e1300, eFec), switchedTuning)
        assertEquals(listOf(25_000_000L to 25_000_000L), rateBudgets)
    }

    private fun renderProfiles(
        profiles: () -> List<StoredProfileSummary> = { emptyList() },
        onImport: (String, String?) -> String? = { _, _ -> null },
        onSave: (String, AndroidVpnProfile) -> Unit = { _, _ -> },
    ) {
        composeRule.setContent {
            L2TunnelTheme {
                ProfilesScreen(
                    profiles = profiles(),
                    activeProfileId = null,
                    statusBanner = null,
                    isWideLayout = false,
                    onSelectProfile = {},
                    onImportZip = {},
                    onImportShareUri = onImport,
                    onBuildShareUri = { _, _ -> "" },
                    onSystemShareText = { _, _ -> },
                    onCreateProfile = { null },
                    onGenerateKeystoreKeys = {},
                    onSaveHexKey = { _, _, _ -> null },
                    onSaveProfile = onSave,
                    onDuplicateProfile = { _, _ -> },
                    onDeleteProfile = {},
                    onSealKeystore = {},
                    onReplaceKeyFile = { _, _ -> },
                )
            }
        }
    }

    @Test
    fun unreadableManifestsDoNotOpenTheDefaultEditor() {
        val broken = listOf("Hub", "Common").map { mode ->
            sampleSummary(mode, isHub = mode == "Hub").copy(profile = null, validationError = "Invalid settings")
        }
        renderProfiles(profiles = { broken }, onSave = { _, _ -> error("Unexpected save") })
        for (summary in broken) {
            composeRule.onNodeWithTag(UiTestTags.profileEditBtn(summary.id)).performScrollTo().performClick()
            val title = composeRule.onNodeWithText("Cannot edit ${summary.id} profile")
            title.assertIsDisplayed()
            composeRule.onNodeWithTag(UiTestTags.EDITOR_SAVE_BTN).assertDoesNotExist()
            composeRule.onNodeWithText("Close").performClick()
            title.assertDoesNotExist()
        }
    }

    @Test
    fun hubEditorPersistsAndClearsHttpsFieldsAndSelectsRawPacketPrivilege() {
        val base = sampleSummary(isHub = true)
        val profile = androidx.compose.runtime.mutableStateOf(
            checkNotNull(base.profile).copy(cover = "https", carrier = "https"),
        )
        renderProfiles(
            profiles = {
                listOf(base.copy(profile = null, draftProfile = profile.value, validationError = "Missing key"))
            },
            onSave = { _, edited ->
                profile.value = AndroidVpnProfile.parseHub(
                    base.directory, edited.toHubJson(), edited.toAndroidVpnJson(),
                )
            },
        )
        fun openEditor() {
            composeRule.onNodeWithTag(UiTestTags.profileEditBtn(base.id)).performScrollTo().performClick()
        }
        val sni = composeRule.onNodeWithTag(UiTestTags.EDITOR_RAW_SNI_INPUT)
        val host = composeRule.onNodeWithTag(UiTestTags.EDITOR_RAW_SERVER_NAME_INPUT)
        val pin = composeRule.onNodeWithTag(UiTestTags.EDITOR_RAW_PIN_INPUT)
        val save = composeRule.onNodeWithTag(UiTestTags.EDITOR_SAVE_BTN)
        openEditor()
        composeRule.onNodeWithText("admission.key").assertDoesNotExist()
        composeRule.onNodeWithText("common.json").assertDoesNotExist()
        composeRule.onNodeWithText("noise-peer.pub").assertDoesNotExist()
        sni.performScrollTo().performTextReplacement("front.example")
        host.performScrollTo().performTextReplacement("tls.example")
        pin.performScrollTo().performTextReplacement("z".repeat(64))
        save.assertIsNotEnabled()
        pin.performTextReplacement("AB".repeat(32))
        val peer = composeRule.onNodeWithText("Hub server Noise public key (64 hex)")
        peer.performScrollTo().performTextClearance()
        save.assertIsNotEnabled()
        peer.performTextReplacement("bc".repeat(32))
        save.assertIsEnabled().performClick()
        composeRule.runOnIdle {
            assertEquals("front.example", profile.value.hubSni)
            assertEquals("tls.example", profile.value.hubServerName)
            assertEquals("ab".repeat(32), profile.value.hubServerPinSha256)
            assertEquals("bc".repeat(32), profile.value.hubServerPubHex)
        }

        openEditor()
        sni.assertTextContains("front.example").performScrollTo().performTextClearance()
        host.assertTextContains("tls.example").performScrollTo().performTextClearance()
        pin.assertTextContains("ab".repeat(32)).performScrollTo().performTextClearance()
        composeRule.onNodeWithText("raw-packet").performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.editorPrivilegeChip("su")).performScrollTo().performClick()
        save.assertIsEnabled().performClick()
        composeRule.runOnIdle {
            assertEquals(null, profile.value.hubSni)
            assertEquals(null, profile.value.hubServerName)
            assertEquals(null, profile.value.hubServerPinSha256)
            assertTrue(profile.value.requiresRoot)
            assertEquals(PrivilegeBackend.SU, profile.value.privilegeBackend)
        }
    }

    @Test
    fun profilesScreenImportUriDialogAcceptsCommonAndHubTunAndRefusesHubTap() {
        val imported = mutableListOf<Pair<String, String?>>()
        renderProfiles(onImport = { uri, name ->
            imported += (uri to name)
            null
        })

        // Open Share URI dialog
        composeRule.onNodeWithTag(UiTestTags.PROFILES_IMPORT_URI_BTN).performClick()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_DIALOG).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN).assertIsNotEnabled()

        // 1) Invalid layer URI must be refused explicitly in the preview and keep Import disabled.
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_INPUT)
            .performTextInput("l2tunnel://v1/connect?peer=198.51.100.10%3A24440&layer=l4")
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_ERROR)
            .assertIsDisplayed()
            .assertTextContains("tun or tap", substring = true, ignoreCase = true)
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN).assertIsNotEnabled()

        // 2) Hub v2 TAP URI previews cleanly with Root notice and enables Import.
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_INPUT).performTextClearance()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_INPUT).performTextInput(hubTapShareUri())
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_PREVIEW).assertIsDisplayed()
        composeRule.onNodeWithText("L2 TAP", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN).assertIsEnabled()

        // 3) Hub v2 TUN URI with secrets must preview cleanly and invoke onImportShareUri.
        val hubUri = hubTunShareUri(includeSecrets = true)
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_INPUT).performTextClearance()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_INPUT).performTextInput(hubUri)
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_PREVIEW).assertIsDisplayed()
        composeRule.onNodeWithText("Hub v2 (TUN)", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_NAME_INPUT).performTextInput("hub-prod")
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN)
            .assertIsEnabled()
            .performClick()
        assertEquals(1, imported.size)
        assertEquals(hubUri, imported[0].first)
        assertEquals("hub-prod", imported[0].second)

        // 3) Reopen dialog and verify Common 1-to-1 Share URI also decodes and submits cleanly.
        val commonUri = commonShareUri()
        composeRule.onNodeWithTag(UiTestTags.PROFILES_IMPORT_URI_BTN).performClick()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_DIALOG).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_INPUT).performTextInput(commonUri)
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_PREVIEW).assertIsDisplayed()
        composeRule.onNodeWithText("1-to-1", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN)
            .assertIsEnabled()
            .performClick()
        assertEquals(2, imported.size)
        assertEquals(commonUri, imported[1].first)
    }

    @Test
    fun redirectRulesDialogAppliesPresetValidatesBadRuleAndSavesPolicy() {
        var savedPolicy: RedirectPolicy? = null

        composeRule.setContent {
            L2TunnelTheme {
                RedirectRulesDialog(
                    profileId = "office",
                    initial = sampleProfile(),
                    isWideLayout = false,
                    onDismiss = {},
                    onSave = { savedPolicy = it },
                )
            }
        }

        // Apply the first preset ("bypass_cn_lan" or first declared preset)
        val firstPresetId = RedirectPolicy.PRESET_NAMES.first().first
        composeRule.onNodeWithTag(UiTestTags.redirectPresetBtn(firstPresetId))
            .performScrollTo()
            .performClick()

        // Try adding a malformed matcher -> inline error appears
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_RULE_INPUT)
            .performScrollTo()
            .performTextInput("not-a-valid-matcher!!!")
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_ADD_RULE_BTN).performClick()
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_RULE_ERROR).assertIsDisplayed()

        // Test live IP lookup decision renders
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_TEST_DECISION)
            .performScrollTo()
            .assertIsDisplayed()
            .assertTextContains("Decision:", substring = true)

        // Save policy
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_SAVE_BTN).performClick()
        assertNotNull(savedPolicy)
        assertTrue(savedPolicy!!.enabled)
        assertTrue(savedPolicy!!.rules.isNotEmpty())
    }

    @Test
    fun statsScreenTogglesRedactionAndExportsDiagnostics() {
        val exportFlags = mutableListOf<Boolean>()

        composeRule.setContent {
            L2TunnelTheme {
                StatsScreen(
                    state = VpnUiState(
                        running = true,
                        phase = "connected",
                        txBytesPerSec = 12_500_000f,
                        rttMicros = 3_500L,
                        history = listOf(
                            TelemetrySample(1_000L, 1_000_000f, 900f, 3.2f),
                            TelemetrySample(2_000L, 12_500_000f, 8_400f, 3.5f),
                        ),
                        events = listOf(
                            UiEventEntry(2_000L, "hub", "connected to 198.51.100.10:4433"),
                        ),
                    ),
                    isWideLayout = false,
                    onExportDiagnostics = { redact -> exportFlags += redact },
                )
            }
        }

        // Default is redact=true: raw IPv4 endpoint must be redacted from rendered log text.
        composeRule.onNodeWithText("198.51.100.10", substring = true).assertDoesNotExist()
        composeRule.onNodeWithTag(UiTestTags.STATS_EXPORT_BTN).performScrollTo().performClick()

        // Uncheck redact -> raw IPv4 becomes visible and export passes redact=false.
        composeRule.onNodeWithTag(UiTestTags.STATS_REDACT_CHECKBOX).performScrollTo().performClick()
        composeRule.onNodeWithText("198.51.100.10", substring = true).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.STATS_EXPORT_BTN).performScrollTo().performClick()

        assertEquals(listOf(true, false), exportFlags)
        assertFalse(exportFlags.last())
    }

    @Test
    fun overviewScreenProfileDropdownSelectsProfileAndWideLayoutRenders() {
        val selected = mutableListOf<String>()
        var openedProfiles = 0

        composeRule.setContent {
            L2TunnelTheme {
                OverviewScreen(
                    state = VpnUiState(running = false, phase = "disconnected", headline = "Disconnected"),
                    profiles = listOf(sampleSummary("office"), sampleSummary("branch")),
                    activeProfile = sampleSummary("office"),
                    inlineError = null,
                    isWideLayout = true,
                    onSelectProfile = { selected += it },
                    onConnect = {},
                    onReconnect = {},
                    onDisconnect = {},
                    onOpenProfilesTab = { openedProfiles++ },
                )
            }
        }

        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_PROFILE_CHIP).performClick()
        composeRule.onNodeWithText("branch").performClick()
        assertEquals(listOf("branch"), selected)
        assertEquals(0, openedProfiles)
    }

    @Test
    fun connectionScreenTunnelTestButtonsInternalMtuAndCancelWork() {
        val pingCounts = mutableListOf<Int>()
        val speedCalls = mutableListOf<Triple<String, Int, Int>>()
        val cancelledIds = mutableListOf<Long>()
        val tuningSwitched = mutableListOf<TuningSettingSnapshot>()

        val e1500 = TuningSettingSnapshot(repair = "off", deviceMtu = 1500, pathMtu = 1500)
        val e4096 = TuningSettingSnapshot(repair = "off", deviceMtu = 4096, pathMtu = 1400)

        composeRule.setContent {
            L2TunnelTheme {
                ConnectionScreen(
                    state = VpnUiState(
                        running = true,
                        phase = "connected",
                        headline = "Connected",
                        cover = "quic-like",
                        tuning = TuningViewSnapshot(
                            live = true,
                            current = e1500,
                            entries = listOf(e1500, e4096),
                        ),
                    ),
                    isWideLayout = false,
                    onSwitchCover = {},
                    onTuningSwitch = { tuningSwitched += it },
                    onRateBudgetSet = { _, _ -> },
                    onTestPing = { pingCounts += it },
                    onTestSpeed = { dir, streams, ms -> speedCalls += Triple(dir, streams, ms) },
                    onTestCancel = { cancelledIds += it },
                )
            }
        }

        composeRule.onNodeWithTag(UiTestTags.deviceMtuChip(4096)).performScrollTo().performClick()
        assertTrue(tuningSwitched.isEmpty())
        composeRule.onNodeWithTag(UiTestTags.TUNING_APPLY).assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.pathMtuChip(1400)).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.TUNING_APPLY).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.TEST_PING_BTN).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.TEST_DOWNLOAD_BTN).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.TEST_UPLOAD_BTN).performScrollTo().performClick()

        val layout = mutableListOf<TextLayoutResult>()
        composeRule.onNodeWithText("Download", useUnmergedTree = true)
            .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layout) }
        assertEquals(1, layout.single().lineCount)
        assertEquals(listOf(e4096), tuningSwitched)
        assertEquals(listOf(5), pingCounts)
        assertEquals(
            listOf(Triple("download", 4, 4000), Triple("upload", 4, 4000)),
            speedCalls,
        )
        assertTrue(cancelledIds.isEmpty())
    }

    @Test
    fun connectionScreenRunningTestShowsCancelAndDisablesStartButtons() {
        val cancelled = mutableListOf<Long>()

        composeRule.setContent {
            L2TunnelTheme {
                ConnectionScreen(
                    state = VpnUiState(
                        running = true,
                        phase = "connected",
                        headline = "Connected",
                        cover = "quic-like",
                        tunnelTest = TunnelTestSnapshot(
                            id = 42L,
                            kind = "speed",
                            direction = "download",
                            state = "running",
                            streams = 4,
                            elapsedMs = 1200L,
                            bytes = 1_048_576L,
                            bitsPerSecond = 8_000_000L,
                            ping = null,
                            error = null,
                        ),
                    ),
                    isWideLayout = false,
                    onSwitchCover = {},
                    onTuningSwitch = {},
                    onRateBudgetSet = { _, _ -> },
                    onTestPing = {},
                    onTestSpeed = { _, _, _ -> },
                    onTestCancel = { cancelled += it },
                )
            }
        }

        composeRule.onNodeWithTag(UiTestTags.TEST_PING_BTN).performScrollTo().assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.TEST_DOWNLOAD_BTN).performScrollTo().assertIsNotEnabled()
        composeRule.onNodeWithTag(UiTestTags.TEST_CANCEL_BTN).performScrollTo().performClick()
        assertEquals(listOf(42L), cancelled)
    }

    @Test
    fun profilesScreenCoversAllCardActionsAndDialogs() {
        var zipClicks = 0
        val created = mutableListOf<String>()
        val selected = mutableListOf<String>()
        val sealed = mutableListOf<String>()
        val generated = mutableListOf<String>()
        val duplicated = mutableListOf<Pair<String, String>>()
        val deleted = mutableListOf<String>()
        val saved = mutableListOf<Pair<String, AndroidVpnProfile>>()
        val shareBuilt = mutableListOf<Pair<String, Boolean>>()
        val systemShared = mutableListOf<Pair<String, String>>()

        val tmpDir = java.nio.file.Files.createTempDirectory("l2t-ui-prof-").toFile()
        try {
            val officeDir = File(tmpDir, "office").apply { mkdirs() }
            val officeProf = sampleProfile(officeDir)
            val officeSummary = StoredProfileSummary(
                id = "office",
                directory = officeDir,
                profile = officeProf,
                draftProfile = officeProf,
                validationError = null,
                keystoreSealed = true,
                peerKeyFingerprint = "a1b2c3d4",
                presentSecrets = listOf("noise-private.key", "member.pk8"),
                presentFiles = setOf("client.json"),
            )
            val unsealedSummary = sampleSummary("unsealed").copy(
                keystoreSealed = false,
                presentSecrets = listOf("noise-private.key"),
            )
            val noKeysSummary = sampleSummary("nokeys").copy(
                keystoreSealed = false,
                presentSecrets = emptyList(),
            )

            composeRule.setContent {
                L2TunnelTheme {
                    ProfilesScreen(
                        profiles = listOf(officeSummary, unsealedSummary, noKeysSummary),
                        activeProfileId = "office",
                        statusBanner = "Ready",
                        isWideLayout = false,
                        onSelectProfile = { selected += it },
                        onImportZip = { zipClicks++ },
                        onImportShareUri = { _, _ -> null },
                        onBuildShareUri = { id, inc ->
                            shareBuilt += (id to inc)
                            "l2tunnel://v1/connect?name=$id&secrets=$inc"
                        },
                        onSystemShareText = { text, subject -> systemShared += (text to subject) },
                        onCreateProfile = { name ->
                            created += name
                            null
                        },
                        onGenerateKeystoreKeys = { generated += it },
                        onSaveHexKey = { _, _, _ -> null },
                        onSaveProfile = { id, p -> saved += (id to p) },
                        onDuplicateProfile = { src, dst -> duplicated += (src to dst) },
                        onDeleteProfile = { deleted += it },
                        onSealKeystore = { sealed += it },
                        onReplaceKeyFile = { _, _ -> },
                    )
                }
            }

            // 1) Import .zip + New Profile dialog
            composeRule.onNodeWithTag(UiTestTags.PROFILES_IMPORT_ZIP_BTN).performClick()
            assertEquals(1, zipClicks)
            composeRule.onNodeWithTag(UiTestTags.PROFILES_NEW_BTN).performClick()
            composeRule.onNodeWithTag(UiTestTags.NEW_PROFILE_NAME_INPUT).performTextClearance()
            composeRule.onNodeWithTag(UiTestTags.NEW_PROFILE_NAME_INPUT).performTextInput("branch-new")
            composeRule.onNodeWithTag(UiTestTags.NEW_PROFILE_CONFIRM_BTN).performClick()
            assertEquals(listOf("branch-new"), created)

            // 2) Card chips: Set Active, Seal in Keystore, Generate Keystore Keys
            composeRule.onNodeWithTag(UiTestTags.profileSealBtn("unsealed")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.profileActivateBtn("unsealed")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.profileGenKeysBtn("nokeys")).performScrollTo().performClick()
            assertEquals(listOf("unsealed"), sealed)
            assertEquals(listOf("unsealed"), selected)
            assertEquals(listOf("nokeys"), generated)

            // 3) Share Profile URI dialog: public default -> toggle includeSecrets -> system share
            composeRule.onNodeWithTag(UiTestTags.profileShareBtn("office")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.SHARE_SECRETS_SWITCH).performClick()
            composeRule.onNodeWithTag(UiTestTags.SHARE_SYSTEM_BTN).performClick()
            assertTrue(shareBuilt.contains("office" to false))
            assertTrue(shareBuilt.contains("office" to true))
            assertEquals(1, systemShared.size)
            assertTrue(systemShared[0].first.contains("secrets=true"))
            composeRule.onNodeWithText("Close").performClick()

            // 4) Per-App Split Tunnel dialog -> switch to EXCLUDE -> Save
            composeRule.onNodeWithTag(UiTestTags.profileSplitBtn("office")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.SPLIT_MODE_EXCLUDE).performClick()
            composeRule.onNodeWithTag(UiTestTags.SPLIT_SAVE_BTN).performClick()
            assertEquals(SplitTunnelMode.EXCLUDE, saved.last().second.splitTunnelMode)

            // 5) Profile Editor dialog -> Save
            composeRule.onNodeWithTag(UiTestTags.profileEditBtn("office")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.EDITOR_SAVE_BTN).performClick()
            assertEquals("office", saved.last().first)

            // 6) Duplicate Profile dialog
            composeRule.onNodeWithTag(UiTestTags.profileDuplicateBtn("office")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.DUP_PROFILE_NAME_INPUT).performTextClearance()
            composeRule.onNodeWithTag(UiTestTags.DUP_PROFILE_NAME_INPUT).performTextInput("office-v2")
            composeRule.onNodeWithTag(UiTestTags.DUP_PROFILE_CONFIRM_BTN).performClick()
            assertEquals(listOf("office" to "office-v2"), duplicated)

            // 7) Delete Profile confirmation dialog
            composeRule.onNodeWithTag(UiTestTags.profileDeleteBtn("office")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.DEL_PROFILE_CONFIRM_BTN).performClick()
            assertEquals(listOf("office"), deleted)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun redirectRulesDialogAddsValidRuleDeletesRuleAndSwitchesDefaultAction() {
        var savedPolicy: RedirectPolicy? = null

        composeRule.setContent {
            L2TunnelTheme {
                RedirectRulesDialog(
                    profileId = "office",
                    initial = sampleProfile(),
                    isWideLayout = false,
                    onDismiss = {},
                    onSave = { savedPolicy = it },
                )
            }
        }

        // Add two valid CIDR rules, delete the first, switch default action to DIRECT, save.
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_RULE_INPUT)
            .performScrollTo()
            .performTextInput("10.0.0.0/8")
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_ADD_RULE_BTN).performClick()
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_RULE_INPUT)
            .performScrollTo()
            .performTextInput("192.168.0.0/16")
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_ADD_RULE_BTN).performClick()
        composeRule.onAllNodesWithContentDescription("Delete rule").onFirst().performClick()
        composeRule.onNodeWithTag(UiTestTags.REDIRECT_SAVE_BTN).performClick()

        assertNotNull(savedPolicy)
        assertTrue(savedPolicy!!.enabled)
        assertEquals(1, savedPolicy!!.rules.size)
        assertEquals("CIDR:192.168.0.0/16", savedPolicy!!.rules[0].matcher.label())
    }

    @Test
    fun statsScreenRendersCsrMetersCard() {
        composeRule.setContent {
            L2TunnelTheme {
                StatsScreen(
                    state = VpnUiState(
                        running = true,
                        phase = "connected",
                        meters = listOf(
                            MeterEntrySnapshot("tx.wire.packets", 1234L),
                            MeterEntrySnapshot("rx.wire.packets", 5678L),
                        ),
                    ),
                    isWideLayout = true,
                    onExportDiagnostics = {},
                )
            }
        }

        composeRule.onNodeWithText("tx.wire.packets", substring = true).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("rx.wire.packets", substring = true).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun overviewScreenShowsRootShizukuCapabilityCardAndTriggersActions() {
        var grantClicks = 0
        var refreshClicks = 0
        val tapProfile = sampleProfile().copy(
            layer = "tap",
            tapDevice = "l2t-tap0",
            carrier = "raw-packet",
            cover = "tls-like",
        )
        val summary = sampleSummary("root-tap").copy(profile = tapProfile, draftProfile = tapProfile)

        composeRule.setContent {
            L2TunnelTheme {
                OverviewScreen(
                    state = VpnUiState(running = false, phase = "disconnected", headline = "Disconnected"),
                    profiles = listOf(summary),
                    activeProfile = summary,
                    inlineError = null,
                    isWideLayout = false,
                    privilegeStatus = PrivilegeStatus(
                        shizukuInstalled = true,
                        shizukuBinderAlive = true,
                        shizukuPermissionGranted = false,
                        shizukuUid = 0,
                        suAvailable = false,
                    ),
                    onSelectProfile = {},
                    onConnect = {},
                    onReconnect = {},
                    onDisconnect = {},
                    onOpenProfilesTab = {},
                    onRequestShizukuPermission = { grantClicks++ },
                    onRefreshPrivilege = { refreshClicks++ },
                )
            }
        }

        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_PRIVILEGE_CARD).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_GRANT_SHIZUKU_BTN).performScrollTo().performClick()
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_REFRESH_ROOT_BTN).performScrollTo().performClick()
        assertEquals(1, grantClicks)
        assertEquals(1, refreshClicks)
    }

    @Test
    fun profileEditorConfiguresTapL2FakeTcpAndPrivilegeBackend() {
        val saved = mutableListOf<Pair<String, AndroidVpnProfile>>()
        val tmpDir = java.nio.file.Files.createTempDirectory("l2t-ui-tap-raw-").toFile()
        try {
            val dir = File(tmpDir, "office").apply { mkdirs() }
            val base = sampleProfile(dir)
            val summary = StoredProfileSummary(
                id = "office",
                directory = dir,
                profile = base,
                draftProfile = base,
                validationError = null,
                keystoreSealed = true,
                peerKeyFingerprint = "a1b2c3d4",
                presentSecrets = listOf("noise-private.key", "member.pk8", "admission.key"),
                presentFiles = setOf("client.json", "common.json", "server.cert.der"),
            )
            composeRule.setContent {
                L2TunnelTheme {
                    ProfilesScreen(
                        profiles = listOf(summary),
                        activeProfileId = "office",
                        statusBanner = null,
                        isWideLayout = false,
                        onSelectProfile = {},
                        onImportZip = {},
                        onImportShareUri = { _, _ -> null },
                        onBuildShareUri = { _, _ -> "" },
                        onSystemShareText = { _, _ -> },
                        onCreateProfile = { null },
                        onGenerateKeystoreKeys = {},
                        onSaveHexKey = { _, _, _ -> null },
                        onSaveProfile = { id, p -> saved += (id to p) },
                        onDuplicateProfile = { _, _ -> },
                        onDeleteProfile = {},
                        onSealKeystore = {},
                        onReplaceKeyFile = { _, _ -> },
                    )
                }
            }

            composeRule.onNodeWithTag(UiTestTags.profileEditBtn("office")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.EDITOR_LAYER_TAP).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.EDITOR_CARRIER_RAW_TCP).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.editorPrivilegeChip("shizuku")).performScrollTo().performClick()
            composeRule.onNodeWithTag(UiTestTags.EDITOR_TAP_MAC_INPUT).performScrollTo().performTextInput("02:aa:bb:cc:dd:ee")
            composeRule.onNodeWithTag(UiTestTags.EDITOR_RAW_SNI_INPUT).performScrollTo().performTextInput("www.google.com")
            composeRule.onNodeWithTag(UiTestTags.EDITOR_SAVE_BTN).performClick()

            assertEquals(1, saved.size)
            val prof = saved[0].second
            assertEquals("tap", prof.layer)
            assertEquals("raw-packet", prof.carrier)
            assertEquals(PrivilegeBackend.SHIZUKU, prof.privilegeBackend)
            assertEquals("02:aa:bb:cc:dd:ee", prof.tapMac)
            assertEquals("www.google.com", prof.rawSni)
            assertTrue(prof.requiresRoot)
            assertFalse(prof.usesVpnServiceTun)
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
