package dev.l2tunnel.android

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.rule.GrantPermissionRule
import dev.l2tunnel.android.ui.UiTestTags
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestRule
import org.junit.runner.RunWith

/**
 * On-device / emulator instrumented Jetpack Compose UI tests exercising the real [MainActivity],
 * bottom/rail navigation, and `l2tunnel://v1/connect` + `l2tunnel://v1/hub-connect` deep links.
 *
 * Run against an attached Android device or API 34/35 emulator:
 *   `gradle -p clients/android connectedDebugAndroidTest`
 */
@RunWith(AndroidJUnit4::class)
class MainActivityInstrumentedTest {

    @get:Rule(order = 0)
    val notificationPermissionRule: TestRule =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            GrantPermissionRule.grant(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            TestRule { base, _ -> base }
        }

    @get:Rule(order = 1)
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun coldLaunchNavigatesAcrossAllFourTabs() {
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_HEADLINE).assertIsDisplayed()

        composeRule.onNodeWithTag(UiTestTags.NAV_CONNECTION).performClick()
        composeRule.onNodeWithTag(UiTestTags.coverButton("quic-like")).performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag(UiTestTags.NAV_PROFILES).performClick()
        composeRule.onNodeWithTag(UiTestTags.PROFILES_IMPORT_URI_BTN).performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag(UiTestTags.NAV_STATS).performClick()
        composeRule.onNodeWithTag(UiTestTags.STATS_EXPORT_BTN).performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag(UiTestTags.NAV_OVERVIEW).performClick()
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_HEADLINE).assertIsDisplayed()
    }

    private fun assertShareImportPreview(uri: String, mode: String, endpoint: String) {
        composeRule.activityRule.scenario.onActivity { activity ->
            val intent = Intent(activity, MainActivity::class.java)
                .setAction(Intent.ACTION_VIEW)
                .setData(Uri.parse(uri))
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
            activity.startActivity(intent)
        }

        // Intent delivery can follow an idle frame. Wait for the preview to be composed
        // before scrolling past the URI fields in the dialog body.
        composeRule.waitUntil(10_000) {
            composeRule.onAllNodesWithTag(UiTestTags.IMPORT_URI_PREVIEW).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_DIALOG).assertIsDisplayed()
        composeRule.onNodeWithText(mode, substring = true)
            .performScrollTo()
            .assertIsDisplayed()
            .assertTextContains(endpoint, substring = true)
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_PREVIEW).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN).assertIsDisplayed().assertIsEnabled()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CANCEL_BTN).assertIsDisplayed().performClick()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_DIALOG).assertDoesNotExist()
    }

    @Test
    fun hubShareUriDeepLinkOpensImportDialogWithPreview() {
        val hubUri = HubShareUri(
            name = "ci-hub-e2e",
            layer = "tun",
            carrier = "quic-like",
            remote = "198.51.100.10:4433",
            noise = "ik",
            serverPub = ByteArray(32) { 0x42 },
        ).encode()

        assertShareImportPreview(hubUri, "Hub v2 (TUN)", "198.51.100.10:4433")
    }

    @Test
    fun commonShareUriDeepLinkOpensImportDialogWithPreview() {
        val commonUri = ShareProfileUri(
            name = "ci-common-e2e",
            peer = "198.51.100.10:24440",
            cover = "quic-like",
            noise = "ik",
            peerPub = ByteArray(32) { 0x19 },
        ).encode()

        assertShareImportPreview(commonUri, "1-to-1 (TUN)", "198.51.100.10:24440")
    }

    @Test
    fun hubTapShareUriDeepLinkOpensImportDialogWithRootPreview() {
        val hubTapUri = HubShareUri(
            name = "ci-hub-tap-e2e",
            layer = "tap",
            device = "l2t-tap0",
            carrier = "quic-like",
            remote = "198.51.100.10:4433",
            noise = "ik",
            serverPub = ByteArray(32) { 0x43 },
        ).encode()

        assertShareImportPreview(hubTapUri, "Hub v2 (L2 TAP · Root", "198.51.100.10:4433")
    }
}
