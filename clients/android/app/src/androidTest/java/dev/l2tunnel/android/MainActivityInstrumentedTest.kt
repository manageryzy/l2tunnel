package dev.l2tunnel.android

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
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
        composeRule.onNodeWithTag(UiTestTags.coverButton("quic-like")).assertIsDisplayed()

        composeRule.onNodeWithTag(UiTestTags.NAV_PROFILES).performClick()
        composeRule.onNodeWithTag(UiTestTags.PROFILES_IMPORT_URI_BTN).assertIsDisplayed()

        composeRule.onNodeWithTag(UiTestTags.NAV_STATS).performClick()
        composeRule.onNodeWithTag(UiTestTags.STATS_EXPORT_BTN).assertIsDisplayed()

        composeRule.onNodeWithTag(UiTestTags.NAV_OVERVIEW).performClick()
        composeRule.onNodeWithTag(UiTestTags.OVERVIEW_HEADLINE).assertIsDisplayed()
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

        composeRule.activityRule.scenario.onActivity { activity ->
            val intent = Intent(activity, MainActivity::class.java)
                .setAction(Intent.ACTION_VIEW)
                .setData(Uri.parse(hubUri))
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
            activity.startActivity(intent)
        }

        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_DIALOG).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_PREVIEW).assertIsDisplayed()
        composeRule.onNodeWithText("Hub v2 (TUN)", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN).assertIsEnabled()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CANCEL_BTN).performClick()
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

        composeRule.activityRule.scenario.onActivity { activity ->
            val intent = Intent(activity, MainActivity::class.java)
                .setAction(Intent.ACTION_VIEW)
                .setData(Uri.parse(commonUri))
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
            activity.startActivity(intent)
        }

        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_DIALOG).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_PREVIEW).assertIsDisplayed()
        composeRule.onNodeWithText("1-to-1", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN).assertIsEnabled()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CANCEL_BTN).performClick()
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

        composeRule.activityRule.scenario.onActivity { activity ->
            val intent = Intent(activity, MainActivity::class.java)
                .setAction(Intent.ACTION_VIEW)
                .setData(Uri.parse(hubTapUri))
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
            activity.startActivity(intent)
        }

        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_DIALOG).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_PREVIEW).assertIsDisplayed()
        composeRule.onNodeWithText("L2 TAP", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CONFIRM_BTN).assertIsEnabled()
        composeRule.onNodeWithTag(UiTestTags.IMPORT_URI_CANCEL_BTN).performClick()
    }
}
