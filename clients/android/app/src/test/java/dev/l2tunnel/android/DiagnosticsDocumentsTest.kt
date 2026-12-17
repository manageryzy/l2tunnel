package dev.l2tunnel.android

import android.net.Uri
import android.os.Looper
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.lifecycle.SavedStateHandle
import dev.l2tunnel.android.ui.L2TunnelTheme
import dev.l2tunnel.android.ui.StatsScreen
import dev.l2tunnel.android.ui.UiTestTags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.IOException

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h891dp-xxhdpi")
class DiagnosticsDocumentsTest {
    @get:Rule
    val compose = createComposeRule()

    private fun awaitExport(requests: DocumentRequests) {
        // Compose advances its frame clock, but the IO result resumes on Android's
        // main looper, which Robolectric pauses independently.
        val main = shadowOf(Looper.getMainLooper())
        compose.waitUntil(5_000) {
            main.idle()
            requests.exportStatus != DiagnosticsExportStatus.Writing
        }
    }

    @Test
    fun outstandingPickersRestoreOnlyTargetsAndOptionsAndConsumeThemOnce() {
        val saved = SavedStateHandle()
        val original = DocumentRequests(saved)
        original.beginKeyImport("profile-a", "member.key")
        original.beginExport(false)

        val restored = SavedStateHandle(saved.keys().associateWith { saved.get<Any>(it) })
        val requests = DocumentRequests(restored)
        assertEquals("profile-a" to "member.key", requests.takeKeyTarget())
        assertNull(requests.takeKeyTarget())

        val output = ByteArrayOutputStream()
        val uri = Uri.parse("content://example/report")
        requests.finishExport(uri, { output }) { redact -> "redacted=$redact" }
        awaitExport(requests)
        assertEquals(DiagnosticsExportStatus.Unredacted, requests.exportStatus)
        assertEquals("redacted=false", output.toString("UTF-8"))
        assertEquals(emptySet<String>(), restored.keys())

        // A duplicate result cannot use a previous request's unredacted setting.
        requests.finishExport(uri, { error("unexpected open") }) { error("unexpected report") }
        assertEquals(DiagnosticsExportStatus.Failed, requests.exportStatus)
    }

    @Test
    fun canceledPickerNeverOpensOrWrites() {
        val requests = DocumentRequests(SavedStateHandle())
        requests.beginExport(true)
        requests.finishExport(null, { error("unexpected open") }) { error("unexpected report") }
        assertEquals(DiagnosticsExportStatus.Canceled, requests.exportStatus)
    }

    @Test
    fun nullAndCloseFailureCannotReportSuccess() {
        assertEquals(DiagnosticsExportStatus.Failed, writeDiagnostics(true, { null }) { "{}" })
        val stream = object : ByteArrayOutputStream() {
            override fun close() = throw IOException("private path")
        }
        assertEquals(DiagnosticsExportStatus.Failed, writeDiagnostics(false, { stream }) { "{}" })
        assertEquals(
            DiagnosticsExportStatus.Redacted,
            writeDiagnostics(true, { ByteArrayOutputStream() }) { "{}" },
        )
    }

    @Test
    fun statsRestoresRedactionChoiceAndDisplaysTheExportResult() {
        val requests = DocumentRequests(SavedStateHandle())
        val restore = StateRestorationTester(compose)
        restore.setContent {
            L2TunnelTheme {
                StatsScreen(VpnUiState(), false, requests.exportStatus) { redact ->
                    requests.beginExport(redact)
                    requests.finishExport(Uri.parse("content://example/report"), { null }) { "{}" }
                }
            }
        }
        val checkbox = compose.onNodeWithTag(UiTestTags.STATS_REDACT_CHECKBOX)
        checkbox.performScrollTo().performClick()
        restore.emulateSavedInstanceStateRestore()
        checkbox.assertIsOff()
        compose.onNodeWithTag(UiTestTags.STATS_EXPORT_BTN).performScrollTo().performClick()
        awaitExport(requests)
        compose.onNodeWithText(DiagnosticsExportStatus.Failed.message).performScrollTo().assertIsDisplayed()
    }
}
