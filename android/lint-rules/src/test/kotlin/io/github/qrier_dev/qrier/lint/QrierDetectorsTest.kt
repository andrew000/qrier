package io.github.qrier_dev.qrier.lint

import com.android.tools.lint.checks.infrastructure.LintDetectorTest
import com.android.tools.lint.checks.infrastructure.TestMode
import com.android.tools.lint.checks.infrastructure.TestFiles.kotlin
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Issue

/** Кожне власне правило ловить порушення й мовчить на дозволеному коді. */
class QrierDetectorsTest : LintDetectorTest() {
    override fun getDetector(): Detector = QrierDetectors()

    override fun getIssues(): List<Issue> = QrierIssueRegistry().issues

    private val composeStubs = arrayOf(
        kotlin(
            """
            package androidx.compose.ui.window
            enum class SecureFlagPolicy { Inherit, SecureOn, SecureOff }
            class DialogProperties(val securePolicy: SecureFlagPolicy = SecureFlagPolicy.Inherit)
            fun Dialog(onDismissRequest: () -> Unit, properties: DialogProperties = DialogProperties(), content: () -> Unit) {}
            """,
        ).indented(),
        kotlin(
            """
            package androidx.compose.runtime.saveable
            fun <T> rememberSaveable(init: () -> T): T = init()
            """,
        ).indented(),
    )

    fun testLoggingIsAnError() {
        lint().files(
            kotlin(
                """
                package test
                import android.util.Log
                fun f(text: String) {
                    Log.d("q", text)
                    println(text)
                }
                """,
            ).indented(),
        ).allowMissingSdk().testModes(TestMode.DEFAULT).run().expectErrorCount(2)
    }

    fun testSaveableIsAnError() {
        lint().files(
            *composeStubs,
            kotlin(
                """
                package test
                import androidx.compose.runtime.saveable.rememberSaveable
                fun f() = rememberSaveable { "draft" }
                """,
            ).indented(),
        ).allowMissingSdk().testModes(TestMode.DEFAULT).run().expectErrorCount(1)
    }

    fun testDialogWithoutSecureOnIsAnError() {
        lint().files(
            *composeStubs,
            kotlin(
                """
                package test
                import androidx.compose.ui.window.Dialog
                import androidx.compose.ui.window.DialogProperties
                import androidx.compose.ui.window.SecureFlagPolicy
                fun bad() = Dialog(onDismissRequest = {}) {}
                fun good() = Dialog(onDismissRequest = {}, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {}
                """,
            ).indented(),
        ).allowMissingSdk().testModes(TestMode.DEFAULT).run().expectErrorCount(1)
    }

    fun testPinInStringIsAnError() {
        lint().files(
            kotlin(
                """
                package test
                fun bad(pin: String) = pin.length
                fun good(pin: ByteArray) = pin.size
                fun alsoGood(label: String) = label.length
                """,
            ).indented(),
        ).allowMissingSdk().testModes(TestMode.DEFAULT).run().expectErrorCount(1)
    }
}
