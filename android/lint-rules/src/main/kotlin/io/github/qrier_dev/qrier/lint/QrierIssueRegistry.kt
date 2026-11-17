package io.github.qrier_dev.qrier.lint

import com.android.tools.lint.client.api.IssueRegistry
import com.android.tools.lint.client.api.Vendor
import com.android.tools.lint.detector.api.CURRENT_API
import com.android.tools.lint.detector.api.Issue

/** Реєстр власних правил (docs/plan-android-app.md, п. 11). Усі — помилки. */
class QrierIssueRegistry : IssueRegistry() {
    override val issues: List<Issue> = listOf(
        QrierDetectors.LOGGING,
        QrierDetectors.SAVEABLE,
        QrierDetectors.SECURE_DIALOG,
        QrierDetectors.PIN_STRING,
    )
    override val api: Int = CURRENT_API
    override val minApi: Int = 12
    override val vendor: Vendor = Vendor(vendorName = "Qrier", identifier = "qrier")
}
