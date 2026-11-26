package io.github.qrier_dev.qrier

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.VaultInfo
import io.github.qrier_dev.qrier.ffi.VaultLevel
import io.github.qrier_dev.qrier.ui.Actions
import io.github.qrier_dev.qrier.ui.AddContactScreen
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.UiState
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Картку додають лише після звірки шести слів (рішення власника 2026-11-25, ADR-0102): поки «слова збігаються» не
 * позначено, кнопка «Додати» неактивна, а після позначки додає.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xhdpi")
class AddContactTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private fun text(id: Int) = ApplicationProvider.getApplicationContext<android.content.Context>().getString(id)

    @Test
    fun `a card is added only after the words are confirmed`() {
        val added = mutableListOf<Pair<Boolean, String>>()
        val actions = object : Actions {
            override fun addContact(mutual: Boolean, label: String) {
                added += mutual to label
            }
        }
        val state = UiState(
            phase = Phase.UNLOCKED,
            vault = VaultInfo(VaultLevel.STRONG_BOX, null),
            preview = FakeBridge.PREVIEW,
        )
        compose.setContent { QrierTheme(dark = false, reducedMotion = false) { AddContactScreen(state, actions) } }
        val add = compose.onNode(hasText(text(R.string.add)) and hasClickAction())
        add.assertIsNotEnabled()
        add.performClick()
        assertEquals(emptyList<Pair<Boolean, String>>(), added)
        compose.onNode(hasText(text(R.string.card_verified))).performClick()
        add.assertIsEnabled()
        add.performClick()
        assertEquals(listOf(false to ""), added)
    }
}
