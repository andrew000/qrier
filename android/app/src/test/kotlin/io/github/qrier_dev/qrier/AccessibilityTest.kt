package io.github.qrier_dev.qrier

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.printToString
import io.github.qrier_dev.qrier.ui.Actions
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.ScreenStack
import io.github.qrier_dev.qrier.ui.UiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Служби спеціальних можливостей (рішення власника 2026-11-17, відповідь 7): екрани PIN не мають жодного
 * вузла семантики, крім кореня, — нічого не озвучується й не читається; тексти, імена й відбитки позначено
 * чутливими.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AccessibilityTest {
    @get:Rule
    val compose = createComposeRule()

    private fun show(screen: Screen) {
        val state = UiState(stack = ScreenStack.of(screen), contacts = listOf(FakeBridge.ALICE), conversation = FakeBridge.HISTORY)
        compose.setContent { QrierTheme { QrierApp(state, Local(), object : Actions {}) } }
    }

    /** Властивості, які служби доступності озвучують чи якими діють. */
    private val spoken = setOf(
        SemanticsProperties.Text, SemanticsProperties.EditableText, SemanticsProperties.ContentDescription,
        SemanticsProperties.StateDescription, SemanticsProperties.Role, SemanticsProperties.ToggleableState,
        SemanticsProperties.Selected, SemanticsProperties.ProgressBarRangeInfo, SemanticsProperties.Heading,
        SemanticsActions.OnClick, SemanticsActions.OnLongClick, SemanticsActions.SetText,
    )

    /**
     * Вузли, які служба доступності прочитала б чи натиснула. Злите дерево — те, що Compose віддає службам:
     * нащадків вузла з `clearAndSetSemantics` у ньому немає.
     */
    private fun meaningful() = compose.onAllNodes(SemanticsMatcher("озвучується або діє") { node ->
        node.config.any { (key, _) -> key in spoken }
    }).fetchSemanticsNodes()

    @Test
    fun `the unlock screen has an empty semantics tree`() {
        show(Screen.Unlock)
        val nodes = meaningful()
        assertEquals(compose.onRoot().printToString(), 0, nodes.size)
    }

    private fun assertNoPinPad(screen: Screen) {
        show(screen)
        val texts = meaningful().mapNotNull { it.config.getOrNull(SemanticsProperties.Text)?.joinToString() }
        assertTrue("на $screen видно: $texts", texts.none { it.matches(Regex("[0-9⌫✓]")) })
    }

    @Test
    fun `the create screen hides the pin pad`() = assertNoPinPad(Screen.Create)

    @Test
    fun `the extra pin screen hides the pin pad`() = assertNoPinPad(Screen.ExtraPin(nuke = false))

    @Test
    fun `message texts and contact names are marked sensitive`() {
        show(Screen.Conversation(FakeBridge.ALICE.nodeId))
        val sensitive = compose.onAllNodes(SemanticsMatcher.expectValue(SemanticsProperties.IsSensitiveData, true), useUnmergedTree = true)
            .fetchSemanticsNodes()
        val texts = sensitive.mapNotNull { it.config.getOrNull(SemanticsProperties.Text)?.joinToString() }
        assertTrue(texts.toString(), texts.any { it.contains("Завтра о 10") })
    }
}
