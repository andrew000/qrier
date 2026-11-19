package io.github.qrier_dev.qrier

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.printToString
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.VaultInfo
import io.github.qrier_dev.qrier.ffi.VaultLevel
import io.github.qrier_dev.qrier.ui.Actions
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.PinFlow
import io.github.qrier_dev.qrier.ui.PinFlowKind
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.ScreenStack
import io.github.qrier_dev.qrier.ui.UiState
import io.github.qrier_dev.qrier.ui.initials
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Служби спеціальних можливостей (рішення власника 2026-11-17, ADR-0094): екрани PIN не мають жодного вузла
 * семантики, який озвучується чи діє, — нічого не читається й не натискається; усі тексти з даними профілю
 * (імена, ініціали, тексти повідомлень, відбитки) позначено чутливими.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AccessibilityTest {
    @get:Rule
    val compose = createComposeRule()

    private val full = UiState(
        phase = Phase.UNLOCKED,
        vault = VaultInfo(VaultLevel.STRONG_BOX, null),
        contacts = listOf(FakeBridge.ALICE, FakeBridge.BOB),
        requests = listOf(FakeBridge.STRANGER),
        conversation = FakeBridge.HISTORY,
        fingerprint = FakeBridge.WORDS,
        preview = FakeBridge.PREVIEW,
        previews = mapOf(FakeBridge.ALICE.nodeId to FakeBridge.HISTORY.last(), FakeBridge.BOB.nodeId to FakeBridge.HISTORY.first()),
    )

    private fun show(vararg screens: Screen, state: UiState = full) {
        val shown = state.copy(stack = ScreenStack(screens.toList()))
        compose.setContent { QrierTheme(reducedMotion = true) { QrierApp(shown, Local(), object : Actions {}) } }
        compose.waitForIdle()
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

    private fun assertSilent() {
        compose.waitForIdle()
        assertEquals(compose.onRoot().printToString(), 0, meaningful().size)
    }

    @Test
    fun `the unlock screen has an empty semantics tree`() {
        show(Screen.Unlock, state = UiState(phase = Phase.LOCKED, error = R.string.pin_wrong))
        assertSilent()
    }

    @Test
    fun `the create pin step has an empty semantics tree`() {
        show(Screen.Intro, Screen.Create, state = UiState(phase = Phase.NO_PROFILE, vault = VaultInfo(VaultLevel.STRONG_BOX, null), pinFlow = PinFlow(PinFlowKind.CREATE, step = 2, message = R.string.pins_differ)))
        assertSilent()
    }

    @Test
    fun `the extra pin screen hides the pin pad`() {
        show(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false), state = full.copy(pinFlow = PinFlow(PinFlowKind.SECOND, step = 2, message = R.string.new_pins_differ)))
        val texts = meaningful().mapNotNull { it.config.getOrNull(SemanticsProperties.Text)?.joinToString() }
        // Лишається тільки верхня панель: «назад» і заголовок; ні цифр, ні крапок, ні підказок панелі.
        assertTrue("видно: $texts", texts.none { it.matches(Regex(".*[0-9⌫✓].*")) })
        assertTrue("видно: $texts", texts.none { it.contains("PIN") && it != "PIN примусу" })
    }

    /** Рядки з даними профілю з тестового набору: імена, ініціали, тексти, слова відбитків. */
    private val profileData: List<String> = buildList {
        add(FakeBridge.ALICE.label!!)
        addAll(FakeBridge.WORDS)
        addAll(FakeBridge.ALICE.fingerprint)
        addAll(FakeBridge.BOB.fingerprint)
        addAll(FakeBridge.STRANGER.fingerprint)
        add("Завтра о 10")
        add("Так, буду.")
        add("Візьму карту.")
    }

    /** Ініціали в кружках — короткі, тож лише точний збіг. */
    private val initialsData = listOf(
        initials(FakeBridge.ALICE.label!!),
        initials(FakeBridge.BOB.fingerprint.take(2).joinToString(" ")),
        initials(FakeBridge.STRANGER.fingerprint.take(2).joinToString(" ")),
    )

    private fun textOf(node: SemanticsNode): String =
        (node.config.getOrNull(SemanticsProperties.Text).orEmpty() + listOfNotNull(node.config.getOrNull(SemanticsProperties.EditableText)))
            .joinToString(" ")

    /** Кожен вузол (незлите дерево), текст якого містить дані профілю, позначено чутливим. */
    private fun assertProfileDataSensitive(vararg screens: Screen) {
        show(*screens)
        val nodes = compose.onAllNodes(SemanticsMatcher("має текст") { textOf(it).isNotEmpty() }, useUnmergedTree = true).fetchSemanticsNodes()
        val withData = nodes.filter { node -> profileData.any { textOf(node).contains(it) } || textOf(node) in initialsData }
        assertTrue("на ${screens.last()} немає даних профілю — тест нічого не перевірив", withData.isNotEmpty())
        val open = withData.filter { it.config.getOrNull(SemanticsProperties.IsSensitiveData) != true }.map { textOf(it) }
        assertTrue("не позначено чутливими: $open", open.isEmpty())
    }

    @Test
    fun `conversations list marks names, initials and previews sensitive`() = assertProfileDataSensitive(Screen.Conversations)

    @Test
    fun `conversation marks message texts and the contact name sensitive`() =
        assertProfileDataSensitive(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId))

    @Test
    fun `my card marks the fingerprint sensitive`() = assertProfileDataSensitive(Screen.Conversations, Screen.MyCard)

    @Test
    fun `card preview marks the fingerprint sensitive`() = assertProfileDataSensitive(Screen.Conversations, Screen.AddContact)

    @Test
    fun `requests mark fingerprints sensitive`() = assertProfileDataSensitive(Screen.Conversations, Screen.Requests)

    @Test
    fun `a request marks the fingerprint and the text sensitive`() =
        assertProfileDataSensitive(Screen.Conversations, Screen.Requests, Screen.Request(FakeBridge.STRANGER.nodeId))
}
