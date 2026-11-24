package io.github.qrier_dev.qrier

import androidx.activity.BackEventCompat
import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.Status
import io.github.qrier_dev.qrier.ffi.VaultInfo
import io.github.qrier_dev.qrier.ffi.VaultLevel
import io.github.qrier_dev.qrier.ui.Actions
import io.github.qrier_dev.qrier.ui.Clock
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.PermissionKind
import io.github.qrier_dev.qrier.ui.PinFlow
import io.github.qrier_dev.qrier.ui.PinFlowKind
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.ScreenStack
import io.github.qrier_dev.qrier.ui.UiState
import java.time.ZoneId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Розмітка не стрибає й не обрізає підписів (вимога власника 2026-11-17): ключові рядки мають сталу висоту в
 * усіх станах; на 360 dp зі шрифтом 1,3× жоден текст поза даними профілю не обрізано; жест «назад» із
 * попереднім переглядом, скасований на півдорозі, повертає екран.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xhdpi")
class LayoutTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val full = UiState(
        phase = Phase.UNLOCKED,
        vault = VaultInfo(VaultLevel.STRONG_BOX, null),
        contacts = listOf(FakeBridge.ALICE, FakeBridge.BOB),
        requests = listOf(FakeBridge.STRANGER),
        conversation = FakeBridge.HISTORY,
        fingerprint = FakeBridge.WORDS,
        previews = mapOf(FakeBridge.ALICE.nodeId to FakeBridge.HISTORY.last(), FakeBridge.BOB.nodeId to FakeBridge.HISTORY.first()),
        status = Status(31_457_280uL, 134_217_728uL, 23u, 536_870_912uL, false, VaultInfo(VaultLevel.STRONG_BOX, null)),
    )
    private val state = mutableStateOf(full)
    private val local = mutableStateOf(Local(version = "0.2.0", freeBytes = 40L shl 30, persistentJournal = false))

    @Before
    fun clock() {
        Clock.zone = ZoneId.of("Europe/Kyiv")
        Clock.now = { FakeBridge.NOW.toLong() }
    }

    private val variant = mutableStateOf(VARIANTS[1])
    private var shown = false

    /** Вміст задається один раз на тест; ширина й шрифт «телефона» перемикаються станом. */
    private fun show(next: Variant = VARIANTS[1]) {
        variant.value = next
        if (!shown) {
            shown = true
            compose.setContent { Phone(variant.value, dark = false, state = state.value, local = local.value, keyboard = false, tag = "phone-frame") }
        }
        // Ті самі підставні системні відступи, що на знімках: рядок стану, виріз камери, смужка жестів.
        compose.waitForIdle()
        dispatchInsets(compose.activity, keyboard = false, landscape = next.landscape)
        compose.waitForIdle()
    }

    private fun go(vararg screens: Screen, base: UiState = full) {
        state.value = base.copy(stack = ScreenStack(screens.toList()))
        compose.waitForIdle()
    }

    private fun bounds(tag: String): Rect = compose.onNodeWithTag(tag, useUnmergedTree = true).getUnclippedBoundsInRoot().let {
        Rect(it.left.value, it.top.value, it.right.value, it.bottom.value)
    }

    private fun heights(tag: String): List<Float> =
        compose.onAllNodes(SemanticsMatcher.expectValue(SemanticsProperties.TestTag, tag), useUnmergedTree = true)
            .fetchSemanticsNodes().map { it.boundsInRoot.height }

    @Test
    fun `contact rows and their skeletons have the same height`() {
        for (variant in VARIANTS) {
            go(Screen.Conversations, base = full.copy(contacts = emptyList(), requests = emptyList(), loading = true))
            show(variant)
            val skeleton = heights("row-skeleton").distinct()
            go(Screen.Conversations)
            val rows = (heights("row-contact") + heights("row-requests")).distinct()
            assertEquals("${variant.label}: заглушки", 1, skeleton.size)
            assertEquals("${variant.label}: рядки $rows і заглушки $skeleton", listOf(skeleton.single()), rows)
        }
    }

    @Test
    fun `the top bar has the same height on every screen`() {
        for (variant in VARIANTS) {
            show(variant)
            val all = listOf(
                arrayOf(Screen.Conversations),
                arrayOf(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId)),
                arrayOf(Screen.Conversations, Screen.Requests),
                arrayOf(Screen.Conversations, Screen.Settings),
                arrayOf(Screen.Conversations, Screen.MyCard),
            ).map { screens ->
                go(*screens)
                heights("top-bar").single()
            }
            assertEquals("${variant.label}: $all", 1, all.distinct().size)
        }
    }

    @Test
    fun `pin dots and the error line keep their place`() {
        for (variant in VARIANTS) {
            go(Screen.Unlock, base = UiState(phase = Phase.LOCKED))
            show(variant)
            val empty = bounds("pin-dots") to bounds("pin-error")
            repeat(8) { compose.onNodeWithTag("pin-key-${it % 10}", useUnmergedTree = true).performClick() }
            compose.waitForIdle()
            val typed = bounds("pin-dots") to bounds("pin-error")
            // Найдовші тексти, що можуть стати під крапками.
            for (error in listOf(R.string.error_other, R.string.pins_differ, R.string.error_vault, R.string.pin_wrong)) {
                state.value = state.value.copy(error = error, pinFailures = state.value.pinFailures + 1)
                compose.waitForIdle()
                val failed = bounds("pin-dots") to bounds("pin-error")
                assertEquals("${variant.label}: крапки з помилкою", empty, failed)
            }
            assertEquals("${variant.label}: крапки з цифрами", empty, typed)
        }
    }

    @Test
    fun `the input bar keeps its height when the byte counter appears`() {
        for (variant in VARIANTS) {
            go(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId), base = full.copy(maxTextBytes = 20))
            show(variant)
            val field = compose.onNode(hasSetTextAction())
            field.performTextInput("абвгд")
            compose.waitForIdle()
            val short = bounds("input-bar")
            field.performTextClearance()
            field.performTextInput("абвгдеєжзи")
            compose.waitForIdle()
            compose.onNode(hasText("20 / 20 байтів")).assertExists()
            assertEquals("${variant.label}: поле з лічильником", short, bounds("input-bar"))
        }
    }

    /** Усі дванадцять кнопок панелі PIN цілком на екрані — у портреті й в альбомній орієнтації, з панеллю й без. */
    @Test
    fun `the pin pad fits on screen in every orientation`() {
        val keys = listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "⌫", "0", "✓")
        go(Screen.Unlock, base = UiState(phase = Phase.LOCKED, error = R.string.error_other))
        show(VARIANTS[1])
        val outside = mutableListOf<String>()
        for (variant in VARIANTS + LANDSCAPE) {
            for (screens in listOf(arrayOf<Screen>(Screen.Unlock), arrayOf(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false)))) {
                val base = if (screens.size == 1) UiState(phase = Phase.LOCKED, error = R.string.error_other) else full.copy(pinFlow = PinFlow(PinFlowKind.SECOND, step = 3, message = R.string.new_pins_differ))
                go(*screens, base = base)
                show(variant)
                val frame = compose.onNodeWithTag("phone-frame").getUnclippedBoundsInRoot()
                // Крапки й рядок помилки — теж цілком на екрані, зокрема з «Крок N з 3» і найдовшою підказкою.
                for (tag in listOf("pin-dots", "pin-error")) {
                    val box = compose.onNodeWithTag(tag, useUnmergedTree = true).getUnclippedBoundsInRoot()
                    val inside = box.left >= frame.left && box.right <= frame.right && box.top >= frame.top && box.bottom <= frame.bottom
                    if (!inside) outside += "${variant.label} ${screens.last()}: $tag $box поза $frame"
                }
                for (key in keys) {
                    val box = compose.onNodeWithTag("pin-key-$key", useUnmergedTree = true).getUnclippedBoundsInRoot()
                    val inside = box.left >= frame.left && box.right <= frame.right && box.top >= frame.top && box.bottom <= frame.bottom - FakeInsets.of(variant.landscape).gestures
                    if (!inside) outside += "${variant.label} ${screens.last()}: «$key» $box поза $frame"
                }
            }
        }
        assertTrue(outside.joinToString(separator = "; "), outside.isEmpty())
    }

    /** Усі стани всіх екранів: на 360 dp зі шрифтом 1,3× жоден текст, крім даних профілю, не обрізано. */
    @Test
    fun `no label is cut at 360 dp and font scale 1_3`() {
        val locked = UiState(phase = Phase.LOCKED, vault = VaultInfo(VaultLevel.STRONG_BOX, null))
        val bare = UiState(phase = Phase.UNLOCKED, vault = VaultInfo(VaultLevel.STRONG_BOX, null))
        val noProfile = UiState(phase = Phase.NO_PROFILE, vault = VaultInfo(VaultLevel.SOFTWARE, null))
        val chat = arrayOf(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId))
        val cases: List<Pair<String, () -> Unit>> = listOf(
            "вступ" to { go(Screen.Intro, base = noProfile) },
            "створення" to { go(Screen.Intro, Screen.Create, base = noProfile) },
            "змінити PIN" to { go(Screen.Conversations, Screen.Settings, Screen.ChangePin, base = full.copy(pinFlow = PinFlow(PinFlowKind.CHANGE, step = 2, message = R.string.new_pins_differ))) },
            "створення, PIN" to { go(Screen.Intro, Screen.Create, base = noProfile.copy(pinFlow = PinFlow(PinFlowKind.CREATE, step = 1, message = R.string.pins_differ))) },
            "розблокування" to { go(Screen.Unlock, base = locked.copy(vault = VaultInfo(VaultLevel.SOFTWARE, null))) },
            "розблокування, помилка" to { go(Screen.Unlock, base = locked.copy(error = R.string.error_other)) },
            "розмови, завантаження" to { go(Screen.Conversations, base = bare.copy(loading = true)) },
            "розмови, порожньо" to { go(Screen.Conversations, base = bare) },
            "розмови" to { go(Screen.Conversations) },
            "розмова, порожньо" to { go(*chat, base = bare.copy(contacts = full.contacts)) },
            "розмова" to { go(*chat) },
            "розмова з контактом без мітки" to { go(Screen.Conversations, Screen.Conversation(FakeBridge.BOB.nodeId)) },
            "мітка" to { go(*chat, Screen.Label(FakeBridge.ALICE.nodeId)) },
            "моя картка, завантаження" to { go(Screen.Conversations, Screen.MyCard, base = bare.copy(loading = true)) },
            "моя картка" to { go(Screen.Conversations, Screen.MyCard) },
            "додати, порожньо" to { go(Screen.Conversations, Screen.AddContact) },
            "додати" to { go(Screen.Conversations, Screen.AddContact, base = full.copy(preview = FakeBridge.PREVIEW)) },
            "запити, порожньо" to { go(Screen.Conversations, Screen.Requests, base = bare) },
            "запити" to { go(Screen.Conversations, Screen.Requests) },
            "запит" to { go(Screen.Conversations, Screen.Requests, Screen.Request(FakeBridge.STRANGER.nodeId)) },
            "налаштування, завантаження" to { go(Screen.Conversations, Screen.Settings, base = bare.copy(loading = true)) },
            "налаштування" to { go(Screen.Conversations, Screen.Settings) },
            "другий профіль" to { go(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false), base = full.copy(pinFlow = PinFlow(PinFlowKind.SECOND, step = 2, message = R.string.new_pins_differ))) },
            "PIN стирання" to { go(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = true), base = full.copy(pinFlow = PinFlow(PinFlowKind.NUKE, step = 1, message = R.string.extra_pin_failed))) },
            "другий профіль, підтвердження" to { go(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false), base = full.copy(pinFlow = PinFlow(PinFlowKind.SECOND, step = 3, confirming = true))) },
            "відповідальність людини" to { go(Screen.Conversations, Screen.Settings, Screen.Responsibility) },
            "PIN: застосування" to { go(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = true), base = full.copy(pinFlow = PinFlow(PinFlowKind.NUKE, step = 3, applying = true))) },
            "діагностика, порожньо" to { go(Screen.Unlock, Screen.Diagnostics, base = locked) },
            "діагностика" to { go(Screen.Unlock, Screen.Diagnostics, base = locked.copy(diagnostics = FakeBridge().diagnostics())) },
            "ліцензії" to { go(Screen.Conversations, Screen.Settings, Screen.Licenses) },
            "про застосунок" to { go(Screen.Conversations, Screen.Settings, Screen.About) },
            "вузли поруч" to { go(Screen.Conversations, Screen.Nearby, base = full.copy(nearby = FakeBridge.NEARBY, discovery = true)) },
            "дозвіл: мережа" to { go(Screen.Conversations, Screen.Permission(PermissionKind.LOCAL_NETWORK)) },
            "дозвіл: сповіщення" to { go(Screen.Conversations, Screen.Permission(PermissionKind.NOTIFICATIONS)) },
        )
        go(Screen.Intro, base = noProfile)
        show()
        val cut = mutableListOf<String>()
        for ((name, step) in cases) {
            step()
            compose.waitForIdle()
            val nodes = compose.onAllNodes(SemanticsMatcher("текст") { SemanticsActions.GetTextLayoutResult in it.config }, useUnmergedTree = true)
                .fetchSemanticsNodes()
            for (node in nodes) {
                if (node.config.getOrNull(SemanticsProperties.IsSensitiveData) == true) continue
                val layouts = mutableListOf<TextLayoutResult>()
                node.config[SemanticsActions.GetTextLayoutResult].action?.invoke(layouts)
                val layout = layouts.firstOrNull() ?: continue
                val paragraph = layout.multiParagraph
                val ellipsized = (0 until layout.lineCount).any { layout.isLineEllipsized(it) }
                // Пів пікселя округлення ширини — не обрізання; рядки, що не влізли, трикрапка чи вихід за межі — так.
                // `paragraph.width` — ширина обмеження, а не тексту; ширина тексту — ширина найдовшого рядка.
                val wide = (0 until layout.lineCount).any { layout.getLineRight(it) - layout.getLineLeft(it) - layout.size.width > 1f }
                val tall = paragraph.height - layout.size.height > 1f
                if (paragraph.didExceedMaxLines || ellipsized || wide || tall) {
                    cut += "$name: «${layout.layoutInput.text}» (рядків ${layout.lineCount}, ${paragraph.height} у ${layout.size})"
                }
            }
        }
        assertTrue("обрізано:\n" + cut.joinToString("\n"), cut.isEmpty())
    }

    // --- Жест «назад» ---------------------------------------------------------------------------------------

    private var backs = 0

    private fun showAnimated() {
        state.value = full.copy(stack = ScreenStack(listOf(Screen.Conversations, Screen.Settings)))
        compose.setContent {
            QrierTheme(dark = false, reducedMotion = false) {
                QrierApp(state.value, local.value, object : Actions {
                    override fun back() {
                        backs += 1
                        state.value = state.value.copy(stack = state.value.stack.pop() ?: state.value.stack)
                    }
                })
            }
        }
        compose.waitForIdle()
    }

    private fun gesture(progress: Float) = compose.runOnUiThread {
        val dispatcher = compose.activity.onBackPressedDispatcher
        dispatcher.dispatchOnBackStarted(BackEventCompat(0f, 400f, 0f, BackEventCompat.EDGE_LEFT))
        dispatcher.dispatchOnBackProgressed(BackEventCompat(120f, 400f, progress, BackEventCompat.EDGE_LEFT))
    }

    @Test
    fun `a cancelled back gesture restores the screen`() {
        showAnimated()
        gesture(0.5f)
        compose.waitForIdle()
        // Під жестом видно попередній екран.
        compose.onNode(hasText("Qrier")).assertExists()
        compose.runOnUiThread { compose.activity.onBackPressedDispatcher.dispatchOnBackCancelled() }
        compose.waitForIdle()
        assertEquals(0, backs)
        compose.onNode(hasText("Налаштування")).assertExists()
        compose.onNode(hasText("Qrier")).assertDoesNotExist()
    }

    @Test
    fun `a completed back gesture goes back`() {
        showAnimated()
        gesture(0.6f)
        compose.runOnUiThread { compose.activity.onBackPressedDispatcher.onBackPressed() }
        compose.waitForIdle()
        assertEquals(1, backs)
        compose.onNode(hasText("Qrier")).assertExists()
        compose.onNode(hasText("Налаштування")).assertDoesNotExist()
    }

    /** «Вузли поруч» (ADR-0088, ревізія 2): сусід поза підмережею з поясненням; лічильник з відмінюванням і причиною. */
    @Test
    fun `nearby explains a peer outside the subnet and the last failure`() {
        go(Screen.Conversations, Screen.Nearby, base = full.copy(nearby = FakeBridge.NEARBY, discovery = true))
        show()
        compose.onNodeWithTag("peer-outside", useUnmergedTree = true).performScrollTo()
        compose.onNodeWithTag("failures", useUnmergedTree = true).performScrollTo().assertTextEquals("Не вдалося з'єднатися: 2 рази")
        compose.onNodeWithTag("last-failure", useUnmergedTree = true).assertTextEquals("Остання причина: відкинуто правилом підмережі")
    }

    /** «Не вдалося з'єднатися: 1 разів» (власник, 2026-11-19): слово за числом, незалежно від мови системи. */
    @Test
    fun `times agrees with the number in Ukrainian`() {
        val res = compose.activity.resources
        val cases = mapOf(1 to "раз", 2 to "рази", 4 to "рази", 5 to "разів", 11 to "разів", 12 to "разів", 14 to "разів", 21 to "раз", 22 to "рази", 25 to "разів", 101 to "раз", 111 to "разів", 0 to "разів")
        for ((n, word) in cases) assertEquals("$n", word, res.getString(io.github.qrier_dev.qrier.ui.Ukrainian.times(n)))
    }
}
