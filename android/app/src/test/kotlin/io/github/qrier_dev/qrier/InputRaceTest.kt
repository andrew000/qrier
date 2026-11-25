package io.github.qrier_dev.qrier

import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.performTouchInput
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.ModelActions
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Знахідка №12 (2026-11-18): натискання, що прийшли, поки дія ще в дорозі або поки екран іде анімацією, нічого
 * не змінюють — ні буфер PIN, ні стек, ні профіль. Справжня модель над фальшивим містком, справжні екрани й
 * анімації; годинник Compose ведеться вручну, щоб натискати посеред переходу.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xhdpi")
class InputRaceTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val bridge = FakeBridge(Phase.UNLOCKED)
    private val model = AppModel(bridge, scope)

    @After
    fun stop() = scope.cancel()

    private fun show() {
        model.start()
        compose.setContent {
            val state by model.state.collectAsStateWithLifecycle()
            QrierTheme(dark = false, reducedMotion = false) { QrierApp(state, Local(), ModelActions(model)) }
        }
        compose.waitForIdle()
    }

    private fun key(label: String) = compose.onNodeWithTag("pin-key-$label", useUnmergedTree = true)

    private fun type(pin: String) {
        for (digit in pin) key(digit.toString()).performClick()
        key("✓").performClick()
    }

    /** Центри всіх кнопок панелі PIN (у пікселях кореня), щоб натискати туди й тоді, коли панелі вже немає. */
    private fun keyCentres(): List<Offset> = listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "⌫", "0", "✓").map { label ->
        val bounds = key(label).fetchSemanticsNode().boundsInRoot
        bounds.center
    }

    private fun tapAll(points: List<Offset>) {
        for (point in points) compose.onRoot().performTouchInput { click(point) }
    }

    private fun shielded() = compose.onAllNodes(hasTestTag("touch-shield")).fetchSemanticsNodes().isNotEmpty()

    /**
     * Натискає по черзі в [points], доки триває перехід (лежить щит). Кожен дотик сам просуває годинник Compose,
     * тож дотики йдуть упродовж усього переходу. Повертає, скільки дотиків припало на перехід.
     */
    private fun tapWhileShielded(points: List<Offset>): Int {
        var taps = 0
        while (shielded() && taps < 500) {
            compose.onRoot().performTouchInput { click(points[taps % points.size]) }
            taps += 1
        }
        return taps
    }

    /** Відкриває «PIN стирання» з налаштувань і вводить поточний PIN і новий PIN; лишається ввести його ще раз. */
    private fun upToTheLastStep(): List<Offset> {
        show()
        model.open(Screen.Settings)
        compose.waitForIdle()
        model.open(Screen.ExtraPin(nuke = true))
        compose.waitForIdle()
        val keys = keyCentres()
        type("135792468")
        type("246802")
        return keys
    }

    @Test
    fun `taps during and after adding an extra pin change nothing`() {
        val keys = upToTheLastStep()
        bridge.gate = CompletableDeferred()
        type("246802")
        // Операція в дорозі: серія натискань по панелі (її вже немає — «Додаємо PIN…» і щит).
        compose.onAllNodes(hasTestTag("pin-key-1"), useUnmergedTree = true).assertCountEquals(0)
        tapAll(keys)
        tapAll(keys)
        assertEquals("в дорозі", 0, bridge.calls["lock"] ?: 0)

        // Операція завершилася: екран іде анімацією, під ним — «Налаштування» з «Заблокувати зараз».
        compose.mainClock.autoAdvance = false
        bridge.gate!!.complete(Unit)
        compose.mainClock.advanceTimeByFrame()
        val taps = tapWhileShielded(keys)
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()

        assertTrue("жоден дотик не припав на перехід", taps > 0)
        assertEquals("setPin", 1, bridge.calls["setPin"] ?: 0)
        assertEquals("lock", 0, bridge.calls["lock"] ?: 0)
        assertEquals(listOf(Screen.Conversations, Screen.Settings), model.state.value.stack.screens)
        assertEquals(null, model.state.value.pinFlow)
    }

    @Test
    fun `a press that began during the transition does not reach the new screen`() {
        val keys = upToTheLastStep()
        compose.mainClock.autoAdvance = false
        type("246802")
        compose.mainClock.advanceTimeByFrame()
        // Палець ліг під час переходу, піднявся вже на «Налаштуваннях».
        val points = keys.take(9)
        compose.onRoot().performTouchInput { for ((index, point) in points.withIndex()) down(index, point) }
        while (shielded()) compose.mainClock.advanceTimeBy(16)
        compose.onRoot().performTouchInput { for (index in points.indices) up(index) }
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertEquals("lock", 0, bridge.calls["lock"] ?: 0)
        assertEquals(listOf(Screen.Conversations, Screen.Settings), model.state.value.stack.screens)
    }
}
