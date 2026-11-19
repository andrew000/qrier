package io.github.qrier_dev.qrier

import androidx.activity.BackEventCompat
import androidx.activity.ComponentActivity
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.ModelActions
import io.github.qrier_dev.qrier.ui.PermissionKind
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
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
import kotlin.math.abs

/**
 * Знахідка №14 (власник, S25 Ultra, `e035da9`): після виходу з майстра PIN наступний жест «назад» не веде екран
 * за пальцем, а одразу перестрибує майже в кінцеве положення. Справжня модель над фальшивим містком і справжні
 * екрани; жест ведеться вручну з прогресом 0 → 0,3 → 0,6 → 1. Екран, що йде, має стояти там, куди його
 * поставить перехід [Motion] на цьому прогресі (зсув праворуч на `FastOutSlowIn(прогрес)` ширини), — і так само
 * після виходу з кожного майстра, з екрана з особливим «назад» і після скасованого жесту.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xhdpi")
class BackGestureTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var bridge = FakeBridge(Phase.UNLOCKED)
    private lateinit var model: AppModel

    @After
    fun stop() = scope.cancel()

    private fun show(phase: Phase = Phase.UNLOCKED) {
        bridge = FakeBridge(phase)
        model = AppModel(bridge, scope)
        model.start()
        compose.setContent {
            val state by model.state.collectAsStateWithLifecycle()
            QrierTheme(dark = false, reducedMotion = false) { QrierApp(state, Local(), ModelActions(model)) }
        }
        compose.waitForIdle()
    }

    private fun open(screen: Screen) {
        compose.runOnUiThread { model.open(screen) }
        compose.waitForIdle()
    }

    /** Зсув лівого краю екрана [tag] відносно ширини вікна: 0 — на місці, 1 — пішов праворуч цілком. */
    private fun shift(tag: String): Float {
        val root = compose.onRoot().getUnclippedBoundsInRoot()
        val box = compose.onNodeWithTag(tag, useUnmergedTree = true).getUnclippedBoundsInRoot()
        return (box.left - root.left) / (root.right - root.left)
    }

    private val dispatcher get() = compose.activity.onBackPressedDispatcher

    private fun progress(value: Float) {
        compose.runOnUiThread { dispatcher.dispatchOnBackProgressed(BackEventCompat(value * 400f, 800f, value, BackEventCompat.EDGE_LEFT)) }
        compose.waitForIdle()
    }

    /**
     * Жест «назад» над екраном [tag]: на кожному кроці екран стоїть там, де його ставить перехід на цьому прогресі.
     * [complete] — відпустити (екран іде), інакше скасувати (екран повертається на місце).
     */
    private fun followsFinger(tag: String, complete: Boolean = true) {
        compose.runOnUiThread { dispatcher.dispatchOnBackStarted(BackEventCompat(0f, 800f, 0f, BackEventCompat.EDGE_LEFT)) }
        compose.waitForIdle()
        val seen = mutableListOf<Pair<Float, Float>>()
        for (value in listOf(0f, 0.3f, 0.6f)) {
            progress(value)
            seen += value to shift(tag)
        }
        for ((value, actual) in seen) {
            val expected = FastOutSlowInEasing.transform(value)
            assertTrue("$tag: прогрес $value — зсув $actual, а за пальцем $expected; усі кроки: $seen", abs(actual - expected) < 0.05f)
        }
        if (complete) {
            progress(1f)
            compose.runOnUiThread { dispatcher.onBackPressed() }
        } else {
            compose.runOnUiThread { dispatcher.dispatchOnBackCancelled() }
        }
        compose.waitForIdle()
    }

    private val settings = "screen:Settings"

    @Test
    fun `without a wizard the gesture follows the finger`() {
        show()
        open(Screen.Settings)
        followsFinger(settings)
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    @Test
    fun `after leaving the second-profile wizard by gesture the next gesture follows the finger`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = false))
        followsFinger("screen:ExtraPin")
        assertEquals(Screen.Settings, model.state.value.screen)
        followsFinger(settings)
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    @Test
    fun `after leaving the nuke wizard by gesture the next gesture follows the finger`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = true))
        followsFinger("screen:ExtraPin")
        followsFinger(settings)
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    @Test
    fun `after wizard steps back without preview the next gestures follow the finger`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = false))
        // Крок 1 → 2 → назад на 1 (без попереднього перегляду), далі жест знімає майстра.
        for (digit in "13579246") compose.onNodeWithTag("pin-key-$digit", useUnmergedTree = true).performClick()
        compose.onNodeWithTag("pin-key-✓", useUnmergedTree = true).performClick()
        compose.waitForIdle()
        assertEquals(2, model.state.value.pinFlow?.step)
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        assertEquals(1, model.state.value.pinFlow?.step)
        followsFinger("screen:ExtraPin")
        followsFinger(settings)
    }

    @Test
    fun `two gestures in a row without a wizard follow the finger`() {
        show()
        open(Screen.Settings)
        open(Screen.About)
        followsFinger("screen:About")
        assertEquals(Screen.Settings, model.state.value.screen)
        followsFinger(settings)
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    @Test
    fun `after a cancelled gesture the next gesture follows the finger`() {
        show()
        open(Screen.Settings)
        followsFinger(settings, complete = false)
        assertEquals(Screen.Settings, model.state.value.screen)
        followsFinger(settings)
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    @Test
    fun `after a cancelled gesture on the wizard the next gestures follow the finger`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = false))
        followsFinger("screen:ExtraPin", complete = false)
        followsFinger("screen:ExtraPin")
        followsFinger(settings)
    }

    @Test
    fun `after the permission screen the next gesture follows the finger`() {
        show()
        open(Screen.Settings)
        open(Screen.Permission(PermissionKind.LOCAL_NETWORK))
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        followsFinger(settings)
    }

    @Test
    fun `after leaving the create wizard the next gesture follows the finger`() {
        show(Phase.NO_PROFILE)
        open(Screen.Create)
        compose.runOnUiThread { model.startCreatePin(ProfileSizeChoice.M256) }
        compose.waitForIdle()
        // Крок 1 майстра створення: «назад» прибирає майстра, екран лишається (без попереднього перегляду).
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        assertEquals(null, model.state.value.pinFlow)
        followsFinger("screen:Create")
        assertEquals(Screen.Intro, model.state.value.screen)
    }
}
