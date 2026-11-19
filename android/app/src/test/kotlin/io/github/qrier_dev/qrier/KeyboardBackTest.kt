package io.github.qrier_dev.qrier

import android.content.res.Configuration
import android.view.View
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.Lifecycle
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
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.rules.ExternalResource
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * Знахідка №17 (власник, S25 Ultra): після надсилання жест «назад» при відкритій клавіатурі виходив до списку
 * розмов, а не ховав клавіатуру.
 *
 * Механізм. Клавіатура реєструє свій обробник «назад» у вікні застосунку, коли з'являється; серед обробників
 * однакового пріоритету система викликає той, що зареєстровано останнім. Застосунок (`OnBackPressedDispatcher`)
 * тримає у вікні один обробник, поки ввімкнено хоч один зі своїх, і знімає його, щойно всі вимкнено. Під час
 * надсилання модель зайнята, і `ScreenHost` перемикав два свої обробники: обробник жесту вимикався раніше, ніж
 * вмикався обробник, що поглинає «назад», — на мить не лишалося жодного, обробник вікна знімався й реєструвався
 * знову, уже над клавіатурою.
 *
 * Тут клавіатуру заступає обробник, зареєстрований у вікні так само, як його реєструє клавіатура: після того, як
 * екран з'явився. Перевіряється, чий обробник система викличе першим, — справжній `WindowOnBackInvokedDispatcher`
 * Android під Robolectric.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xhdpi")
class KeyboardBackTest {
    /**
     * Попередній перегляд «назад» у вікні — як на телефоні з `enableOnBackInvokedCallback`: інакше Robolectric
     * лишає лише сумісний обробник клавіші «назад» і не приймає обробників застосунку. Вмикається до того, як
     * з'явиться активність.
     */
    @get:Rule(order = 0)
    val predictive = object : ExternalResource() {
        override fun before() {
            ReflectionHelpers.setStaticField(WINDOW_DISPATCHER, "ENABLE_PREDICTIVE_BACK", true)
            ReflectionHelpers.setStaticField(WINDOW_DISPATCHER, "ALWAYS_ENFORCE_PREDICTIVE_BACK", true)
        }

        override fun after() {
            ReflectionHelpers.setStaticField(WINDOW_DISPATCHER, "ALWAYS_ENFORCE_PREDICTIVE_BACK", false)
        }
    }

    /** Клас диспетчера вікна прихований у SDK, тож — за назвою. */
    private val WINDOW_DISPATCHER: Class<*> = Class.forName("android.window.WindowOnBackInvokedDispatcher")

    @get:Rule(order = 1)
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val bridge = FakeBridge(Phase.UNLOCKED)
    private lateinit var model: AppModel
    private var hidden = 0
    private val keyboard = OnBackInvokedCallback { hidden++ }
    private val node = FakeBridge.ALICE.nodeId

    @After
    fun stop() = scope.cancel()

    /** Вікновий диспетчер «назад» (той, що в `ViewRootImpl`; прихований API — через відображення). */
    private fun window(): OnBackInvokedDispatcher {
        val root = View::class.java.getMethod("getViewRootImpl").invoke(compose.activity.window.decorView)!!
        return root.javaClass.getMethod("getOnBackInvokedDispatcher").invoke(root) as OnBackInvokedDispatcher
    }

    /** Обробник, який система викличе першим. */
    private fun top(): Any? = window().let { it.javaClass.getMethod("getTopCallback").invoke(it) }

    private fun keyboardUp() = compose.runOnUiThread { window().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, keyboard) }
    private fun keyboardDown() = compose.runOnUiThread { window().unregisterOnBackInvokedCallback(keyboard) }

    /** Розмова з відкритою клавіатурою: поле вводу у фокусі. */
    private fun conversation() {
        model = AppModel(bridge, scope)
        model.start()
        compose.setContent {
            val state by model.state.collectAsStateWithLifecycle()
            QrierTheme(dark = false, reducedMotion = false) { QrierApp(state, Local(), ModelActions(model)) }
        }
        compose.waitForIdle()
        compose.runOnUiThread { model.open(Screen.Conversation(node)) }
        compose.waitForIdle()
        field().performClick()
        compose.waitForIdle()
        keyboardUp()
        compose.waitForIdle()
        assertSame("клавіатура щойно з'явилась — її обробник перший", keyboard, top())
    }

    private fun field() = compose.onNode(hasSetTextAction())

    /**
     * Надсилання, яке триває хоч кадр (як виклик ядра на телефоні): поки воно в дорозі, модель зайнята, і
     * інтерфейс це бачить. Фальшивий місток без затримки встигав би до наступного кадру.
     */
    private fun send(text: String) {
        field().performTextInput(text)
        val gate = CompletableDeferred<Unit>()
        bridge.gate = gate
        compose.onNodeWithContentDescription(compose.activity.getString(R.string.send)).performClick()
        compose.waitForIdle()
        assertTrue("надсилання в дорозі", model.state.value.busy)
        gate.complete(Unit)
        bridge.gate = null
        compose.waitForIdle()
        assertTrue(!model.state.value.busy)
    }

    /** «Назад» так, як його подає система: обробнику, що перший у вікні. */
    private fun systemBack() {
        compose.runOnUiThread { (top() as OnBackInvokedCallback).onBackInvoked() }
        compose.waitForIdle()
    }

    private fun backHidesTheKeyboard(after: String) {
        assertSame("$after: перший обробник — не клавіатура", keyboard, top())
        field().assertIsFocused()
        systemBack()
        assertEquals("$after: «назад» мав сховати клавіатуру", 1, hidden)
        assertEquals("$after: «назад» пішов застосунку", Screen.Conversation(node), model.state.value.screen)
        // Клавіатуру сховано — наступне «назад» уже застосунку: розмова закривається.
        keyboardDown()
        systemBack()
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    @Test
    fun `after sending, back first hides the keyboard`() {
        conversation()
        send("Привіт")
        assertEquals(1, bridge.calls["send"])
        backHidesTheKeyboard("після надсилання")
    }

    @Test
    fun `after sending twice, back first hides the keyboard`() {
        conversation()
        send("Раз")
        send("Два")
        assertEquals(2, bridge.calls["send"])
        backHidesTheKeyboard("після двох надсилань")
    }

    @Test
    fun `after a failed send, back first hides the keyboard`() {
        conversation()
        bridge.failSend = true
        send("Не дійде")
        assertTrue(model.state.value.error != null)
        backHidesTheKeyboard("після помилки надсилання")
    }

    @Test
    fun `after pasting text, back first hides the keyboard`() {
        conversation()
        field().performTextReplacement("Вставлений текст")
        compose.waitForIdle()
        backHidesTheKeyboard("після вставки")
    }

    @Test
    fun `after rotating the screen, back first hides the keyboard`() {
        conversation()
        send("До повороту")
        // `MainActivity` оголошує `configChanges` (поворот її не перестворює): зміна приходить у
        // `onConfigurationChanged` і в дерево вікна — так само й тут.
        compose.runOnUiThread {
            val config = Configuration(compose.activity.resources.configuration).apply {
                orientation = Configuration.ORIENTATION_LANDSCAPE
                val width = screenWidthDp
                screenWidthDp = screenHeightDp
                screenHeightDp = width
            }
            compose.activity.onConfigurationChanged(config)
            compose.activity.window.decorView.dispatchConfigurationChanged(config)
        }
        compose.waitForIdle()
        backHidesTheKeyboard("після повороту")
    }

    @Test
    fun `after coming back from the background, back first hides the keyboard`() {
        conversation()
        send("До фону")
        // У фоні клавіатура ховається; повернувшись, система показує її знову — вже після того, як застосунок
        // відновив свої обробники.
        keyboardDown()
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.waitForIdle()
        keyboardUp()
        compose.waitForIdle()
        backHidesTheKeyboard("після повернення з фону")
    }

    @Test
    fun `without the keyboard back closes the conversation`() {
        conversation()
        send("Привіт")
        keyboardDown()
        compose.waitForIdle()
        systemBack()
        assertEquals(0, hidden)
        assertEquals(Screen.Conversations, model.state.value.screen)
    }
}
