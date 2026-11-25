package io.github.qrier_dev.qrier

import android.graphics.Bitmap
import androidx.activity.BackEventCompat
import androidx.activity.ComponentActivity
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.runtime.getValue
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.ModelActions
import io.github.qrier_dev.qrier.ui.Motion
import io.github.qrier_dev.qrier.ui.PermissionKind
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.gestureJournal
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
import kotlin.math.roundToInt

/**
 * Жест «назад» (знахідки №14 і №18, власник, S25 Ultra). Справжня модель над фальшивим містком і справжні екрани;
 * жест ведеться вручну з прогресом 0 → 0,3 → 0,6.
 *
 * На кожному кроці перевіряється не лише, де стоїть екран, що йде (зсув праворуч на `FastOutSlowIn(прогрес)`
 * ширини), а й **що саме видно**: екран, що йде, лежить поверх екрана, до якого повертаємось (кадр порівнюється з
 * кадром усталеного екрана, зсунутим на той самий зсув), а під ним — саме той екран, що в стеку нижче. Знахідка
 * №14 — це черговість шарів: після двох переходів назад поспіль нижній екран малювався поверх верхнього, і на
 * початку жесту замість верхнього екрана видно було нижній, зсунутий на чверть ліворуч.
 *
 * Після кожного способу піти з екрана (жест, стрілка в панелі, кнопка системи, перехід після дії, скасований
 * жест, крок майстра PIN) наступний жест будується між правильними екранами в правильний бік.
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

    private fun tag(screen: Screen) = "screen:" + screen::class.simpleName

    /** Зсув лівого краю екрана [tag] відносно ширини вікна: 0 — на місці, 1 — пішов праворуч цілком. */
    private fun shift(tag: String): Float {
        val root = compose.onRoot().getUnclippedBoundsInRoot()
        val box = compose.onNodeWithTag(tag, useUnmergedTree = true).getUnclippedBoundsInRoot()
        return (box.left - root.left) / (root.right - root.left)
    }

    /** Які екрани зараз складено (і видно хоч частково). */
    private fun composed(): Set<String> = allScreens.filter {
        compose.onAllNodes(androidx.compose.ui.test.hasTestTag(it), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
    }.toSet()

    private val allScreens = listOf(
        Screen.Conversations, Screen.Settings, Screen.About, Screen.ExtraPin(false), Screen.Create, Screen.Intro,
        Screen.Permission(PermissionKind.LOCAL_NETWORK), Screen.Requests, Screen.Request(""), Screen.Conversation(""),
        Screen.AddContact, Screen.Nearby, Screen.Diagnostics, Screen.MyCard, Screen.Unlock, Screen.Label(""),
    ).map { tag(it) }.distinct()

    private fun frame(): Bitmap = compose.onRoot().captureToImage().asAndroidBitmap()

    /**
     * Частка «змістових» пікселів усталеного кадру [settled] (тих, що відрізняються від тла), які в кадрі [shot]
     * стоять на своєму місці, зсунуті праворуч на [dx] пікселів. Тло однакове в усіх екранах, тож порівнюється
     * лише зміст: текст, піктограми, панелі.
     */
    private fun same(shot: Bitmap, settled: Bitmap, dx: Int): Float {
        // Тло — найчастіший колір кадру.
        val counts = HashMap<Int, Int>()
        for (y in 0 until settled.height step 7) for (x in 0 until settled.width step 7) settled.getPixel(x, y).let { counts[it] = (counts[it] ?: 0) + 1 }
        val ground = counts.maxBy { it.value }.key
        var content = 0
        var kept = 0
        for (y in 0 until settled.height step 3) {
            for (x in 0 until settled.width - dx - 1 step 3) {
                val was = settled.getPixel(x, y)
                if (close(was, ground)) continue
                content++
                if (close(shot.getPixel(x + dx, y), was)) kept++
            }
        }
        return if (content == 0) 1f else kept.toFloat() / content
    }

    private fun close(a: Int, b: Int): Boolean =
        abs((a shr 16 and 0xff) - (b shr 16 and 0xff)) <= 24 &&
            abs((a shr 8 and 0xff) - (b shr 8 and 0xff)) <= 24 &&
            abs((a and 0xff) - (b and 0xff)) <= 24

    private val dispatcher get() = compose.activity.onBackPressedDispatcher

    private fun progress(value: Float) {
        compose.runOnUiThread { dispatcher.dispatchOnBackProgressed(BackEventCompat(value * 400f, 800f, value, BackEventCompat.EDGE_RIGHT)) }
        compose.waitForIdle()
    }

    private fun start() {
        compose.runOnUiThread { dispatcher.dispatchOnBackStarted(BackEventCompat(0f, 800f, 0f, BackEventCompat.EDGE_RIGHT)) }
        compose.waitForIdle()
    }

    /**
     * Жест «назад» з екрана [from] до [to]: на кожному кроці екран [from] стоїть там, де його ставить перехід на цьому
     * прогресі, лежить поверх і видний цілком (крім того, що вже з'їхало за край), а під ним — [to] і більше нічого.
     * [complete] — відпустити (екран іде), інакше скасувати (екран повертається на місце).
     */
    private fun gesture(from: Screen, to: Screen, complete: Boolean = true) {
        assertEquals(from, model.state.value.screen)
        val settled = frame()
        start()
        val seen = mutableListOf<String>()
        for (value in listOf(0f, 0.3f, 0.6f)) {
            progress(value)
            val actual = shift(tag(from))
            val expected = FastOutSlowInEasing.transform(value)
            val shot = frame()
            val kept = same(shot, settled, (actual * shot.width).roundToInt())
            val layers = composed()
            // Нижній екран повертається з чверті ширини ліворуч.
            val lower = if (tag(to) in layers) shift(tag(to)) else null
            val lowerExpected = -0.25f * (1f - expected)
            seen += "прогрес $value: зсув $actual (за пальцем $expected), нижній $lower (очікувано $lowerExpected), " +
                "видно ${"%.2f".format(kept)} змісту ${tag(from)}, шари $layers"
            val ok = abs(actual - expected) < 0.05f && kept > 0.9f &&
                (value == 0f || (layers == setOf(tag(from), tag(to)) && lower != null && abs(lower - lowerExpected) < 0.05f))
            assertTrue("${tag(from)} → ${tag(to)}: ${seen.joinToString("; ")}", ok)
        }
        if (complete) {
            compose.runOnUiThread { dispatcher.onBackPressed() }
            compose.waitForIdle()
            assertEquals(to, model.state.value.screen)
        } else {
            compose.runOnUiThread { dispatcher.dispatchOnBackCancelled() }
            compose.waitForIdle()
            assertEquals(from, model.state.value.screen)
        }
        assertEquals(setOf(tag(model.state.value.screen)), composed())
        assertEquals(0f, shift(tag(model.state.value.screen)), 0.001f)
    }

    /** Системна кнопка «назад» (або жест без попереднього перегляду). */
    private fun systemBack() {
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
    }

    /** Стрілка «назад» у верхній панелі. */
    private fun arrowBack() {
        compose.onAllNodesWithContentDescription(compose.activity.getString(R.string.back))[0].performClick()
        compose.waitForIdle()
    }

    @Test
    fun `without a wizard the gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after leaving the second-profile wizard by gesture the next gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = false))
        gesture(Screen.ExtraPin(nuke = false), Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after unlocking, the second-profile wizard and two gestures the screens are right`() {
        show(Phase.LOCKED)
        compose.runOnUiThread { model.unlock(FakeBridge.PIN.copyOf()) }
        compose.waitForIdle()
        assertEquals(Screen.Conversations, model.state.value.screen)
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = false))
        gesture(Screen.ExtraPin(nuke = false), Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after leaving the nuke wizard by gesture the next gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = true))
        gesture(Screen.ExtraPin(nuke = true), Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after wizard steps back without preview the next gestures show the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = false))
        // Крок 1 → 2 → назад на 1 (без попереднього перегляду), далі жест знімає майстра.
        for (digit in "13579246") compose.onNodeWithTag("pin-key-$digit", useUnmergedTree = true).performClick()
        compose.onNodeWithTag("pin-key-✓", useUnmergedTree = true).performClick()
        compose.waitForIdle()
        assertEquals(2, model.state.value.pinFlow?.step)
        systemBack()
        assertEquals(1, model.state.value.pinFlow?.step)
        gesture(Screen.ExtraPin(nuke = false), Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `two gestures in a row show the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.About)
        gesture(Screen.About, Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `three levels deep, gesture after gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.Nearby)
        open(Screen.Permission(PermissionKind.LOCAL_NETWORK))
        systemBack()
        open(Screen.Diagnostics)
        gesture(Screen.Diagnostics, Screen.Nearby)
        gesture(Screen.Nearby, Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after the top bar arrow the next gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.About)
        arrowBack()
        assertEquals(Screen.Settings, model.state.value.screen)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after the system back button the next gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = true))
        systemBack()
        assertEquals(Screen.Settings, model.state.value.screen)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after a cancelled gesture the next gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations, complete = false)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after a cancelled gesture on the wizard the next gestures show the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.ExtraPin(nuke = false))
        gesture(Screen.ExtraPin(nuke = false), Screen.Settings, complete = false)
        gesture(Screen.ExtraPin(nuke = false), Screen.Settings)
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after the permission screen the next gesture shows the right screens`() {
        show()
        open(Screen.Settings)
        open(Screen.Permission(PermissionKind.LOCAL_NETWORK))
        systemBack()
        gesture(Screen.Settings, Screen.Conversations)
    }

    @Test
    fun `after accepting a request the conversation replaces it and the gesture goes to the requests`() {
        show()
        open(Screen.Requests)
        open(Screen.Request(FakeBridge.STRANGER.nodeId))
        compose.runOnUiThread { model.accept(FakeBridge.STRANGER.nodeId) }
        compose.waitForIdle()
        assertEquals(Screen.Conversation(FakeBridge.STRANGER.nodeId), model.state.value.screen)
        gesture(Screen.Conversation(FakeBridge.STRANGER.nodeId), Screen.Requests)
        gesture(Screen.Requests, Screen.Conversations)
    }

    @Test
    fun `after declining a request the next gesture shows the right screens`() {
        show()
        open(Screen.Requests)
        open(Screen.Request(FakeBridge.STRANGER.nodeId))
        compose.runOnUiThread { model.decline(FakeBridge.STRANGER.nodeId) }
        compose.waitForIdle()
        assertEquals(Screen.Requests, model.state.value.screen)
        gesture(Screen.Requests, Screen.Conversations)
    }

    @Test
    fun `after the decline dialog is cancelled and then confirmed the gestures show the right screens`() {
        show()
        open(Screen.Requests)
        val request = Screen.Request(FakeBridge.STRANGER.nodeId)
        open(request)
        // Діалог відкрито й закрито кнопкою «Скасувати»: екран той самий, жест — до запитів.
        compose.onNodeWithText(compose.activity.getString(R.string.decline)).performClick()
        compose.onNodeWithText(compose.activity.getString(R.string.cancel)).performClick()
        compose.waitForIdle()
        gesture(request, Screen.Requests, complete = false)
        // Тепер підтверджено: запит знято програмно, жест із запитів — до розмов.
        compose.onNodeWithText(compose.activity.getString(R.string.decline)).performClick()
        compose.onNodeWithText(compose.activity.getString(R.string.decline_forever)).performClick()
        compose.waitForIdle()
        assertEquals(Screen.Requests, model.state.value.screen)
        gesture(Screen.Requests, Screen.Conversations)
    }

    @Test
    fun `after a menu action the next gestures show the right screens`() {
        show()
        val conversation = Screen.Conversation(FakeBridge.ALICE.nodeId)
        open(conversation)
        compose.onNodeWithContentDescription(compose.activity.getString(R.string.menu)).performClick()
        compose.onNodeWithText(compose.activity.getString(R.string.label_edit)).performClick()
        compose.waitForIdle()
        assertEquals(Screen.Label(FakeBridge.ALICE.nodeId), model.state.value.screen)
        gesture(Screen.Label(FakeBridge.ALICE.nodeId), conversation)
        gesture(conversation, Screen.Conversations)
    }

    @Test
    fun `after adding a contact from a card the conversation replaces the card and the gesture goes to the list`() {
        show()
        open(Screen.AddContact)
        compose.runOnUiThread { model.inspectCard(ByteArray(16) { 1 }) }
        compose.waitForIdle()
        compose.runOnUiThread { model.addContact(mutual = true, verified = false, label = "") }
        compose.waitForIdle()
        val conversation = Screen.Conversation(FakeBridge.ALICE.nodeId)
        assertEquals(conversation, model.state.value.screen)
        gesture(conversation, Screen.Conversations)
    }

    @Test
    fun `after leaving the create wizard the next gesture shows the right screens`() {
        show(Phase.NO_PROFILE)
        open(Screen.Create)
        compose.runOnUiThread { model.startCreatePin(ProfileSizeChoice.M256) }
        compose.waitForIdle()
        // Крок 1 майстра створення: «назад» прибирає майстра, екран лишається (без попереднього перегляду).
        systemBack()
        assertEquals(null, model.state.value.pinFlow)
        gesture(Screen.Create, Screen.Intro)
    }

    /**
     * Скасований жест: екран повертається на місце плавно, з того положення, де його відпустили, а не стрибком
     * (власник, відео з S25 Ultra).
     */
    @Test
    fun `a cancelled gesture brings the screen back smoothly from where it was released`() {
        show()
        open(Screen.Settings)
        start()
        progress(0.3f)
        progress(0.6f)
        val released = shift(tag(Screen.Settings))
        compose.mainClock.autoAdvance = false
        compose.runOnUiThread { dispatcher.dispatchOnBackCancelled() }
        val path = mutableListOf(released)
        val shielded = mutableListOf<Boolean>()
        repeat(Motion.LONG / 16 + 4) {
            compose.mainClock.advanceTimeByFrame()
            path += shift(tag(Screen.Settings))
            shielded += compose.onAllNodes(androidx.compose.ui.test.hasTestTag("touch-shield"), useUnmergedTree = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        // Поки екран повертається, дотики поглинаються (ADR-0095).
        val moving = path.drop(1).zip(shielded).filter { (at, _) -> at > 0.001f }
        assertTrue("без щита посеред повернення: $path / $shielded", moving.isNotEmpty() && moving.all { (_, shield) -> shield })
        val between = path.drop(1).count { it > 0.02f && it < released - 0.02f }
        assertTrue("шлях після скасування: $path", between >= 3)
        assertTrue("шлях не монотонний: $path", path.zipWithNext().all { (a, b) -> b <= a + 0.001f })
        assertEquals(0f, shift(tag(Screen.Settings)), 0.001f)
        assertEquals(Screen.Settings, model.state.value.screen)
        assertEquals(setOf(tag(Screen.Settings)), composed())
    }

    /**
     * Екран, що з'явився посеред жесту не від людини (так модель відкриває пояснення перед запитом дозволу,
     * ADR-0097), відпущений жест не знімає: жест вів інший екран.
     */
    @Test
    fun `a screen that appears during the gesture is not taken away when the finger is released`() {
        show()
        open(Screen.Settings)
        start()
        progress(0.3f)
        open(Screen.About)
        assertEquals(Screen.About, model.state.value.screen)
        progress(0.6f)
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        assertEquals(Screen.About, model.state.value.screen)
        assertEquals(setOf(tag(Screen.About)), composed())
        assertEquals(0f, shift(tag(Screen.About)), 0.001f)
        gesture(Screen.About, Screen.Settings)
    }

    /**
     * Новий жест посеред повернення після скасованого перехоплює екран: повернення зупиняється й більше не
     * рухає екрана, а наприкінці не ставить його на місце посеред нового жесту.
     */
    @Test
    fun `a new gesture during the return takes over the screen`() {
        show()
        open(Screen.Settings)
        gestureJournal!!.clear()
        start()
        progress(0.3f)
        progress(0.6f)
        compose.mainClock.autoAdvance = false
        compose.runOnUiThread { dispatcher.dispatchOnBackCancelled() }
        repeat(3) { compose.mainClock.advanceTimeByFrame() }
        compose.runOnUiThread { dispatcher.dispatchOnBackStarted(BackEventCompat(0f, 800f, 0f, BackEventCompat.EDGE_RIGHT)) }
        // Система подає прогрес від нуля: спершу 0, потім 0,3 — кожну подію на своєму кадрі.
        compose.runOnUiThread { dispatcher.dispatchOnBackProgressed(BackEventCompat(0f, 800f, 0f, BackEventCompat.EDGE_RIGHT)) }
        repeat(3) { compose.mainClock.advanceTimeByFrame() }
        compose.runOnUiThread { dispatcher.dispatchOnBackProgressed(BackEventCompat(120f, 800f, 0.3f, BackEventCompat.EDGE_RIGHT)) }
        val expected = FastOutSlowInEasing.transform(0.3f)
        val path = mutableListOf<Float>()
        val seen = mutableListOf<String>()
        repeat(Motion.LONG / 16 + 4) {
            compose.mainClock.advanceTimeByFrame()
            seen += "${model.state.value.screen::class.simpleName} ${composed()}"
            if (tag(Screen.Settings) in composed()) path += shift(tag(Screen.Settings))
        }
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertTrue("новий жест на 0,3, а екран: $path; ${seen.take(3)}; журнал: ${gestureJournal.lines().takeLast(14).joinToString(" | ")}", path.size > 4 && path.drop(2).all { abs(it - expected) < 0.05f })
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    /** Профіль заблоковано: видно лише екран розблокування, щита немає, панель PIN приймає натискання. */
    private fun onlyUnlock() {
        assertEquals(Screen.Unlock, model.state.value.screen)
        assertEquals(setOf(tag(Screen.Unlock)), composed())
        compose.onAllNodes(androidx.compose.ui.test.hasTestTag("touch-shield"), useUnmergedTree = true).assertCountEquals(0)
        compose.onNodeWithTag("pin-key-1", useUnmergedTree = true).performClick()
        compose.waitForIdle()
    }

    /**
     * Блокування (автоблокування, дія сповіщення) посеред повернення після скасованого жесту: повернення
     * зупиняється й не ставить на екран той, з якого почали (ADR-0095: після блокування — лише розблокування).
     */
    @Test
    fun `a lock during the return after a cancelled gesture leaves only the unlock screen`() {
        show()
        open(Screen.Settings)
        start()
        progress(0.3f)
        progress(0.6f)
        compose.mainClock.autoAdvance = false
        compose.runOnUiThread { dispatcher.dispatchOnBackCancelled() }
        repeat(3) { compose.mainClock.advanceTimeByFrame() }
        assertTrue("повернення ще триває", shift(tag(Screen.Settings)) > 0.05f)
        compose.runOnUiThread { model.lock() }
        repeat(Motion.LONG / 16 + 4) { compose.mainClock.advanceTimeByFrame() }
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        onlyUnlock()
    }

    /** Блокування, поки палець тримає жест: ні відпускання, ні скасування не повертають екран профілю. */
    @Test
    fun `a lock while the finger holds the gesture leaves only the unlock screen when released`() {
        show()
        open(Screen.Settings)
        start()
        progress(0.3f)
        compose.runOnUiThread { model.lock() }
        compose.waitForIdle()
        progress(0.6f)
        assertEquals(setOf(tag(Screen.Unlock)), composed())
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        onlyUnlock()
    }

    @Test
    fun `a lock while the finger holds the gesture leaves only the unlock screen when cancelled`() {
        show()
        open(Screen.Settings)
        start()
        progress(0.3f)
        compose.runOnUiThread { model.lock() }
        compose.waitForIdle()
        progress(0.6f)
        compose.runOnUiThread { dispatcher.dispatchOnBackCancelled() }
        compose.waitForIdle()
        onlyUnlock()
    }

    /**
     * Модель поглинула «назад» (дія в дорозі почалася посеред жесту): екран лишається, і перехід не застрягає на
     * частці, де жест відпустили, — екран плавно повертається на місце.
     */
    @Test
    fun `a gesture whose back the model swallows returns the screen to its place`() {
        show()
        open(Screen.Settings)
        start()
        progress(0.3f)
        progress(0.6f)
        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
        bridge.gate = gate
        compose.runOnUiThread { model.setPassive(true) }
        compose.waitForIdle()
        assertTrue(model.state.value.busy)
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        gate.complete(Unit)
        bridge.gate = null
        compose.waitForIdle()
        assertEquals(Screen.Settings, model.state.value.screen)
        assertEquals(setOf(tag(Screen.Settings)), composed())
        assertEquals(0f, shift(tag(Screen.Settings)), 0.001f)
        compose.onAllNodes(androidx.compose.ui.test.hasTestTag("touch-shield"), useUnmergedTree = true).assertCountEquals(0)
        assertTrue(gestureJournal!!.lines().any { "commit swallowed" in it })
        gesture(Screen.Settings, Screen.Conversations)
    }

    /** Після блокування журнал жесту (debug) не називає жодного екрана профілю. */
    @Test
    fun `after a lock the debug gesture journal names no profile screen`() {
        show()
        open(Screen.Settings)
        open(Screen.About)
        gesture(Screen.About, Screen.Settings)
        start()
        progress(0.3f)
        compose.runOnUiThread { model.lock() }
        compose.waitForIdle()
        progress(0.6f)
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        onlyUnlock()
        val text = gestureJournal!!.lines().joinToString("\n")
        for (name in listOf("Settings", "About", "Conversations")) assertTrue("у журналі $name: $text", name !in text)
    }

    /**
     * Журнал жесту (debug): на кожну подію — пара екранів, напрямок, частка, шари й зсуви; без `node_id`.
     */
    @Test
    fun `the debug gesture journal records the pair, direction, layers and offsets without node ids`() {
        show()
        val journal = gestureJournal!!
        val conversation = Screen.Conversation(FakeBridge.ALICE.nodeId)
        open(conversation)
        journal.clear()
        gesture(conversation, Screen.Conversations)
        val lines = journal.lines()
        val text = lines.joinToString("\n")
        assertTrue(text, lines.any { "start pop Conversation → Conversations" in it })
        assertTrue(text, lines.any { "progress 0.3" in it && "Conversation[шар 1" in it && "Conversations[шар 0" in it && "назад" in it })
        assertTrue(text, lines.any { it.contains("commit at") })
        assertTrue(text, lines.any { "arrive Conversations" in it })
        assertTrue("у журналі node_id: $text", FakeBridge.ALICE.nodeId !in text)
    }

    /** Відпущений на півдорозі жест доводить екран до кінця плавно, а не стрибком. */
    @Test
    fun `a gesture released halfway finishes smoothly`() {
        show()
        open(Screen.Settings)
        start()
        progress(0.3f)
        progress(0.6f)
        val released = shift(tag(Screen.Settings))
        compose.mainClock.autoAdvance = false
        compose.runOnUiThread { dispatcher.onBackPressed() }
        val path = mutableListOf(released)
        repeat(4) {
            compose.mainClock.advanceTimeByFrame()
            if (composed().contains(tag(Screen.Settings))) path += shift(tag(Screen.Settings))
        }
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertTrue("шлях після відпускання: $path", path.drop(1).any { it > released + 0.01f && it < 0.98f })
        assertEquals(Screen.Conversations, model.state.value.screen)
    }
}
