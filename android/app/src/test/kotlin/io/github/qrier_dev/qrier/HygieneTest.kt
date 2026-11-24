package io.github.qrier_dev.qrier

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.Clipboard
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performClick
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.test.core.app.ApplicationProvider
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.ModelActions
import io.github.qrier_dev.qrier.ui.PendingClear
import io.github.qrier_dev.qrier.ui.PrivateClipboard
import io.github.qrier_dev.qrier.ui.PrivateText
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.hideFromSystem
import io.github.qrier_dev.qrier.ui.isMarkedSensitive
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Що застосунок сам робить, щоб система не збирала вміст (ADR-0100): клавіатура не вчиться на полях вводу, наш
 * вміст у буфері обміну позначений як чутливий і прибирається, вікно закрите для автозаповнення й Content Capture.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xhdpi")
class HygieneTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    @After
    fun stop() = scope.cancel()

    /** Поле вводу розмови просить клавіатуру не вчитися на введеному: `EditorInfo`, яке бачить клавіатура. */
    @Test
    fun `the message field asks the keyboard not to learn`() {
        val model = AppModel(FakeBridge(Phase.UNLOCKED), scope)
        model.start()
        compose.setContent {
            val state by model.state.collectAsStateWithLifecycle()
            QrierTheme(dark = false, reducedMotion = false) { QrierApp(state, Local(), ModelActions(model)) }
        }
        compose.waitForIdle()
        compose.runOnUiThread { model.open(Screen.Conversation(FakeBridge.ALICE.nodeId)) }
        compose.waitForIdle()
        compose.onNode(hasSetTextAction()).performClick()
        compose.waitForIdle()
        val info = EditorInfo()
        compose.runOnUiThread { assertTrue("поле не дало з'єднання з клавіатурою", composeView().onCreateInputConnection(info) != null) }
        assertTrue("imeOptions = ${info.imeOptions}", info.imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0)
    }

    /** `AndroidComposeView` усередині вмісту активності — той, що відповідає за введення тексту. */
    private fun composeView(): View {
        var view: View = compose.activity.findViewById<ViewGroup>(android.R.id.content)
        while (view is ViewGroup && view.javaClass.simpleName != "AndroidComposeView") view = view.getChildAt(0)
        return view
    }

    private val manager: ClipboardManager
        get() = ApplicationProvider.getApplicationContext<Context>().getSystemService(ClipboardManager::class.java)

    /** Платформний буфер без Compose: пише в системний [ClipboardManager]. */
    private val platform = object : Clipboard {
        override suspend fun getClipEntry(): ClipEntry? = manager.primaryClip?.let { ClipEntry(it) }

        override suspend fun setClipEntry(clipEntry: ClipEntry?) {
            if (clipEntry == null) manager.clearPrimaryClip() else manager.setPrimaryClip(clipEntry.clipData)
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `our clip is marked sensitive and cleared after a minute`() = runTest(StandardTestDispatcher()) {
        val clipboard = PrivateClipboard(platform, manager, this, clearAfterMs = 60_000)
        clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("", "секрет")))
        assertTrue("позначки чутливого вмісту немає", manager.primaryClipDescription!!.isMarkedSensitive())
        advanceTimeBy(59_000)
        runCurrent()
        assertEquals("секрет", manager.primaryClip?.getItemAt(0)?.text?.toString())
        advanceTimeBy(2_000)
        runCurrent()
        assertFalse("наш вміст лишився в буфері", manager.hasPrimaryClip() && manager.primaryClip?.getItemAt(0)?.text == "секрет")
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `a clip copied elsewhere meanwhile is left alone`() = runTest(StandardTestDispatcher()) {
        val clipboard = PrivateClipboard(platform, manager, this, clearAfterMs = 60_000)
        clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("", "секрет")))
        advanceTimeBy(10_000)
        runCurrent()
        // Людина скопіювала щось в іншому застосунку.
        manager.setPrimaryClip(ClipData.newPlainText("", "чуже"))
        advanceTimeBy(60_000)
        runCurrent()
        assertEquals("чуже", manager.primaryClip?.getItemAt(0)?.text?.toString())
    }

    /** Застосунок був у фоні, коли минув строк: прибирання доробляється, щойно він знову на екрані. */
    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `a pending clear finishes when the app is back on screen`() = runTest(StandardTestDispatcher()) {
        val clipboard = PrivateClipboard(platform, manager, this, clearAfterMs = 1_000)
        clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("", "секрет")))
        // «У фоні» застосунок запису не бачить (Android 10+): тут — буфер тимчасово порожній.
        val clip = manager.primaryClip
        manager.clearPrimaryClip()
        advanceTimeBy(2_000)
        runCurrent()
        assertTrue("прибирання не відкладено", PendingClear.digest != null)
        manager.setPrimaryClip(clip!!)
        PendingClear.onFocus(manager)
        assertNull(PendingClear.digest)
        assertFalse("наш вміст лишився в буфері", manager.hasPrimaryClip() && manager.primaryClip?.getItemAt(0)?.text == "секрет")
    }

    /** Поля вводу копіюють через `LocalClipboard`: усередині [PrivateText] це наш буфер, а не системний. */
    @Test
    fun `text fields inside the app copy through our clipboard`() {
        var seen: Clipboard? = null
        compose.setContent { PrivateText { seen = LocalClipboard.current } }
        compose.waitForIdle()
        assertTrue("буфер полів — ${seen?.javaClass}", seen is PrivateClipboard)
    }

    @Test
    fun `the window is hidden from autofill and content capture`() {
        val view = View(ApplicationProvider.getApplicationContext())
        hideFromSystem(view)
        assertEquals(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS, view.importantForAutofill)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            assertEquals(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS, view.importantForContentCapture)
        }
    }
}
