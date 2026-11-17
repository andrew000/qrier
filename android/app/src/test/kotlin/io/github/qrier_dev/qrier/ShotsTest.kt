package io.github.qrier_dev.qrier

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.VaultInfo
import io.github.qrier_dev.qrier.ffi.VaultLevel
import io.github.qrier_dev.qrier.ui.Actions
import io.github.qrier_dev.qrier.ui.Clock
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.ScreenStack
import io.github.qrier_dev.qrier.ui.UiState
import java.io.File
import java.time.ZoneId
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Знімки всіх екранів без телефона (docs/plan-android-app.md, п. 12): Robolectric у режимі `NATIVE` малює
 * Compose справжнім рендерером, Roborazzi зберігає PNG. Ширина 412 dp (S21 і S25 у портреті), світла й темна
 * теми. Запуск: `just android-shots` → `docs/ui/android/`. Без властивості `qrier.shots.dir` тест пропускається.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xxhdpi")
class ShotsTest {
    @get:Rule
    val compose = createComposeRule()

    private val dir = System.getProperty("qrier.shots.dir").orEmpty()

    private val unlocked = UiState(
        phase = Phase.UNLOCKED,
        vault = VaultInfo(VaultLevel.STRONG_BOX, null),
        contacts = listOf(FakeBridge.ALICE, FakeBridge.BOB),
        requests = listOf(FakeBridge.STRANGER),
        conversation = FakeBridge.HISTORY,
        fingerprint = FakeBridge.WORDS,
        preview = FakeBridge.PREVIEW,
    )

    private fun shoot(name: String, state: UiState, local: Local = Local(version = "0.2.0")) {
        assumeTrue("знімки лише з just android-shots", dir.isNotEmpty())
        Clock.zone = ZoneId.of("Europe/Kyiv")
        // Вміст задається один раз на тест; тема перемикається станом.
        val dark = mutableStateOf(false)
        compose.setContent { QrierTheme(dark = dark.value) { QrierApp(state, local, object : Actions {}) } }
        for (theme in listOf(false, true)) {
            dark.value = theme
            compose.waitForIdle()
            val file = File(dir, "$name-${if (theme) "dark" else "light"}.png")
            compose.onRoot().captureRoboImage(file.path)
        }
    }

    private fun at(vararg screens: Screen, state: UiState = unlocked) = state.copy(stack = ScreenStack(screens.toList()))

    @Test fun intro() = shoot("01-intro", at(Screen.Intro, state = UiState(phase = Phase.NO_PROFILE)))
    @Test fun create() = shoot("02-create", at(Screen.Intro, Screen.Create, state = UiState(phase = Phase.NO_PROFILE, vault = VaultInfo(VaultLevel.STRONG_BOX, null))), Local(freeBytes = 40L shl 30))
    @Test fun createSoftware() = shoot("03-create-software-keystore", at(Screen.Intro, Screen.Create, state = UiState(phase = Phase.NO_PROFILE, vault = VaultInfo(VaultLevel.SOFTWARE, null))), Local(freeBytes = 1L shl 30))
    @Test fun unlock() = shoot("04-unlock", at(Screen.Unlock, state = UiState(phase = Phase.LOCKED)))
    @Test fun conversations() = shoot("05-conversations", at(Screen.Conversations))
    @Test fun empty() = shoot("06-conversations-empty", at(Screen.Conversations, state = UiState(phase = Phase.UNLOCKED)))
    @Test fun conversation() = shoot("07-conversation", at(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId)))
    @Test fun label() = shoot("08-label", at(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId), Screen.Label(FakeBridge.ALICE.nodeId)))
    @Test fun myCard() = shoot("09-my-card", at(Screen.Conversations, Screen.MyCard))
    @Test fun addContact() = shoot("10-add-contact", at(Screen.Conversations, Screen.AddContact))
    @Test fun requests() = shoot("11-requests", at(Screen.Conversations, Screen.Requests))
    @Test fun request() = shoot("12-request", at(Screen.Conversations, Screen.Requests, Screen.Request(FakeBridge.STRANGER.nodeId)).copy(conversation = FakeBridge.HISTORY.take(1)))
    @Test fun settings() = shoot("13-settings", at(Screen.Conversations, Screen.Settings).copy(status = io.github.qrier_dev.qrier.ffi.Status(31_457_280uL, 134_217_728uL, 23u, 536_870_912uL, false, VaultInfo(VaultLevel.STRONG_BOX, null))))
    @Test fun extraPin() = shoot("14-extra-pin", at(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false)))
    @Test fun diagnostics() = shoot("15-diagnostics", at(Screen.Unlock, Screen.Diagnostics, state = UiState(phase = Phase.LOCKED)).copy(diagnostics = FakeBridge().diagnostics()), Local(persistentJournal = false))
    @Test fun licenses() = shoot("16-licenses", at(Screen.Conversations, Screen.Settings, Screen.Licenses), Local(licenses = "uniffi 0.32.2 — MPL-2.0\n\nMozilla Public License Version 2.0 …\n\njetpack compose — Apache-2.0"))
    @Test fun about() = shoot("17-about", at(Screen.Conversations, Screen.Settings, Screen.About), Local(version = "0.2.0"))
}
