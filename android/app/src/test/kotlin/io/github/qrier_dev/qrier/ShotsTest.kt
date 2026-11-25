package io.github.qrier_dev.qrier

import io.github.qrier_dev.qrier.ui.PermissionKind
import io.github.qrier_dev.qrier.ui.Device
import io.github.qrier_dev.qrier.node.NetState
import io.github.qrier_dev.qrier.ffi.Nearby
import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import com.github.takahirom.roborazzi.captureRoboImage
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.Status
import io.github.qrier_dev.qrier.ffi.VaultInfo
import io.github.qrier_dev.qrier.ffi.VaultLevel
import io.github.qrier_dev.qrier.ui.Clock
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.PinFlow
import io.github.qrier_dev.qrier.ui.PinFlowKind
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
 * Знімки всіх екранів без телефона (docs/plan-android-app.md, п. 12; docs/ui/android/README.md): Robolectric у
 * режимі `NATIVE` малює Compose справжнім рендерером, Roborazzi зберігає PNG. Кожен знімок — чотири «телефони»
 * поруч: 360 і 412 dp, шрифт 1,0× і 1,3×; світла й темна теми — окремі файли. Файли `3x-landscape-*` — ті самі
 * телефони в альбомній орієнтації (виріз камери збоку). Стани: завантаження, порожньо, з
 * даними; екрани з полем вводу — ще й із клавіатурою. Системні відступи (рядок стану з вирізом, жести,
 * клавіатура) — підставні `WindowInsets` вікна ([dispatchInsets]).
 *
 * Запуск: `just android-shots` → `docs/ui/android/`. Без властивості `qrier.shots.dir` тест пропускається.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w1800dp-h1000dp-hdpi")
class ShotsTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val dir = System.getProperty("qrier.shots.dir").orEmpty()

    private val unlocked = UiState(
        phase = Phase.UNLOCKED,
        vault = VaultInfo(VaultLevel.STRONG_BOX, null),
        contacts = listOf(FakeBridge.ALICE, FakeBridge.BOB),
        requests = listOf(FakeBridge.STRANGER),
        conversation = FakeBridge.HISTORY,
        fingerprint = FakeBridge.WORDS,
        previews = mapOf(FakeBridge.ALICE.nodeId to FakeBridge.HISTORY.last(), FakeBridge.BOB.nodeId to FakeBridge.HISTORY.first()),
    )
    private val bare = UiState(phase = Phase.UNLOCKED, vault = VaultInfo(VaultLevel.STRONG_BOX, null))
    private val loading = bare.copy(loading = true)
    private val status = Status(31_457_280uL, 134_217_728uL, 23u, 536_870_912uL, false, VaultInfo(VaultLevel.STRONG_BOX, null))

    /**
     * Знімає екран у двох темах. [keyboard] — із клавіатурою; [before] — дія в кожному «телефоні» перед знімком
     * (крок створення, текст у полі).
     */
    private fun shoot(
        name: String,
        state: UiState,
        local: Local = Local(version = "0.2.0", device = ONLINE),
        keyboard: Boolean = false,
        variants: List<Variant> = VARIANTS,
        before: () -> Unit = {},
    ) {
        assumeTrue("знімки лише з just android-shots", dir.isNotEmpty())
        Clock.zone = ZoneId.of("Europe/Kyiv")
        Clock.now = { FakeBridge.NOW.toLong() }
        val dark = mutableStateOf(false)
        compose.setContent { Phones(dark.value, state, local, keyboard, variants) }
        dispatchInsets(compose.activity, keyboard, landscape = variants.first().landscape)
        compose.waitForIdle()
        before()
        for (theme in listOf(false, true)) {
            dark.value = theme
            compose.waitForIdle()
            compose.onRoot().captureRoboImage(File(dir, "$name-${if (theme) "dark" else "light"}.png").path)
        }
    }

    private fun at(vararg screens: Screen, state: UiState = unlocked) = state.copy(stack = ScreenStack(screens.toList()))

    private fun clickAll(text: String) {
        // Натиснута кнопка зникає з дерева, тож щоразу — перша з тих, що лишилися.
        val nodes = compose.onAllNodes(hasText(text))
        while (nodes.fetchSemanticsNodes().isNotEmpty()) {
            nodes[0].performScrollTo().performClick()
            compose.waitForIdle()
        }
    }

    private fun typeAll(text: String) {
        val fields = compose.onAllNodes(hasSetTextAction())
        repeat(fields.fetchSemanticsNodes().size) { fields[it].performTextInput(text) }
    }

    private val noProfile = UiState(phase = Phase.NO_PROFILE, vault = VaultInfo(VaultLevel.STRONG_BOX, null))
    private val locked = UiState(phase = Phase.LOCKED, vault = VaultInfo(VaultLevel.STRONG_BOX, null))
    private val chat = arrayOf(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId))

    @Test fun intro() = shoot("01-intro", at(Screen.Intro, state = noProfile))
    @Test fun create() = shoot("02-create", at(Screen.Intro, Screen.Create, state = noProfile), Local(freeBytes = 40L shl 30))
    @Test fun createSoftware() = shoot("03-create-software-keystore", at(Screen.Intro, Screen.Create, state = noProfile.copy(vault = VaultInfo(VaultLevel.SOFTWARE, null))), Local(freeBytes = 600L shl 20))
    @Test fun createPin() = shoot("04-create-pin", at(Screen.Intro, Screen.Create, state = noProfile.copy(pinFlow = PinFlow(PinFlowKind.CREATE, step = 2))))
    @Test fun unlock() = shoot("05-unlock", at(Screen.Unlock, state = locked))
    @Test fun unlockError() = shoot("06-unlock-error", at(Screen.Unlock, state = locked.copy(error = R.string.error_other, pinFailures = 1)))
    @Test fun conversationsLoading() = shoot("07-conversations-loading", at(Screen.Conversations, state = loading))
    @Test fun conversationsEmpty() = shoot("08-conversations-empty", at(Screen.Conversations, state = bare))
    @Test fun conversations() = shoot("09-conversations", at(Screen.Conversations))
    @Test fun conversationLoading() = shoot("10-conversation-loading", at(*chat, state = loading.copy(contacts = unlocked.contacts)))
    @Test fun conversationEmpty() = shoot("11-conversation-empty", at(*chat, state = bare.copy(contacts = unlocked.contacts)))
    @Test fun conversation() = shoot("12-conversation", at(*chat))
    @Test fun conversationKeyboard() = shoot("13-conversation-keyboard", at(*chat).copy(maxTextBytes = 80), keyboard = true) {
        typeAll("Буду о десятій біля входу, принесу карту.")
    }
    @Test fun label() = shoot("14-label-keyboard", at(*chat, Screen.Label(FakeBridge.ALICE.nodeId)), keyboard = true)
    @Test fun myCardLoading() = shoot("15-my-card-loading", at(Screen.Conversations, Screen.MyCard, state = loading))
    @Test fun myCard() = shoot("16-my-card", at(Screen.Conversations, Screen.MyCard))
    @Test fun addContactEmpty() = shoot("17-add-contact-empty", at(Screen.Conversations, Screen.AddContact))
    @Test fun addContact() = shoot("18-add-contact", at(Screen.Conversations, Screen.AddContact).copy(preview = FakeBridge.PREVIEW))
    @Test fun addContactKeyboard() = shoot("19-add-contact-keyboard", at(Screen.Conversations, Screen.AddContact).copy(preview = FakeBridge.PREVIEW), keyboard = true)
    @Test fun requestsLoading() = shoot("20-requests-loading", at(Screen.Conversations, Screen.Requests, state = loading))
    @Test fun requestsEmpty() = shoot("21-requests-empty", at(Screen.Conversations, Screen.Requests, state = bare))
    @Test fun requests() = shoot("22-requests", at(Screen.Conversations, Screen.Requests))
    @Test fun request() = shoot("23-request", at(Screen.Conversations, Screen.Requests, Screen.Request(FakeBridge.STRANGER.nodeId)).copy(conversation = FakeBridge.HISTORY.take(1)))
    @Test fun settingsLoading() = shoot("24-settings-loading", at(Screen.Conversations, Screen.Settings, state = loading))
    @Test fun settings() = shoot("25-settings", at(Screen.Conversations, Screen.Settings).copy(status = status))
    @Test fun extraPin() = shoot("26-extra-pin", at(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false)).copy(pinFlow = PinFlow(PinFlowKind.SECOND, step = 2, message = R.string.new_pins_differ)))
    @Test fun changePin() = shoot("26d-change-pin", at(Screen.Conversations, Screen.Settings, Screen.ChangePin).copy(pinFlow = PinFlow(PinFlowKind.CHANGE, step = 2)))
    @Test fun extraPinApplying() = shoot("26a-extra-pin-applying", at(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false)).copy(pinFlow = PinFlow(PinFlowKind.SECOND, step = 3, applying = true)))
    @Test fun diagnosticsEmpty() = shoot("27-diagnostics-empty", at(Screen.Unlock, Screen.Diagnostics, state = locked), Local(persistentJournal = false))
    @Test fun diagnostics() = shoot("28-diagnostics", at(Screen.Unlock, Screen.Diagnostics, state = locked).copy(diagnostics = FakeBridge().diagnostics()), Local(persistentJournal = false))
    @Test fun extraPinConfirm() = shoot("26b-second-profile-confirm", at(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = false)).copy(pinFlow = PinFlow(PinFlowKind.SECOND, step = 3, confirming = true)))
    @Test fun responsibility() = shoot("26c-responsibility", at(Screen.Conversations, Screen.Settings, Screen.Responsibility))
    @Test fun licenses() = shoot("29-licenses", at(Screen.Conversations, Screen.Settings, Screen.Licenses), Local(licenses = "uniffi 0.32.2 — MPL-2.0\n\nMozilla Public License Version 2.0 …\n\njetpack compose — Apache-2.0"))
    @Test fun about() = shoot("30-about", at(Screen.Conversations, Screen.Settings, Screen.About).copy(status = status), Local(version = "0.2.0"))

    @Test fun landscapeUnlock() = shoot("31-landscape-unlock", at(Screen.Unlock, state = locked.copy(error = R.string.pin_wrong, pinFailures = 1)), variants = LANDSCAPE)
    @Test fun landscapeExtraPin() = shoot("32-landscape-extra-pin", at(Screen.Conversations, Screen.Settings, Screen.ExtraPin(nuke = true)).copy(pinFlow = PinFlow(PinFlowKind.NUKE, step = 3)), variants = LANDSCAPE)
    @Test fun landscapeConversations() = shoot("33-landscape-conversations", at(Screen.Conversations), variants = LANDSCAPE)
    @Test fun landscapeConversationKeyboard() = shoot("34-landscape-conversation-keyboard", at(*chat), keyboard = true, variants = LANDSCAPE)
    @Test fun landscapeSettings() = shoot("35-landscape-settings", at(Screen.Conversations, Screen.Settings).copy(status = status), variants = LANDSCAPE)

    // Мережа (гілка android-lan, ADR-0097).
    private val nearby = at(Screen.Conversations, Screen.Nearby).copy(nearby = FakeBridge.NEARBY, discovery = true)
    @Test fun nearby() = shoot("36-nearby", nearby)
    @Test fun nearbyDeaf() = shoot(
        "37-nearby-deaf", nearby.copy(nearby = Nearby(emptyList(), emptyList(), 0u, null, 0u), discovery = false),
        Local(device = ONLINE, elapsed = { 30_000L }),
    ) { clickAll("Що перевірити") }
    @Test fun nearbyNoPermission() = shoot(
        "38-nearby-no-permission", nearby.copy(nearby = Nearby(emptyList(), emptyList(), 0u, null, 0u), discovery = false),
        Local(device = Device(net = NetState(running = true, wifi = true, permitted = false))),
    )
    @Test fun conversationsNoWifi() = shoot("39-conversations-no-wifi", at(Screen.Conversations), Local(device = Device(net = NetState(running = true))))
    @Test fun permissionNetwork() = shoot("40-permission-network", at(Screen.Conversations, Screen.Permission(PermissionKind.LOCAL_NETWORK)))
    @Test fun permissionNotifications() = shoot("41-permission-notifications", at(Screen.Conversations, Screen.Permission(PermissionKind.NOTIFICATIONS)))
    @Test fun settingsBackground() = shoot(
        "42-settings-background", at(Screen.Conversations, Screen.Settings).copy(status = status),
        Local(device = ONLINE.copy(notifications = false, batteryOptimized = true)),
    )

    private companion object {
        /** Мережа працює: служба, Wi-Fi, дозвіл, ворота відчинено. */
        val ONLINE = Device(net = NetState(running = true, wifi = true, open = true, openedAt = 0L))
    }
}
