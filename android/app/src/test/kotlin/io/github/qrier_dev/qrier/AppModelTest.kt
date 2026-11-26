package io.github.qrier_dev.qrier

import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.node.NetState
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Device
import io.github.qrier_dev.qrier.ui.PermissionKind
import io.github.qrier_dev.qrier.ui.UiState
import io.github.qrier_dev.qrier.ui.deaf
import io.github.qrier_dev.qrier.ui.netProblem
import io.github.qrier_dev.qrier.ui.PinBuffer
import io.github.qrier_dev.qrier.ui.PinFlowKind
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.ScreenStack
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Логіка екранів над фальшивим містком (docs/plan-android-app.md, п. 11), як `state_tests.rs` десктопа. */
@OptIn(ExperimentalCoroutinesApi::class)
class AppModelTest {
    private fun model(bridge: FakeBridge): AppModel =
        AppModel(bridge, TestScope(UnconfinedTestDispatcher()), awaitsArrival = false).also { it.start() }

    /** Знахідка №25: хтось написав за вже використаною карткою — один рядок-сповіщення, без імені й вмісту. */
    @Test
    fun `a spent card event shows its notice`() {
        val model = model(FakeBridge(Phase.UNLOCKED))
        model.onEvent(io.github.qrier_dev.qrier.ffi.NodeEvent.SpentCardTried)
        assertEquals(R.string.spent_card_tried, model.state.value.notice)
    }

    @Test
    fun `the first screen follows the phase`() {
        assertEquals(Screen.Intro, model(FakeBridge(Phase.NO_PROFILE)).state.value.screen)
        assertEquals(Screen.Unlock, model(FakeBridge(Phase.LOCKED)).state.value.screen)
        assertEquals(Screen.Conversations, model(FakeBridge(Phase.UNLOCKED)).state.value.screen)
    }

    @Test
    fun `the fingerprint bench runs without a profile and keeps its result for the diagnostics file`() {
        val bridge = FakeBridge(Phase.LOCKED)
        val model = model(bridge)
        model.open(Screen.Diagnostics)
        model.benchFingerprint()
        val bench = model.state.value.bench!!
        assertFalse(bench.running)
        assertEquals(FakeBridge.BENCH, bench.result)
        assertEquals(1, bridge.calls["benchFingerprint"])
        assertEquals(Screen.Diagnostics, model.state.value.screen)
    }

    @Test
    fun `the stack pushes, does not repeat the top and keeps its root`() {
        val stack = ScreenStack.of(Screen.Conversations).push(Screen.Settings).push(Screen.Settings)
        assertEquals(2, stack.screens.size)
        assertEquals(Screen.Conversations, stack.pop()!!.top)
        assertNull(ScreenStack.of(Screen.Unlock).pop())
    }

    @Test
    fun `locking leaves only the unlock screen and forgets the profile data`() {
        val bridge = FakeBridge(Phase.UNLOCKED)
        val model = model(bridge)
        model.open(Screen.Conversation(FakeBridge.ALICE.nodeId))
        assertTrue(model.state.value.conversation.isNotEmpty())
        model.lock()
        val state = model.state.value
        assertEquals(ScreenStack.of(Screen.Unlock), state.stack)
        assertTrue(state.contacts.isEmpty() && state.conversation.isEmpty() && state.requests.isEmpty())
        assertEquals(1, bridge.locks)
    }

    @Test
    fun `a wrong pin shows one text and every pin array is wiped after the call`() {
        val bridge = FakeBridge(Phase.LOCKED)
        val model = model(bridge)
        val wrong = "999999".toByteArray(Charsets.US_ASCII)
        model.unlock(wrong)
        assertEquals(R.string.pin_wrong, model.state.value.error)
        model.unlock(FakeBridge.PIN.copyOf())
        assertEquals(Screen.Conversations, model.state.value.screen)
        assertTrue(bridge.seenPins.all { pin -> pin.all { it == 0.toByte() } })
    }

    @Test
    fun `creating needs the same pin twice and wipes both`() {
        val bridge = FakeBridge(Phase.NO_PROFILE)
        val model = model(bridge)
        model.open(Screen.Create)
        val first = "123456".toByteArray(Charsets.US_ASCII)
        val other = "654321".toByteArray(Charsets.US_ASCII)
        model.create(first, other, ProfileSizeChoice.M256)
        assertEquals(R.string.pins_differ, model.state.value.error)
        assertTrue(first.all { it == 0.toByte() } && other.all { it == 0.toByte() })
        model.create("123456".toByteArray(Charsets.US_ASCII), "123456".toByteArray(Charsets.US_ASCII), ProfileSizeChoice.M256)
        assertEquals(Screen.Conversations, model.state.value.screen)
    }

    @Test
    fun `replacing the second profile wipes all three arrays`() {
        val bridge = FakeBridge(Phase.UNLOCKED)
        val model = model(bridge)
        model.open(Screen.Settings)
        model.open(Screen.ExtraPin(nuke = false))
        val arrays = List(3) { "246802".toByteArray(Charsets.US_ASCII) }
        model.setPin(PinKind.SECOND_PROFILE, arrays[0], arrays[1], arrays[2])
        assertEquals(R.string.second_ready, model.state.value.notice)
        assertEquals(Screen.Settings, model.state.value.screen)
        assertTrue(arrays.all { array -> array.all { it == 0.toByte() } })
    }

    /**
     * ADR-0098: «Замінити другий профіль» після трьох PIN чекає утримання кнопки 2 с; без нього місток не
     * кличеться. Поки чекає — панелі немає (нові PIN ігноруються й затираються); «назад» — на крок «Ще раз»;
     * утримання двічі — одна заміна.
     */
    @Test
    fun `replacing the second profile waits for the hold`() {
        val bridge = FakeBridge(Phase.UNLOCKED)
        val model = model(bridge)
        model.open(Screen.Settings)
        model.open(Screen.ExtraPin(nuke = false))
        val flow = { model.state.value.pinFlow!! }
        assertEquals(PinFlowKind.SECOND, flow().kind)
        model.submitPin(FakeBridge.PIN.copyOf())
        model.submitPin("246802".toByteArray(Charsets.US_ASCII))
        model.submitPin("246802".toByteArray(Charsets.US_ASCII))
        assertTrue(flow().confirming)
        assertEquals(0, bridge.calls["setPin"] ?: 0)
        val extra = "999999".toByteArray(Charsets.US_ASCII)
        model.submitPin(extra)
        assertTrue("PIN під час підтвердження затерто", extra.all { it == 0.toByte() })
        assertTrue(flow().confirming)
        assertTrue(model.back())
        assertEquals(false, flow().confirming)
        assertEquals(3, flow().step)
        model.submitPin("246802".toByteArray(Charsets.US_ASCII))
        assertTrue(flow().confirming)
        model.confirmPin()
        model.confirmPin()
        assertEquals(1, bridge.calls["setPin"])
        assertEquals(PinKind.SECOND_PROFILE, bridge.lastPinKind)
        assertEquals(R.string.second_ready, model.state.value.notice)
        assertEquals(null, model.state.value.pinFlow)
        assertTrue(bridge.seenPins.all { array -> array.all { it == 0.toByte() } })
    }

    /** PIN стирання — без утримання: після трьох PIN одразу дія. */
    @Test
    fun `the nuke pin needs no hold`() {
        val bridge = FakeBridge(Phase.UNLOCKED)
        val model = model(bridge)
        model.open(Screen.Settings)
        model.open(Screen.ExtraPin(nuke = true))
        model.submitPin(FakeBridge.PIN.copyOf())
        model.submitPin("246802".toByteArray(Charsets.US_ASCII))
        model.submitPin("246802".toByteArray(Charsets.US_ASCII))
        assertEquals(1, bridge.calls["setPin"])
        assertEquals(PinKind.NUKE, bridge.lastPinKind)
        assertEquals(R.string.nuke_set, model.state.value.notice)
    }

    /** Довідка відкривається з налаштувань і не читає даних. */
    @Test
    fun `the responsibility help opens from settings`() {
        val model = model(FakeBridge(Phase.UNLOCKED))
        model.open(Screen.Settings)
        model.open(Screen.Responsibility)
        assertEquals(Screen.Responsibility, model.state.value.screen)
        assertTrue(model.back())
        assertEquals(Screen.Settings, model.state.value.screen)
    }

    @Test
    fun `accepting a request opens the conversation in its place`() {
        val model = model(FakeBridge(Phase.UNLOCKED))
        model.open(Screen.Requests)
        model.open(Screen.Request(FakeBridge.STRANGER.nodeId))
        model.accept(FakeBridge.STRANGER.nodeId)
        assertEquals(listOf(Screen.Conversations, Screen.Requests, Screen.Conversation(FakeBridge.STRANGER.nodeId)), model.state.value.stack.screens)
    }

    /** Відбиток запиту рахується, лише коли запит відкрили (ADR-0075): перелік його не просить. */
    @Test
    fun `opening a request asks for its fingerprint and the list does not`() {
        val bridge = FakeBridge(Phase.UNLOCKED).apply { unopened = true }
        val model = model(bridge)
        model.open(Screen.Requests)
        assertEquals(null, bridge.calls["requestFingerprint"])
        assertTrue(model.state.value.requests.single().fingerprint.isEmpty())
        model.open(Screen.Request(FakeBridge.STRANGER.nodeId))
        assertEquals(1, bridge.calls["requestFingerprint"])
        assertEquals(FakeBridge.STRANGER.fingerprint, model.state.value.requests.single().fingerprint)
    }

    @Test
    fun `nuking returns to the intro`() {
        val model = model(FakeBridge(Phase.UNLOCKED))
        model.nuke()
        assertEquals("лише з налаштувань", Screen.Conversations, model.state.value.screen)
        model.open(Screen.Settings)
        model.nuke()
        assertEquals(ScreenStack.of(Screen.Intro), model.state.value.stack)
    }

    @Test
    fun `the pin buffer grows, erases and is wiped when taken`() {
        val buffer = PinBuffer()
        repeat(20) { buffer.append(it % 10) }
        buffer.erase()
        assertEquals(19, buffer.length)
        val pin = buffer.take()
        assertArrayEquals("0123456789012345678".toByteArray(Charsets.US_ASCII), pin)
        assertEquals(0, buffer.length)
    }

    // --- Дозволи й «Вузли поруч» (ADR-0097) -------------------------------------------------------------

    @Test
    fun `after unlocking each missing permission gets one explanation screen per run`() {
        val bridge = FakeBridge(Phase.LOCKED)
        val model = model(bridge)
        model.setMissing(setOf(PermissionKind.NOTIFICATIONS, PermissionKind.LOCAL_NETWORK))
        model.unlock(FakeBridge.PIN.copyOf())
        assertEquals(listOf(Screen.Conversations, Screen.Permission(PermissionKind.NOTIFICATIONS)), model.state.value.stack.screens)
        // Чужий дозвіл не закриває екран.
        model.permissionDone(PermissionKind.LOCAL_NETWORK)
        assertEquals(Screen.Permission(PermissionKind.NOTIFICATIONS), model.state.value.screen)
        model.permissionDone(PermissionKind.NOTIFICATIONS)
        assertEquals(Screen.Permission(PermissionKind.LOCAL_NETWORK), model.state.value.screen)
        // «Назад» — те саме, що «Не зараз».
        assertTrue(model.back())
        assertEquals(ScreenStack.of(Screen.Conversations), model.state.value.stack)
        // Наступне розблокування в тому самому запуску вже не питає.
        model.lock()
        model.unlock(FakeBridge.PIN.copyOf())
        assertEquals(ScreenStack.of(Screen.Conversations), model.state.value.stack)
    }

    @Test
    fun `a double tap on «not now» closes one explanation, not two screens`() {
        val model = model(FakeBridge(Phase.LOCKED))
        model.setMissing(setOf(PermissionKind.NOTIFICATIONS))
        model.unlock(FakeBridge.PIN.copyOf())
        assertEquals(Screen.Permission(PermissionKind.NOTIFICATIONS), model.state.value.screen)
        model.permissionDone(PermissionKind.NOTIFICATIONS)
        model.permissionDone(PermissionKind.NOTIFICATIONS)
        assertEquals(ScreenStack.of(Screen.Conversations), model.state.value.stack)
    }

    @Test
    fun `nothing missing means no explanation screens`() {
        val model = model(FakeBridge(Phase.LOCKED))
        model.setMissing(emptySet())
        model.unlock(FakeBridge.PIN.copyOf())
        assertEquals(ScreenStack.of(Screen.Conversations), model.state.value.stack)
    }

    @Test
    fun `creating a profile offers the permissions too`() {
        val model = model(FakeBridge(Phase.NO_PROFILE))
        model.setMissing(setOf(PermissionKind.LOCAL_NETWORK))
        model.open(Screen.Create)
        model.startCreatePin(ProfileSizeChoice.M256)
        model.submitPin(FakeBridge.PIN.copyOf())
        model.submitPin(FakeBridge.PIN.copyOf())
        assertEquals(Screen.Permission(PermissionKind.LOCAL_NETWORK), model.state.value.screen)
    }

    @Test
    fun `nearby reads the bridge snapshot and the discovery flag`() {
        val bridge = FakeBridge(Phase.UNLOCKED)
        val model = model(bridge)
        model.open(Screen.Nearby)
        assertEquals(Screen.Nearby, model.state.value.screen)
        assertEquals(FakeBridge.NEARBY, model.state.value.nearby)
        assertEquals(true, model.state.value.discovery)
        bridge.heard = false
        model.refresh()
        assertEquals(false, model.state.value.discovery)
    }

    @Test
    fun `the deaf hint waits twenty seconds after the gate opened`() {
        val state = UiState(discovery = false)
        val net = NetState(running = true, wifi = true, open = true, openedAt = 1_000L)
        assertFalse(deaf(state, Device(net = net), now = 20_999L))
        assertTrue(deaf(state, Device(net = net), now = 21_000L))
        assertFalse(deaf(state.copy(discovery = true), Device(net = net), now = 60_000L))
        assertFalse(deaf(state, Device(net = net.copy(open = false, openedAt = null)), now = 60_000L))
    }

    @Test
    fun `the banner names what is missing, in order`() {
        assertEquals(R.string.net_not_running, netProblem(Device(net = NetState())))
        assertEquals(R.string.net_no_permission, netProblem(Device(net = NetState(running = true, wifi = true, permitted = false))))
        assertEquals(R.string.net_no_wifi, netProblem(Device(net = NetState(running = true))))
        assertNull(netProblem(Device(net = NetState(running = true, wifi = true, open = true))))
    }
}
