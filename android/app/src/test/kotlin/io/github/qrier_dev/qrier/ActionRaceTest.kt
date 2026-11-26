package io.github.qrier_dev.qrier

import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.PinFlowKind
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.ScreenStack
import io.github.qrier_dev.qrier.ui.UiState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Знахідка №12 (2026-11-18): кожна дія, що змінює профіль, стійка до подвійного натискання (друге — поки перша
 * в дорозі) і до «наздогінного» (друге — вже після того, як перша завершилася й екран змінився). Місток
 * тримає дію «в дорозі» ([FakeBridge.gate]); рахуємо, скільки разів її викликано.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ActionRaceTest {
    private val bridge = FakeBridge(Phase.UNLOCKED)
    private val model = AppModel(bridge, TestScope(UnconfinedTestDispatcher()), awaitsArrival = false).also { it.start() }

    private fun pin(text: String) = text.toByteArray(Charsets.US_ASCII)

    /**
     * [act] двічі, поки перша дія в дорозі; потім — ще раз, коли вона завершилася. Місток бачить рівно один
     * виклик [name]; стек після завершення — [after] і «наздогінне» натискання його не змінює.
     */
    private fun race(name: String, after: List<Screen>, act: () -> Unit) {
        bridge.gate = CompletableDeferred()
        act()
        assertTrue("$name: модель не зайнята", model.state.value.inputLocked)
        act()
        act()
        bridge.gate!!.complete(Unit)
        bridge.gate = null
        assertEquals("$name: стек", after, model.state.value.stack.screens)
        act()
        assertEquals("$name: викликів", 1, bridge.calls[name] ?: 0)
        assertEquals("$name: стек після наздогінного", after, model.state.value.stack.screens)
    }

    private fun at(vararg screens: Screen) {
        for (screen in screens) model.open(screen)
        assertEquals(screens.last(), model.state.value.screen)
    }

    @Test
    fun `unlocking twice unlocks once`() {
        bridge.phase = Phase.LOCKED
        val locked = AppModel(bridge, TestScope(UnconfinedTestDispatcher()), awaitsArrival = false).also { it.start() }
        bridge.gate = CompletableDeferred()
        val arrays = List(4) { FakeBridge.PIN.copyOf() }
        locked.unlock(arrays[0])
        locked.unlock(arrays[1])
        bridge.gate!!.complete(Unit)
        bridge.gate = null
        locked.unlock(arrays[2])
        assertEquals(1, bridge.calls["unlock"])
        assertEquals(Screen.Conversations, locked.state.value.screen)
        assertTrue("усі масиви затерто", arrays.take(3).all { array -> array.all { it == 0.toByte() } })
    }

    @Test
    fun `creating twice creates once`() {
        bridge.phase = Phase.NO_PROFILE
        val fresh = AppModel(bridge, TestScope(UnconfinedTestDispatcher()), awaitsArrival = false).also { it.start() }
        fresh.open(Screen.Create)
        fresh.startCreatePin(ProfileSizeChoice.M256)
        fresh.submitPin(pin("123456"))
        bridge.gate = CompletableDeferred()
        fresh.submitPin(pin("123456"))
        assertEquals(true, fresh.state.value.pinFlow?.applying)
        // Наздогінні «✓» і повторний старт майстра, поки профіль створюється.
        fresh.submitPin(pin("123456"))
        fresh.startCreatePin(ProfileSizeChoice.G1)
        fresh.create(pin("123456"), pin("123456"), ProfileSizeChoice.G1)
        bridge.gate!!.complete(Unit)
        bridge.gate = null
        fresh.create(pin("123456"), pin("123456"), ProfileSizeChoice.G1)
        fresh.submitPin(pin("123456"))
        assertEquals(1, bridge.calls["create"])
        assertEquals(ScreenStack.of(Screen.Conversations), fresh.state.value.stack)
        assertEquals(null, fresh.state.value.pinFlow)
    }

    @Test
    fun `sending twice sends once`() {
        at(Screen.Conversation(FakeBridge.ALICE.nodeId))
        // Інтерфейс очищає поле після першого дотику: наздогінний дотик несе вже порожній текст.
        var draft = "Буду о десятій."
        race("send", listOf(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId))) {
            model.send(FakeBridge.ALICE.nodeId, draft)
            draft = ""
        }
    }

    @Test
    fun `adding a contact twice adds once`() {
        at(Screen.AddContact)
        model.inspectCard(ByteArray(8))
        race("addContact", listOf(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId))) {
            model.addContact(mutual = true, label = "Оля")
        }
    }

    @Test
    fun `accepting a request twice accepts once`() {
        at(Screen.Requests, Screen.Request(FakeBridge.STRANGER.nodeId))
        race("accept", listOf(Screen.Conversations, Screen.Requests, Screen.Conversation(FakeBridge.STRANGER.nodeId))) {
            model.accept(FakeBridge.STRANGER.nodeId)
        }
    }

    @Test
    fun `declining a request twice declines once`() {
        at(Screen.Requests, Screen.Request(FakeBridge.STRANGER.nodeId))
        race("decline", listOf(Screen.Conversations, Screen.Requests)) {
            model.decline(FakeBridge.STRANGER.nodeId)
        }
    }

    /** Видалення контакта (ADR-0105): одне, і після нього — перелік розмов. */
    @Test
    fun `deleting a contact twice deletes once and returns to the conversations`() {
        at(Screen.Conversation(FakeBridge.ALICE.nodeId), Screen.DeleteContact(FakeBridge.ALICE.nodeId))
        race("deleteContact", listOf(Screen.Conversations)) {
            model.deleteContact(FakeBridge.ALICE.nodeId)
        }
    }

    @Test
    fun `saving a label twice saves once and does not pop the conversation`() {
        at(Screen.Conversation(FakeBridge.ALICE.nodeId), Screen.Label(FakeBridge.ALICE.nodeId))
        race("setLabel", listOf(Screen.Conversations, Screen.Conversation(FakeBridge.ALICE.nodeId))) {
            model.setLabel(FakeBridge.ALICE.nodeId, "Оля")
        }
    }

    @Test
    fun `verifying twice verifies once`() {
        at(Screen.Conversation(FakeBridge.BOB.nodeId))
        bridge.gate = CompletableDeferred()
        model.verify(FakeBridge.BOB.nodeId)
        model.verify(FakeBridge.BOB.nodeId)
        bridge.gate!!.complete(Unit)
        assertEquals(1, bridge.calls["verify"])
    }

    @Test
    fun `nuking twice nukes once`() {
        at(Screen.Settings)
        race("nuke", listOf(Screen.Intro)) { model.nuke() }
    }

    @Test
    fun `locking twice locks once, even while another action is in flight`() {
        at(Screen.Settings, Screen.ExtraPin(nuke = false))
        bridge.gate = CompletableDeferred()
        model.submitPin(FakeBridge.PIN.copyOf())
        model.submitPin(pin("246802"))
        model.submitPin(pin("246802"))
        model.confirmPin()
        assertEquals(1, bridge.calls["setPin"])
        model.lock()
        model.lock()
        bridge.gate!!.complete(Unit)
        bridge.gate = null
        model.lock()
        assertEquals(1, bridge.calls["lock"])
        val state: UiState = model.state.value
        assertEquals("результат додавання PIN після блокування відкинуто", ScreenStack.of(Screen.Unlock), state.stack)
        assertEquals(null, state.notice)
        assertEquals(null, state.pinFlow)
    }

    @Test
    fun `the extra pin wizard is a state machine of the model`() {
        at(Screen.Settings, Screen.ExtraPin(nuke = true))
        val flow = { model.state.value.pinFlow!! }
        assertEquals(PinFlowKind.NUKE to 1, flow().kind to flow().step)
        val first = FakeBridge.PIN.copyOf()
        model.submitPin(first)
        assertEquals(2, flow().step)
        // «Назад» на кроці 2 — крок 1; уведений поточний PIN затерто.
        assertTrue(model.back())
        assertEquals(1, flow().step)
        assertTrue(first.all { it == 0.toByte() })
        model.submitPin(FakeBridge.PIN.copyOf())
        model.submitPin(pin("246802"))
        assertEquals(3, flow().step)
        // Розбіжність нового PIN — назад на крок 2 з поясненням.
        model.submitPin(pin("864200"))
        assertEquals(2, flow().step)
        assertEquals(R.string.new_pins_differ, flow().message)
        assertEquals(0, bridge.calls["setPin"] ?: 0)
        // Закороткий «PIN» (подвійний «✓» з порожнім буфером) — не крок.
        model.submitPin(ByteArray(0))
        assertEquals(2, flow().step)
        model.submitPin(pin("246802"))
        model.submitPin(pin("246802"))
        assertEquals(1, bridge.calls["setPin"])
        assertEquals(listOf(Screen.Conversations, Screen.Settings), model.state.value.stack.screens)
        assertEquals(R.string.nuke_set, model.state.value.notice)
        assertEquals(null, model.state.value.pinFlow)
        assertTrue("усі PIN, що бачив місток, затерто", bridge.seenPins.all { array -> array.all { it == 0.toByte() } })
    }

    @Test
    fun `back on step 1 of the extra pin wizard leaves it and wipes nothing left behind`() {
        at(Screen.Settings, Screen.ExtraPin(nuke = false))
        model.submitPin(FakeBridge.PIN.copyOf())
        model.submitPin(pin("246802"))
        assertTrue(model.back())
        assertTrue(model.back())
        assertEquals(1, model.state.value.pinFlow!!.step)
        assertTrue(model.back())
        assertEquals(listOf(Screen.Conversations, Screen.Settings), model.state.value.stack.screens)
        assertEquals(null, model.state.value.pinFlow)
    }

    @Test
    fun `a lock while unlocking is still in flight leaves the bridge locked`() {
        bridge.phase = Phase.LOCKED
        val locked = AppModel(bridge, TestScope(UnconfinedTestDispatcher()), awaitsArrival = false).also { it.start() }
        bridge.gate = CompletableDeferred()
        locked.unlock(FakeBridge.PIN.copyOf())
        locked.lock()
        bridge.gate!!.complete(Unit)
        bridge.gate = null
        assertEquals("місток заблоковано", Phase.LOCKED, bridge.phase)
        assertEquals(ScreenStack.of(Screen.Unlock), locked.state.value.stack)
        locked.unlock(FakeBridge.PIN.copyOf())
        assertEquals(Screen.Conversations, locked.state.value.screen)
    }

    @Test
    fun `a lock while creating is still in flight leaves the new profile locked`() {
        bridge.phase = Phase.NO_PROFILE
        val fresh = AppModel(bridge, TestScope(UnconfinedTestDispatcher()), awaitsArrival = false).also { it.start() }
        fresh.open(Screen.Create)
        fresh.startCreatePin(ProfileSizeChoice.M256)
        fresh.submitPin(pin("123456"))
        bridge.gate = CompletableDeferred()
        fresh.submitPin(pin("123456"))
        fresh.lock()
        bridge.gate!!.complete(Unit)
        bridge.gate = null
        assertEquals(Phase.LOCKED, bridge.phase)
        assertEquals(ScreenStack.of(Screen.Unlock), fresh.state.value.stack)
    }

    @Test
    fun `a lock while nuking is still in flight ends on the intro`() {
        at(Screen.Settings)
        bridge.gate = CompletableDeferred()
        model.nuke()
        model.lock()
        bridge.gate!!.complete(Unit)
        bridge.gate = null
        assertEquals(Phase.NO_PROFILE, bridge.phase)
        assertEquals(ScreenStack.of(Screen.Intro), model.state.value.stack)
    }

    @Test
    fun `navigation waits for the transition to end`() {
        val moving = AppModel(FakeBridge(Phase.UNLOCKED), TestScope(UnconfinedTestDispatcher())).also { it.start() }
        moving.arrived(Screen.Conversations)
        moving.open(Screen.Settings)
        // Другий дотик у тому самому кадрі — ще до кінця переходу.
        moving.open(Screen.MyCard)
        assertEquals(listOf(Screen.Conversations, Screen.Settings), moving.state.value.stack.screens)
        moving.arrived(Screen.Settings)
        moving.open(Screen.ExtraPin(nuke = false))
        moving.arrived(Screen.ExtraPin(nuke = false))
        // Подвійне «назад» без кадру між ними знімає лише один екран.
        moving.back()
        moving.back()
        assertEquals(listOf(Screen.Conversations, Screen.Settings), moving.state.value.stack.screens)
        // Поки перехід триває, дії теж не діють.
        moving.nuke()
        assertEquals(listOf(Screen.Conversations, Screen.Settings), moving.state.value.stack.screens)
        moving.arrived(Screen.Settings)
        moving.back()
        assertEquals(listOf(Screen.Conversations), moving.state.value.stack.screens)
    }
}
