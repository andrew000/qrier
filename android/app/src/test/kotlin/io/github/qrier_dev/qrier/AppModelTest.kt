package io.github.qrier_dev.qrier

import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.PinBuffer
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.ScreenStack
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Логіка екранів над фальшивим містком (docs/plan-android-app.md, п. 11), як `state_tests.rs` десктопа. */
@OptIn(ExperimentalCoroutinesApi::class)
class AppModelTest {
    private fun model(bridge: FakeBridge): AppModel =
        AppModel(bridge, TestScope(UnconfinedTestDispatcher()), awaitsArrival = false).also { it.start() }

    @Test
    fun `the first screen follows the phase`() {
        assertEquals(Screen.Intro, model(FakeBridge(Phase.NO_PROFILE)).state.value.screen)
        assertEquals(Screen.Unlock, model(FakeBridge(Phase.LOCKED)).state.value.screen)
        assertEquals(Screen.Conversations, model(FakeBridge(Phase.UNLOCKED)).state.value.screen)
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
    fun `adding a duress pin wipes all three arrays`() {
        val bridge = FakeBridge(Phase.UNLOCKED)
        val model = model(bridge)
        model.open(Screen.Settings)
        model.open(Screen.ExtraPin(nuke = false))
        val arrays = List(3) { "246802".toByteArray(Charsets.US_ASCII) }
        model.addPin(PinKind.DURESS, arrays[0], arrays[1], arrays[2])
        assertEquals(R.string.duress_added, model.state.value.notice)
        assertEquals(Screen.Settings, model.state.value.screen)
        assertTrue(arrays.all { array -> array.all { it == 0.toByte() } })
    }

    @Test
    fun `accepting a request opens the conversation in its place`() {
        val model = model(FakeBridge(Phase.UNLOCKED))
        model.open(Screen.Requests)
        model.open(Screen.Request(FakeBridge.STRANGER.nodeId))
        model.accept(FakeBridge.STRANGER.nodeId)
        assertEquals(listOf(Screen.Conversations, Screen.Requests, Screen.Conversation(FakeBridge.STRANGER.nodeId)), model.state.value.stack.screens)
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
}
