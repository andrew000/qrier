package io.github.qrier_dev.qrier

import android.app.Application
import android.app.Notification
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import io.github.qrier_dev.qrier.node.NetworkGate
import io.github.qrier_dev.qrier.node.NetworkSystem
import io.github.qrier_dev.qrier.node.NodeHost
import io.github.qrier_dev.qrier.node.NodeService
import io.github.qrier_dev.qrier.node.Notifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** Застосунок для тестів служби: без нативної бібліотеки. */
class ServiceTestApp : Application(), NodeHost {
    val bridge = FakeBridge()
    var locks = 0
    override val network = NetworkGate(object : NetworkSystem {
        override fun bind(network: Any?) = true
        override fun acquireMulticast() = true
        override fun releaseMulticast() = Unit
    }, bridge) { 0L }
    override fun localNetworkPermitted() = true
    override fun requestLock() {
        locks += 1
    }
    override fun note(event: PlatformEvent) = bridge.note(event)
    override fun discovery() = bridge.discovery()
}

/** Фонова служба (ADR-0097): сповіщення без тексту й без імен, «Заблокувати», ворота мережі. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = ServiceTestApp::class)
class NodeServiceTest {
    private val app: ServiceTestApp get() = ApplicationProvider.getApplicationContext()

    @Test
    fun `the service notification has no text and one action, lock`() {
        val controller = Robolectric.buildService(NodeService::class.java).create()
        val notification = shadowOf(controller.get()).lastForegroundNotification
        val extras = notification.extras
        assertNull(extras.getCharSequence(Notification.EXTRA_TITLE))
        assertNull(extras.getCharSequence(Notification.EXTRA_TEXT))
        assertNull(extras.getCharSequence(Notification.EXTRA_SUB_TEXT))
        assertEquals(Notifier.CHANNEL_SERVICE, notification.channelId)
        assertEquals(Notification.VISIBILITY_SECRET, notification.visibility)
        assertEquals(listOf(app.getString(R.string.lock)), notification.actions.map { it.title.toString() })
        assertTrue(notification.flags and Notification.FLAG_ONGOING_EVENT != 0)
        controller.destroy()
    }

    @Test
    fun `the lock action asks to lock and the service runs the network gate`() {
        val controller = Robolectric.buildService(NodeService::class.java, Intent().setAction(NodeService.ACTION_LOCK)).create()
        assertTrue(app.network.state.value.running)
        controller.startCommand(0, 1)
        assertEquals(1, app.locks)
        controller.destroy()
        assertFalse(app.network.state.value.running)
        assertEquals(listOf(PlatformEvent.SERVICE_STARTED, PlatformEvent.SERVICE_STOPPED), app.bridge.notes)
    }

    @Test
    fun `the message notification names nobody and shows no text`() {
        Notifier.channels(app)
        val notification = Notifier.message(app)
        assertEquals(app.getString(R.string.notification_message), notification.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
        assertNull(notification.extras.getCharSequence(Notification.EXTRA_TEXT))
        assertEquals(Notification.VISIBILITY_SECRET, notification.visibility)
        assertEquals(Notifier.CHANNEL_MESSAGES, notification.channelId)
    }
}
