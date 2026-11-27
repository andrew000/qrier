package io.github.qrier_dev.qrier

import io.github.qrier_dev.qrier.ffi.LocalAddress
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import io.github.qrier_dev.qrier.node.NetworkGate
import io.github.qrier_dev.qrier.node.NetworkSystem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Ворота мережі (ADR-0097): коли LAN-транспорт працює, прив'язка процесу, MulticastLock і журнал. */
class NetworkGateTest {
    private class System : NetworkSystem {
        val calls = mutableListOf<String>()
        var multicastWorks = true
        var bindWorks = true
        override fun bind(network: Any?): Boolean {
            calls += "bind ${network ?: "-"}"
            return bindWorks
        }
        override fun acquireMulticast(): Boolean {
            calls += "lock"
            return multicastWorks
        }
        override fun releaseMulticast() {
            calls += "unlock"
        }
    }

    private val system = System()
    private val bridge = FakeBridge()
    private var clock = 1_000L
    private val gate = NetworkGate(system, bridge) { clock }

    /** Мережа Wi-Fi разом із першими `LinkProperties`: так її бачать ворота після ADR-0106. */
    private fun connect(network: String) {
        gate.available(network)
        gate.linkProperties(network, emptyList())
    }

    /**
     * Підмережі (ADR-0088, ревізія 2): адреси `LinkProperties` поточної мережі йдуть у місток до відчинення й на
     * кожну зміну; чужа мережа й повтор — нічого; зачинено — порожній перелік; нова мережа починає з порожнього.
     */
    @Test
    fun `link addresses reach the bridge only for the open network`() {
        val cgnat = listOf(LocalAddress("100.64.1.202", 24u), LocalAddress("fe80::1%wlan0", 64u))
        gate.start(permitted = true)
        gate.available("wifi-1")
        gate.linkProperties("wifi-1", cgnat)
        assertEquals(listOf(cgnat), bridge.localNetworks)
        val changed = listOf(LocalAddress("100.64.1.203", 24u))
        gate.linkProperties("wifi-1", changed)
        assertEquals(changed, bridge.localNetworks.last())
        gate.linkProperties("wifi-1", changed)
        gate.linkProperties("wifi-2", listOf(LocalAddress("10.0.0.5", 24u)))
        assertEquals(2, bridge.localNetworks.size)
        val hotspot = listOf(LocalAddress("192.168.43.20", 24u))
        gate.available("wifi-2")
        assertEquals("стара мережа закрилась — порожньо", emptyList<LocalAddress>(), bridge.localNetworks.last())
        gate.linkProperties("wifi-2", hotspot)
        assertEquals(hotspot, bridge.localNetworks.last())
        gate.lost("wifi-2")
        assertEquals(emptyList<LocalAddress>(), bridge.localNetworks.last())
        assertFalse(gate.state.value.open)
    }

    /**
     * Знахідка №26 (ADR-0106): нова мережа відчиняє ворота лише з першими `LinkProperties`, тож транспорт стартує з
     * уже відомими підмережами, а не з нулем. До них — Wi-Fi є, але зачинено.
     */
    @Test
    fun `a new network opens only with its first link properties`() {
        val home = listOf(LocalAddress("192.168.1.20", 24u))
        gate.start(permitted = true)
        gate.available("wifi-1")
        assertTrue(gate.state.value.wifi)
        assertFalse(gate.state.value.open)
        assertTrue(bridge.network.isEmpty())
        assertTrue(bridge.localNetworks.isEmpty())
        gate.linkProperties("wifi-2", home)
        assertFalse("чужа мережа не відчиняє", gate.state.value.open)
        gate.linkProperties("wifi-1", home)
        assertTrue(gate.state.value.open)
        assertEquals(listOf(home), bridge.localNetworks)
        assertEquals(listOf(true), bridge.network)
        // Перші `LinkProperties` і без адрес відчиняють: link-local лишається.
        gate.available("wifi-2")
        gate.linkProperties("wifi-2", emptyList())
        assertEquals(listOf(true, false, true), bridge.network)
    }

    @Test
    fun `nothing opens without the service, Wi-Fi and the permission all at once`() {
        connect("wifi-1")
        assertTrue(bridge.network.isEmpty())
        gate.start(permitted = false)
        assertTrue(bridge.network.isEmpty())
        assertFalse(gate.state.value.open)
        assertTrue(gate.state.value.wifi)
        assertFalse(gate.state.value.permitted)
        gate.permission(true)
        assertEquals(listOf(true), bridge.network)
        assertEquals(listOf("bind wifi-1", "lock"), system.calls)
        assertTrue(gate.state.value.open)
        assertEquals(1_000L, gate.state.value.openedAt)
    }

    @Test
    fun `losing Wi-Fi closes, a new network reopens, the same network does nothing`() {
        gate.start(permitted = true)
        assertFalse(gate.state.value.open)
        connect("wifi-1")
        clock = 5_000L
        gate.available("wifi-1")
        assertEquals(listOf(true), bridge.network)
        assertEquals(1_000L, gate.state.value.openedAt)
        connect("wifi-2")
        assertEquals(listOf(true, false, true), bridge.network)
        assertEquals(5_000L, gate.state.value.openedAt)
        gate.lost("wifi-1")
        assertTrue(gate.state.value.open)
        gate.lost("wifi-2")
        assertEquals(listOf(true, false, true, false), bridge.network)
        assertFalse(gate.state.value.open)
        assertFalse(gate.state.value.wifi)
        assertNull(gate.state.value.openedAt)
        assertEquals(
            listOf("bind wifi-1", "lock", "unlock", "bind -", "bind wifi-2", "lock", "unlock", "bind -"),
            system.calls,
        )
    }

    @Test
    fun `stopping the service closes and a revoked permission closes`() {
        gate.start(permitted = true)
        connect("wifi-1")
        gate.permission(false)
        assertEquals(listOf(true, false), bridge.network)
        gate.permission(true)
        gate.stop()
        assertEquals(listOf(true, false, true, false), bridge.network)
        assertFalse(gate.state.value.running)
        // Wi-Fi пам'ятається: наступний старт служби відчиняє одразу.
        gate.start(permitted = true)
        assertEquals(listOf(true, false, true, false, true), bridge.network)
    }

    @Test
    fun `a failed multicast lock is logged and released nothing`() {
        system.multicastWorks = false
        gate.start(permitted = true)
        connect("wifi-1")
        gate.stop()
        assertEquals(listOf("bind wifi-1", "lock", "bind -"), system.calls)
        assertEquals(
            listOf(PlatformEvent.WIFI_AVAILABLE, PlatformEvent.PROCESS_BOUND, PlatformEvent.MULTICAST_FAILED),
            bridge.notes,
        )
    }

    @Test
    fun `the journal gets kinds only`() {
        gate.start(permitted = false)
        connect("wifi-1")
        gate.permission(true)
        gate.lost("wifi-1")
        assertEquals(
            listOf(
                PlatformEvent.LOCAL_NETWORK_DENIED, PlatformEvent.WIFI_AVAILABLE, PlatformEvent.LOCAL_NETWORK_GRANTED,
                PlatformEvent.PROCESS_BOUND, PlatformEvent.MULTICAST_HELD, PlatformEvent.WIFI_LOST,
            ),
            bridge.notes,
        )
    }

    @Test
    fun `a refused process binding is logged and the gate still opens`() {
        system.bindWorks = false
        gate.start(permitted = true)
        connect("wifi-1")
        assertTrue(gate.state.value.open)
        assertEquals(listOf(PlatformEvent.WIFI_AVAILABLE, PlatformEvent.PROCESS_BIND_FAILED, PlatformEvent.MULTICAST_HELD), bridge.notes)
    }
}
