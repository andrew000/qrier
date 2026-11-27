package io.github.qrier_dev.qrier.node

import io.github.qrier_dev.qrier.bridge.Bridge
import io.github.qrier_dev.qrier.ffi.LocalAddress
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Системні дії воріт мережі: у застосунку — Android ([AndroidNetworkSystem]), у тестах — фальшиві. */
interface NetworkSystem {
    /**
     * Прив'язує процес до мережі Wi-Fi (`null` — відв'язує): сокети йдуть у Wi-Fi, навіть коли мережею за
     * замовчуванням є мобільна. `false` — система відмовила.
     */
    fun bind(network: Any?): Boolean

    /** MulticastLock: без нього фільтр Wi-Fi може відкидати mDNS. `false` — не вдалося. */
    fun acquireMulticast(): Boolean

    fun releaseMulticast()
}

/**
 * Стан мережі для інтерфейсу.
 *
 * @property running фонова служба працює (профіль відкрито).
 * @property wifi є мережа Wi-Fi.
 * @property permitted дозвіл «Локальна мережа» є (до Android 17 — завжди).
 * @property open ворота відчинено: LAN-транспорт працює.
 * @property openedAt коли відчинено, `SystemClock.elapsedRealtime()`: підказка «не чує власного анонсу» — через 20 с.
 */
data class NetState(
    val running: Boolean = false,
    val wifi: Boolean = false,
    val permitted: Boolean = true,
    val open: Boolean = false,
    val openedAt: Long? = null,
)

/**
 * Ворота мережі (ADR-0097): LAN-транспорт у Rust працює, лише коли служба працює, є Wi-Fi і дозвіл. Тоді процес
 * прив'язано до Wi-Fi, MulticastLock узято, а місток знає, що мережа є (`setNetwork(true)`). Нова мережа Wi-Fi —
 * транспорт будується заново; Wi-Fi зник або дозвіл відкликано — транспорт зупиняється, профіль працює як «блокнот».
 *
 * Адреси інтерфейсу Wi-Fi з префіксами (`LinkProperties`) ворота передають у місток на кожну зміну, доки відчинені:
 * за ними Rust вирішує, хто «у своїй підмережі» (ADR-0088, ревізія 2). Зачинено — порожній перелік. Нову мережу ворота
 * відчиняють лише після її першого `LinkProperties` (знахідка №26, ADR-0106): транспорт стартує з уже відомими
 * підмережами, і перший анонс mDNS іде з адресою, а не до неї. Android кличе `onLinkPropertiesChanged` після
 * `onAvailable` завжди (API 26+), тож затримка — мілісекунди.
 *
 * Події мережі приходять із потоку `ConnectivityManager`, дії інтерфейсу — з головного: методи синхронізовано.
 */
class NetworkGate(private val system: NetworkSystem, private val bridge: Bridge, private val clock: () -> Long) {
    private val mutable = MutableStateFlow(NetState())
    val state: StateFlow<NetState> = mutable.asStateFlow()

    private var running = false
    private var network: Any? = null
    private var permitted = true

    /** Мережа, для якої ворота відчинено; `null` — зачинено. */
    private var openFor: Any? = null
    private var openedAt: Long? = null
    private var held = false

    /** Адреси з префіксами поточної мережі Wi-Fi; нова мережа — порожньо, доки не прийдуть її `LinkProperties`. */
    private var addresses: List<LocalAddress> = emptyList()

    /** Чи прийшли вже `LinkProperties` поточної мережі: до того ворота не відчиняються. */
    private var linked = false

    @Synchronized
    fun start(permitted: Boolean) {
        running = true
        this.permitted = permitted
        // Відмова від самого початку теж у журналі: інакше з журналу не видно, чому ворота зачинені.
        if (!permitted) bridge.note(PlatformEvent.LOCAL_NETWORK_DENIED)
        apply()
    }

    @Synchronized
    fun stop() {
        running = false
        apply()
    }

    @Synchronized
    fun available(network: Any) {
        if (network == this.network) return
        this.network = network
        addresses = emptyList()
        linked = false
        bridge.note(PlatformEvent.WIFI_AVAILABLE)
        apply()
    }

    /** Нові `LinkProperties` мережі Wi-Fi: адреси з префіксами. Чужу мережу ігнорує. */
    @Synchronized
    fun linkProperties(network: Any, addresses: List<LocalAddress>) {
        if (network != this.network) return
        if (!linked) {
            linked = true
            this.addresses = addresses
            apply()
            return
        }
        if (addresses == this.addresses) return
        this.addresses = addresses
        if (openFor != null) bridge.setLocalNetworks(addresses)
    }

    @Synchronized
    fun lost(network: Any) {
        if (network != this.network) return
        this.network = null
        addresses = emptyList()
        linked = false
        bridge.note(PlatformEvent.WIFI_LOST)
        apply()
    }

    @Synchronized
    fun permission(granted: Boolean) {
        if (granted == permitted) return
        permitted = granted
        bridge.note(if (granted) PlatformEvent.LOCAL_NETWORK_GRANTED else PlatformEvent.LOCAL_NETWORK_DENIED)
        apply()
    }

    private fun apply() {
        val target = network.takeIf { running && permitted && linked }
        if (target != openFor) {
            if (openFor != null) close()
            if (target != null) open(target)
        }
        mutable.value = NetState(
            running = running,
            wifi = network != null,
            permitted = permitted,
            open = openFor != null,
            openedAt = openedAt,
        )
    }

    private fun open(target: Any) {
        bridge.note(if (system.bind(target)) PlatformEvent.PROCESS_BOUND else PlatformEvent.PROCESS_BIND_FAILED)
        held = system.acquireMulticast()
        bridge.note(if (held) PlatformEvent.MULTICAST_HELD else PlatformEvent.MULTICAST_FAILED)
        openFor = target
        openedAt = clock()
        bridge.setLocalNetworks(addresses)
        bridge.setNetwork(true)
    }

    private fun close() {
        bridge.setNetwork(false)
        bridge.setLocalNetworks(emptyList())
        if (held) system.releaseMulticast()
        held = false
        system.bind(null)
        openFor = null
        openedAt = null
    }
}
