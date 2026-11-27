package io.github.qrier_dev.qrier.node

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.github.qrier_dev.qrier.MainActivity
import io.github.qrier_dev.qrier.R
import io.github.qrier_dev.qrier.ffi.LocalAddress
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/**
 * Те, що служба бере в застосунку: ворота мережі, блокування й журнал. Окремий інтерфейс — щоб тести служби
 * (Robolectric) не вантажили нативну бібліотеку.
 */
interface NodeHost {
    val network: NetworkGate

    /** Чи є дозвіл «Локальна мережа» (до Android 17 — завжди). */
    fun localNetworkPermitted(): Boolean

    /** Заблокувати профіль (дія «Заблокувати» у сповіщенні). */
    fun requestLock()

    fun note(event: PlatformEvent)

    /** Чи чув транспорт хоч один анонс (`null` — профіль не відкрито). */
    fun discovery(): Boolean?
}

/**
 * Фонова служба вузла (`connectedDevice`, план етапу 2, п. 3): працює, поки профіль відкрито, і тримає процес,
 * коли застосунок згорнуто чи екран вимкнено. Сповіщення служби — без тексту й без імен, з дією «Заблокувати».
 * Автозапуску немає: після смерті процесу профіль однаково треба відкрити PIN (план, п. 0.3).
 *
 * Служба стежить за Wi-Fi (`NetworkCallback`) і відчиняє [NetworkGate]; на зупинці — зачиняє.
 */
class NodeService : Service() {
    private val host: NodeHost get() = application as NodeHost
    private var watching: ConnectivityManager.NetworkCallback? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var failed = false

    override fun onCreate() {
        super.onCreate()
        Notifier.channels(this)
        // Система може відмовити (Android 14+: передумови типу служби, обмеження фону). Тоді — запис у журнал і
        // зупинка служби, а не падіння процесу з відкритим профілем і стеком у logcat.
        val started = runCatching {
            ServiceCompat.startForeground(this, Notifier.SERVICE_ID, Notifier.service(this), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        }
        if (started.isFailure) {
            host.note(PlatformEvent.SERVICE_START_FAILED)
            failed = true
            stopSelf()
            return
        }
        host.note(PlatformEvent.SERVICE_STARTED)
        host.network.start(host.localNetworkPermitted())
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = host.network.available(network)
            override fun onLost(network: Network) = host.network.lost(network)

            // Підмережі для правила «лише своя підмережа» (ADR-0088, ревізія 2): адреси інтерфейсу Wi-Fi з
            // префіксами. Приходить одразу після `onAvailable` і на кожну зміну адрес.
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) =
                host.network.linkProperties(network, addressesOf(properties))
        }
        // Будь-яка мережа Wi-Fi, зокрема без виходу в інтернет: інтернет Qrier не потрібен.
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        runCatching { getSystemService(ConnectivityManager::class.java).registerNetworkCallback(request, callback) }
            .onSuccess { watching = callback }
        // Чи чує транспорт власний анонс після кожного відчинення воріт — у журнал: на телефоні без adb це
        // єдиний спосіб відрізнити заблокований multicast від порожньої мережі.
        scope.launch {
            host.network.state.map { it.openedAt }.distinctUntilChanged().collectLatest { opened ->
                if (opened == null) return@collectLatest
                repeat(HEARD_CHECKS) {
                    delay(HEARD_STEP_MS)
                    if (host.discovery() == true) {
                        host.note(PlatformEvent.OWN_ANNOUNCE_HEARD)
                        return@collectLatest
                    }
                }
                host.note(PlatformEvent.OWN_ANNOUNCE_NOT_HEARD)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_LOCK) host.requestLock()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        if (failed) {
            super.onDestroy()
            return
        }
        watching?.let { callback -> runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback) } }
        watching = null
        host.network.stop()
        host.note(PlatformEvent.SERVICE_STOPPED)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_LOCK = "io.github.qrier_dev.qrier.LOCK"

        /** Адреси `LinkProperties` з префіксами; IPv6 link-local несе суфікс `%інтерфейс`, Rust його відкидає. */
        fun addressesOf(properties: LinkProperties): List<LocalAddress> =
            properties.linkAddresses.mapNotNull { link ->
                link.address.hostAddress?.let { LocalAddress(it, link.prefixLength.toUByte()) }
            }

        /** Власний анонс чекається 20 с (як підказка на десктопі, ADR-0084): 10 перевірок по 2 с. */
        private const val HEARD_CHECKS = 10
        private const val HEARD_STEP_MS = 2_000L

        /** Стартує службу; `false` — система не дала (застосунок не на передньому плані). */
        fun start(context: Context): Boolean = runCatching {
            ContextCompat.startForegroundService(context, Intent(context, NodeService::class.java))
        }.isSuccess

        fun stop(context: Context) {
            context.stopService(Intent(context, NodeService::class.java))
        }
    }
}

/** Системні дії воріт мережі на Android. */
class AndroidNetworkSystem(context: Context) : NetworkSystem {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val multicast = context.applicationContext.getSystemService(WifiManager::class.java)
        .createMulticastLock("qrier")
        .apply { setReferenceCounted(false) }

    override fun bind(network: Any?): Boolean =
        runCatching { connectivity.bindProcessToNetwork(network as Network?) }.getOrDefault(false)

    override fun acquireMulticast(): Boolean = runCatching { multicast.acquire() }.isSuccess

    override fun releaseMulticast() {
        runCatching { if (multicast.isHeld) multicast.release() }
    }
}

/**
 * Сповіщення (план етапу 2, п. 5): служби — без тексту й без імен, з дією «Заблокувати»; нового повідомлення —
 * одне й те саме слово, без імені й тексту. На екрані блокування телефона не показуються.
 */
object Notifier {
    const val SERVICE_ID = 1
    const val MESSAGE_ID = 2
    const val SPENT_CARD_ID = 3
    const val CHANNEL_SERVICE = "node"
    const val CHANNEL_MESSAGES = "messages"

    fun channels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_SERVICE, context.getString(R.string.channel_service), NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_MESSAGES, context.getString(R.string.channel_messages), NotificationManager.IMPORTANCE_DEFAULT).apply {
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            },
        )
    }

    private fun openApp(context: Context): PendingIntent = PendingIntent.getActivity(
        context, 0,
        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    fun service(context: Context): Notification {
        val lock = PendingIntent.getService(
            context, 1,
            Intent(context, NodeService::class.java).setAction(NodeService.ACTION_LOCK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(context, CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_stat_qrier)
            .setOngoing(true)
            .setSilent(true)
            .setShowWhen(false)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(openApp(context))
            .addAction(0, context.getString(R.string.lock), lock)
            .build()
    }

    /** Хтось написав за вже використаною карткою (ADR-0102, ревізія 2): без імені й вмісту, бо їх ніхто не знає. */
    fun spentCard(context: Context): Notification = NotificationCompat.Builder(context, CHANNEL_MESSAGES)
        .setSmallIcon(R.drawable.ic_stat_qrier)
        .setContentTitle(context.getString(R.string.notification_spent_card))
        .setVisibility(NotificationCompat.VISIBILITY_SECRET)
        .setAutoCancel(true)
        .setContentIntent(openApp(context))
        .build()

    fun message(context: Context): Notification = NotificationCompat.Builder(context, CHANNEL_MESSAGES)
        .setSmallIcon(R.drawable.ic_stat_qrier)
        .setContentTitle(context.getString(R.string.notification_message))
        .setVisibility(NotificationCompat.VISIBILITY_SECRET)
        .setAutoCancel(true)
        .setContentIntent(openApp(context))
        .build()
}

/** Частковий wake lock на час зустрічі з вимкненим екраном: лише з подіями «вузли поруч», з тайм-аутом. */
class MeetingWakeLock(context: Context) {
    private val lock = context.getSystemService(PowerManager::class.java)
        .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "qrier:meeting")
        .apply { setReferenceCounted(false) }

    fun hold() {
        runCatching { lock.acquire(HOLD_MS) }
    }

    fun release() {
        runCatching { if (lock.isHeld) lock.release() }
    }

    private companion object {
        const val HOLD_MS = 60_000L
    }
}
