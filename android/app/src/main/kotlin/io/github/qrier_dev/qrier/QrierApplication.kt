package io.github.qrier_dev.qrier

import android.Manifest
import android.app.Activity
import android.app.Application
import android.app.NotificationManager
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.core.app.NotificationManagerCompat
import io.github.qrier_dev.qrier.bridge.Bridge
import io.github.qrier_dev.qrier.bridge.NodeBridge
import io.github.qrier_dev.qrier.bridge.persistentJournal
import io.github.qrier_dev.qrier.ffi.EventSink
import io.github.qrier_dev.qrier.ffi.NodeConfig
import io.github.qrier_dev.qrier.ffi.NodeEvent
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import io.github.qrier_dev.qrier.ffi.QrierNode
import io.github.qrier_dev.qrier.node.AndroidNetworkSystem
import io.github.qrier_dev.qrier.node.MeetingWakeLock
import io.github.qrier_dev.qrier.node.NetworkGate
import io.github.qrier_dev.qrier.node.NodeHost
import io.github.qrier_dev.qrier.node.NodeService
import io.github.qrier_dev.qrier.node.Notifier
import io.github.qrier_dev.qrier.vault.KeystoreVault
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.launch

/**
 * Один вузол на процес (ADR-0090). Каталог даних — `noBackupFilesDir`, абсолютний шлях береться щоразу на
 * старті й ніде не зберігається (на adopted storage він змінюється; docs/plan-android-app.md, п. 5).
 *
 * Тут же — те, що живе довше за активність (ADR-0097): ворота мережі для фонової служби, блокування з
 * дії сповіщення, сповіщення «Нове повідомлення», поки застосунок не на екрані, і wake lock на час зустрічі.
 */
class QrierApplication : Application(), NodeHost {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val eventFlow = MutableSharedFlow<NodeEvent>(extraBufferCapacity = 64, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    private val lockFlow = MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /** Скільки активностей на екрані: 0 — застосунок згорнуто, і про нове повідомлення сповіщає система. */
    private var resumed = 0

    /** Події ядра: без текстів і `node_id` (місток). */
    val events: SharedFlow<NodeEvent> get() = eventFlow

    /** Запити блокування з дії сповіщення: їх виконує модель активності, якщо вона жива. */
    val lockRequests: SharedFlow<Unit> get() = lockFlow

    val bridge: Bridge by lazy {
        val node = QrierNode(
            NodeConfig(noBackupFilesDir.absolutePath),
            KeystoreVault(this),
            object : EventSink {
                override fun onEvent(event: NodeEvent) {
                    eventFlow.tryEmit(event)
                }
            },
        )
        NodeBridge(node, persistentJournal(node))
    }

    override val network: NetworkGate by lazy { NetworkGate(AndroidNetworkSystem(this), bridge) { SystemClock.elapsedRealtime() } }

    private val wake by lazy { MeetingWakeLock(this) }

    override fun onCreate() {
        super.onCreate()
        registerActivityLifecycleCallbacks(object : ActivityLifecycleCallbacks {
            override fun onActivityResumed(activity: Activity) {
                resumed += 1
                getSystemService(NotificationManager::class.java)?.cancel(Notifier.MESSAGE_ID)
            }
            override fun onActivityPaused(activity: Activity) {
                resumed -= 1
            }
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        })
        scope.launch { eventFlow.collect { onNodeEvent(it) } }
    }

    private fun onNodeEvent(event: NodeEvent) {
        when (event) {
            is NodeEvent.MessageReceived -> if (resumed == 0 && NotificationManagerCompat.from(this).areNotificationsEnabled()) {
                Notifier.channels(this)
                runCatching { NotificationManagerCompat.from(this).notify(Notifier.MESSAGE_ID, Notifier.message(this)) }
            }
            is NodeEvent.SpentCardTried -> if (resumed == 0 && NotificationManagerCompat.from(this).areNotificationsEnabled()) {
                Notifier.channels(this)
                runCatching { NotificationManagerCompat.from(this).notify(Notifier.SPENT_CARD_ID, Notifier.spentCard(this)) }
            }
            is NodeEvent.NearbyChanged -> if (network.state.value.running) wake.hold()
            is NodeEvent.Stopped -> {
                wake.release()
                NodeService.stop(this)
            }
            else -> Unit
        }
    }

    override fun localNetworkPermitted(): Boolean =
        Build.VERSION.SDK_INT < LOCAL_NETWORK_SDK || checkSelfPermission(LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED

    override fun requestLock() {
        if (lockFlow.subscriptionCount.value > 0) {
            lockFlow.tryEmit(Unit)
            return
        }
        // Активності немає (застосунок закрито з переліку нещодавніх): блокує сам місток.
        scope.launch {
            runCatching { bridge.lock() }
            wake.release()
            NodeService.stop(this@QrierApplication)
        }
    }

    override fun note(event: PlatformEvent) {
        runCatching { bridge.note(event) }
    }

    override fun discovery(): Boolean? = runCatching { bridge.discovery() }.getOrNull()

    companion object {
        /** Android 17: дозвіл на локальну мережу для target 37 (план етапу 2, п. 0.2). */
        const val LOCAL_NETWORK_SDK = 37
        const val LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"
        val NOTIFICATIONS: String? = if (Build.VERSION.SDK_INT >= 33) Manifest.permission.POST_NOTIFICATIONS else null
    }
}
