package io.github.qrier_dev.qrier

import android.app.Application
import io.github.qrier_dev.qrier.bridge.Bridge
import io.github.qrier_dev.qrier.bridge.NodeBridge
import io.github.qrier_dev.qrier.bridge.persistentJournal
import io.github.qrier_dev.qrier.ffi.EventSink
import io.github.qrier_dev.qrier.ffi.NodeConfig
import io.github.qrier_dev.qrier.ffi.NodeEvent
import io.github.qrier_dev.qrier.ffi.QrierNode
import io.github.qrier_dev.qrier.vault.KeystoreVault
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow

/**
 * Один вузол на процес (ADR-0090). Каталог даних — `noBackupFilesDir`, абсолютний шлях береться щоразу на
 * старті й ніде не зберігається (на adopted storage він змінюється; docs/plan-android-app.md, п. 5).
 */
class QrierApplication : Application() {
    private val eventFlow = MutableSharedFlow<NodeEvent>(extraBufferCapacity = 64, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /** Події ядра: без текстів і `node_id` (місток). */
    val events: SharedFlow<NodeEvent> get() = eventFlow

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
}
