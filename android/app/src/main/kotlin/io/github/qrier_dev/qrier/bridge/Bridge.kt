package io.github.qrier_dev.qrier.bridge

import io.github.qrier_dev.qrier.ffi.BenchProgress
import io.github.qrier_dev.qrier.ffi.CardPreview
import io.github.qrier_dev.qrier.ffi.Contact
import io.github.qrier_dev.qrier.ffi.CreateProgress
import io.github.qrier_dev.qrier.ffi.DiagnosticEntry
import io.github.qrier_dev.qrier.ffi.FingerprintBench
import io.github.qrier_dev.qrier.ffi.HistoryEntry
import io.github.qrier_dev.qrier.ffi.LocalAddress
import io.github.qrier_dev.qrier.ffi.Nearby
import io.github.qrier_dev.qrier.ffi.NodeState
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ffi.QrierNode
import io.github.qrier_dev.qrier.ffi.Request
import io.github.qrier_dev.qrier.ffi.Sent
import io.github.qrier_dev.qrier.ffi.Status

/**
 * Те, що інтерфейс бачить від містка `qrier-ffi` (ADR-0090). Окремий інтерфейс — щоб тести логіки екранів і
 * знімки екранів ішли над фальшивим містком, без нативної бібліотеки.
 *
 * PIN — лише [ByteArray] з панелі цифр: `String` для PIN не створюється (docs/plan-android-app.md, п. 3).
 */
interface Bridge {
    suspend fun state(): NodeState
    suspend fun create(pin: ByteArray, size: ProfileSizeChoice, progress: (ULong, ULong) -> Unit)
    suspend fun unlock(pin: ByteArray)
    suspend fun lock()
    suspend fun nuke()
    /** Замінити другий профіль чи записати PIN стирання з відкритого профілю (ADR-0098). */
    suspend fun setPin(kind: PinKind, current: ByteArray, new: ByteArray)
    suspend fun exportCard(days: UInt): ByteArray
    suspend fun inspectCard(bytes: ByteArray): CardPreview
    suspend fun addContact(token: ULong, mutual: Boolean, label: String): String
    suspend fun contacts(): List<Contact>
    suspend fun setLabel(node: String, label: String)
    suspend fun verify(node: String)
    suspend fun myFingerprint(): List<String>
    suspend fun conversation(node: String): List<HistoryEntry>
    suspend fun requests(): List<Request>
    suspend fun requestConversation(node: String): List<HistoryEntry>
    /** Відбиток відкритого запиту: зі сховища або порахований зараз (ADR-0075); порожній — відкрили інший. */
    suspend fun requestFingerprint(node: String): List<String>
    suspend fun acceptRequest(node: String)
    suspend fun declineRequest(node: String)
    /** Видаляє контакт (ADR-0105): картку, сесії, історію, позначки, мітку й відбиток. */
    suspend fun deleteContact(node: String)
    suspend fun send(node: String, text: String): Sent
    suspend fun setPresence(passive: Boolean)
    suspend fun status(): Status
    fun diagnostics(): List<DiagnosticEntry>

    /** «Діагностика → Виміряти відбиток»: Argon2id з таблицею параметрів, без профілю. */
    suspend fun benchFingerprint(progress: (UInt, UInt) -> Unit): FingerprintBench

    /** «Вузли поруч»: знімок без очікування. */
    fun nearby(): Nearby

    /** Чи чув транспорт хоч один анонс; `null` — профіль не відкривали. */
    fun discovery(): Boolean?

    /** Ворота Wi-Fi-транспорту (ADR-0097): є Wi-Fi і дозвіл — `true`. */
    fun setNetwork(ready: Boolean)

    /** Адреси інтерфейсу Wi-Fi з префіксами для правила «лише своя підмережа» (ADR-0088, ревізія 2). */
    fun setLocalNetworks(addresses: List<LocalAddress>)

    /** Подія платформи в журнал діагностики. */
    fun note(event: PlatformEvent)

    /** Вимикач журналу між запусками: лише debug-збірка (`null` у release, де коду немає). */
    val persistentJournal: PersistentJournal?
}

/** Журнал діагностики між запусками (лише debug-збірка; відповідь власника 7 до плану `ffi`). */
interface PersistentJournal {
    fun enabled(): Boolean
    fun setEnabled(enabled: Boolean)
}

/** Справжній місток. */
class NodeBridge(private val node: QrierNode, override val persistentJournal: PersistentJournal?) : Bridge {
    override suspend fun state(): NodeState = node.state()

    override suspend fun create(pin: ByteArray, size: ProfileSizeChoice, progress: (ULong, ULong) -> Unit) =
        node.create(
            pin,
            size,
            object : CreateProgress {
                override fun onProgress(done: ULong, total: ULong) = progress(done, total)
            },
        )

    override suspend fun unlock(pin: ByteArray) = node.unlock(pin)
    override suspend fun lock() = node.lock()
    override suspend fun nuke() = node.nuke()
    override suspend fun setPin(kind: PinKind, current: ByteArray, new: ByteArray) = node.setPin(kind, current, new)
    override suspend fun exportCard(days: UInt): ByteArray = node.exportCard(days)
    override suspend fun inspectCard(bytes: ByteArray): CardPreview = node.inspectCard(bytes)

    override suspend fun addContact(token: ULong, mutual: Boolean, label: String): String =
        node.addContact(token, mutual, label)

    override suspend fun contacts(): List<Contact> = node.contacts()
    override suspend fun setLabel(node: String, label: String) = this.node.setLabel(node, label)
    override suspend fun verify(node: String) = this.node.verify(node)
    override suspend fun myFingerprint(): List<String> = node.myFingerprint()
    override suspend fun conversation(node: String): List<HistoryEntry> = this.node.conversation(node)
    override suspend fun requests(): List<Request> = node.requests()
    override suspend fun requestConversation(node: String): List<HistoryEntry> = this.node.requestConversation(node)
    override suspend fun requestFingerprint(node: String): List<String> = this.node.requestFingerprint(node)
    override suspend fun acceptRequest(node: String) = this.node.acceptRequest(node)
    override suspend fun declineRequest(node: String) = this.node.declineRequest(node)
    override suspend fun deleteContact(node: String) = this.node.deleteContact(node)
    override suspend fun send(node: String, text: String): Sent = this.node.send(node, text)
    override suspend fun setPresence(passive: Boolean) = node.setPresence(passive)
    override suspend fun status(): Status = node.status()
    override fun diagnostics(): List<DiagnosticEntry> = node.diagnostics()

    override suspend fun benchFingerprint(progress: (UInt, UInt) -> Unit): FingerprintBench =
        node.benchFingerprint(
            object : BenchProgress {
                override fun onProgress(done: UInt, total: UInt) = progress(done, total)
            },
        )
    override fun nearby(): Nearby = node.nearby()
    override fun discovery(): Boolean? = node.discovery()
    override fun setNetwork(ready: Boolean) = node.setNetwork(ready)
    override fun setLocalNetworks(addresses: List<LocalAddress>) = node.setLocalNetworks(addresses)
    override fun note(event: PlatformEvent) = node.notePlatform(event)
}
