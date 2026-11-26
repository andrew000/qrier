package io.github.qrier_dev.qrier

import io.github.qrier_dev.qrier.bridge.Bridge
import io.github.qrier_dev.qrier.bridge.PersistentJournal
import io.github.qrier_dev.qrier.ffi.BenchRow
import io.github.qrier_dev.qrier.ffi.CardPreview
import io.github.qrier_dev.qrier.ffi.Contact
import io.github.qrier_dev.qrier.ffi.DiagnosticEntry
import io.github.qrier_dev.qrier.ffi.DiagnosticKind
import io.github.qrier_dev.qrier.ffi.FailureReason
import io.github.qrier_dev.qrier.ffi.FingerprintBench
import io.github.qrier_dev.qrier.ffi.HistoryEntry
import io.github.qrier_dev.qrier.ffi.LocalAddress
import io.github.qrier_dev.qrier.ffi.Meeting
import io.github.qrier_dev.qrier.ffi.Nearby
import io.github.qrier_dev.qrier.ffi.Peer
import io.github.qrier_dev.qrier.ffi.NodeState
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ffi.QrierException
import io.github.qrier_dev.qrier.ffi.Request
import io.github.qrier_dev.qrier.ffi.Sent
import io.github.qrier_dev.qrier.ffi.SentStatus
import io.github.qrier_dev.qrier.ffi.Status
import io.github.qrier_dev.qrier.ffi.VaultInfo
import io.github.qrier_dev.qrier.ffi.VaultLevel

/** Фальшивий місток для тестів логіки й знімків: прикладові дані, PIN `135792468`. */
class FakeBridge(var phase: Phase = Phase.NO_PROFILE, var level: VaultLevel = VaultLevel.STRONG_BOX) : Bridge {
    /** Що бачив місток: PIN-масиви, як їх передали (затерті після виклику — перевіряє тест). */
    val seenPins = mutableListOf<ByteArray>()
    var locks = 0

    /** Скільки разів викликано кожну дію, що змінює профіль: тести «наздогінних» натискань. */
    val calls = mutableMapOf<String, Int>()

    /** Якщо задано, дія чекає на нього: так тест тримає операцію «в дорозі». */
    var gate: kotlinx.coroutines.CompletableDeferred<Unit>? = null

    private suspend fun call(name: String) {
        calls[name] = (calls[name] ?: 0) + 1
        gate?.await()
    }

    override val persistentJournal: PersistentJournal? = null

    /** Що Kotlin сказав воротам мережі й журналу (ADR-0097). */
    val network = mutableListOf<Boolean>()
    val notes = mutableListOf<PlatformEvent>()
    var heard: Boolean? = true

    override fun nearby() = NEARBY
    override fun discovery() = heard
    override fun setNetwork(ready: Boolean) {
        network += ready
    }
    /** Що ворота передали як підмережі (ADR-0088, ревізія 2). */
    val localNetworks = mutableListOf<List<LocalAddress>>()
    override fun setLocalNetworks(addresses: List<LocalAddress>) {
        localNetworks += addresses
    }
    override fun note(event: PlatformEvent) {
        notes += event
    }

    override suspend fun state() = NodeState(phase, VaultInfo(level, null), 6u, 10_240u, 64u)

    override suspend fun create(pin: ByteArray, size: ProfileSizeChoice, progress: (ULong, ULong) -> Unit) {
        seenPins += pin
        call("create")
        progress(1uL, 2uL)
        phase = Phase.UNLOCKED
    }

    override suspend fun unlock(pin: ByteArray) {
        seenPins += pin
        call("unlock")
        if (!pin.contentEquals(PIN)) throw QrierException.WrongPin()
        phase = Phase.UNLOCKED
    }

    override suspend fun lock() {
        call("lock")
        locks += 1
        // Як сесія ядра: заблокувати можна лише відкритий профіль.
        if (phase != Phase.UNLOCKED) throw QrierException.State()
        phase = Phase.LOCKED
    }

    override suspend fun nuke() {
        call("nuke")
        phase = Phase.NO_PROFILE
    }

    override suspend fun setPin(kind: PinKind, current: ByteArray, new: ByteArray) {
        seenPins += current
        seenPins += new
        lastPinKind = kind
        call("setPin")
    }

    /** Вид останньої дії з PIN. */
    var lastPinKind: PinKind? = null

    override suspend fun exportCard(days: UInt) = ByteArray(16) { 1 }
    override suspend fun inspectCard(bytes: ByteArray) = PREVIEW
    override suspend fun addContact(token: ULong, mutual: Boolean, label: String): String {
        call("addContact")
        return ALICE.nodeId
    }
    override suspend fun contacts() = if (phase == Phase.UNLOCKED) listOf(ALICE, BOB) else emptyList()
    override suspend fun setLabel(node: String, label: String) = call("setLabel")
    override suspend fun verify(node: String) = call("verify")
    override suspend fun myFingerprint() = WORDS
    override suspend fun conversation(node: String) = HISTORY
    /** Запит ще не відкривали: його відбитка немає, доки модель не попросить [requestFingerprint] (ADR-0075). */
    var unopened = false

    override suspend fun requests() = when {
        phase != Phase.UNLOCKED -> emptyList()
        unopened -> listOf(STRANGER.copy(fingerprint = emptyList()))
        else -> listOf(STRANGER)
    }
    override suspend fun requestConversation(node: String) = listOf(HistoryEntry.Received(1uL, NOW - 600u, "Привіт, це Остап із семінару."))
    override suspend fun requestFingerprint(node: String): List<String> {
        call("requestFingerprint")
        return STRANGER.fingerprint
    }
    override suspend fun acceptRequest(node: String) = call("accept")
    override suspend fun declineRequest(node: String) = call("decline")
    override suspend fun deleteContact(node: String) = call("deleteContact")
    /** Надсилання падає (знахідка №17: поле вводу й клавіатура після помилки). */
    var failSend = false

    override suspend fun send(node: String, text: String): Sent {
        call("send")
        if (failSend) throw QrierException.State()
        return Sent(9uL, "00".repeat(32))
    }
    override suspend fun setPresence(passive: Boolean) = call("setPresence")
    override suspend fun status() = Status(31_457_280uL, 134_217_728uL, 23u, 536_870_912uL, false, VaultInfo(level, null))
    override fun diagnostics() = listOf(
        DiagnosticEntry(NOW - 120u, DiagnosticKind.OPENED, "Normal"),
        DiagnosticEntry(NOW - 60u, DiagnosticKind.FAILED, "unlock: WrongPin"),
    )

    override suspend fun benchFingerprint(progress: (UInt, UInt) -> Unit): FingerprintBench {
        call("benchFingerprint")
        progress(1u, 2u)
        progress(2u, 2u)
        return BENCH
    }

    companion object {
        val PIN = "135792468".toByteArray(Charsets.US_ASCII)
        const val NOW: ULong = 1_800_000_000uL
        val WORDS = listOf("sample", "finger", "review", "grab", "senior", "animal", "velvet", "orbit", "copper", "lunar", "window", "frost")
        val BENCH = FingerprintBench(
            rows = listOf(BenchRow(64u, 3u, 412.0, 405.0, 430.0, 210_000uL), BenchRow(256u, 1u, 900.0, 880.0, 950.0, null)),
            sha256Us = 61.5,
            text = "# Вимір відбитка | 64 | 3 | 412 |",
        )
        val NEARBY = Nearby(
            peers = listOf(
                Peer(1u, NOW - 300uL, Meeting(NOW - 240uL, initiator = true, completed = true, received = 2uL, acked = 1uL), outside = false),
                Peer(1u, NOW - 60uL, null, outside = false),
                // Видно, але поза підмережею (ADR-0088, ревізія 2).
                Peer(1u, NOW - 30uL, null, outside = true),
            ),
            recent = listOf(Meeting(NOW - 3_600uL, initiator = false, completed = false, received = 0uL, acked = 0uL)),
            connectFailures = 2u,
            lastFailure = FailureReason.OUTSIDE_SUBNET,
            largeDeferred = 0u,
        )
        val ALICE = Contact("aa".repeat(32), "Оля", listOf("kind", "flight", "face", "view", "earn", "illness", "harbor", "candle", "copper", "lunar", "window", "frost"), true, true, true)
        val BOB = Contact("bb".repeat(32), null, listOf("cobalt", "meadow", "pixel", "summit", "tunnel", "violet", "brisk", "maple", "quiet", "rocket", "sable", "tiger"), false, false, false)
        val STRANGER = Request("cc".repeat(32), listOf("garden", "window", "quiet", "shore", "step", "copper", "lamp", "river", "north", "silver", "cloud", "maple"), 1uL, NOW - 600u, NOW - 600u)
        val PREVIEW = CardPreview(7uL, ALICE.nodeId, ALICE.fingerprint, NOW + 30u * 86_400u, false, false)
        val HISTORY = listOf(
            HistoryEntry.Received(1uL, NOW - 7_200u, "Привіт! Завтра о 10 на тому самому місці?"),
            HistoryEntry.Sent(2uL, NOW - 7_000u, "Так, буду.", "01".repeat(32), SentStatus.DELIVERED, NOW - 6_000u),
            HistoryEntry.Waiting(3uL, 4uL),
            HistoryEntry.Sent(5uL, NOW - 60u, "Візьму карту.", "02".repeat(32), SentStatus.WITH_COURIERS, null),
        )
    }
}
