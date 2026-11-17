package io.github.qrier_dev.qrier.ui

import androidx.annotation.StringRes
import io.github.qrier_dev.qrier.R
import io.github.qrier_dev.qrier.bridge.Bridge
import io.github.qrier_dev.qrier.ffi.CardPreview
import io.github.qrier_dev.qrier.ffi.Contact
import io.github.qrier_dev.qrier.ffi.DiagnosticEntry
import io.github.qrier_dev.qrier.ffi.HistoryEntry
import io.github.qrier_dev.qrier.ffi.NodeEvent
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ffi.QrierException
import io.github.qrier_dev.qrier.ffi.Request
import io.github.qrier_dev.qrier.ffi.Status
import io.github.qrier_dev.qrier.ffi.VaultInfo
import io.github.qrier_dev.qrier.ffi.VaultLevel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Стан інтерфейсу. Дані профілю (тексти, контакти, запити, картка) живуть лише тут і лише поки профіль
 * відкритий: [AppModel.lock] скидає їх усі (docs/plan-android-app.md, п. 7). Ніякого `rememberSaveable` і
 * `SavedStateHandle`: системний `Bundle` може пережити процес.
 */
data class UiState(
    val stack: ScreenStack = ScreenStack.of(Screen.Unlock),
    val phase: Phase? = null,
    val vault: VaultInfo = VaultInfo(VaultLevel.UNAVAILABLE, null),
    val minPin: Int = 6,
    val maxTextBytes: Int = 10 * 1024,
    val maxLabelChars: Int = 64,
    val busy: Boolean = false,
    @StringRes val error: Int? = null,
    @StringRes val notice: Int? = null,
    val progress: Pair<ULong, ULong>? = null,
    val contacts: List<Contact> = emptyList(),
    val requests: List<Request> = emptyList(),
    val conversation: List<HistoryEntry> = emptyList(),
    val status: Status? = null,
    val fingerprint: List<String> = emptyList(),
    val preview: CardPreview? = null,
    val diagnostics: List<DiagnosticEntry> = emptyList(),
    /** Дані поточного екрана ще читаються: екран показує заглушки тієї самої висоти, без стрибків. */
    val loading: Boolean = false,
    /** Останнє повідомлення кожного контакта (`node_id` → запис) для переліку розмов. */
    val previews: Map<String, HistoryEntry> = emptyMap(),
    /** Скільки разів PIN не підійшов: зміна значення — сигнал протрусити рядок крапок. */
    val pinFailures: Int = 0,
) {
    val screen: Screen get() = stack.top
}

/**
 * Логіка екранів над [Bridge]: переходи, виклики містка, помилки. Без Android: тести логіки йдуть на JVM над
 * фальшивим містком (`AppModelTest`).
 */
class AppModel(private val bridge: Bridge, private val scope: CoroutineScope) {
    private val mutable = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = mutable.asStateFlow()
    private var job: Job? = null

    /** Перше читання стану: вступ і створення, розблокування чи розмови. */
    fun start() = launch {
        val node = bridge.state()
        val root = when (node.phase) {
            Phase.NO_PROFILE -> Screen.Intro
            Phase.LOCKED -> Screen.Unlock
            Phase.UNLOCKED -> Screen.Conversations
        }
        mutable.update {
            it.copy(
                stack = ScreenStack.of(root),
                phase = node.phase,
                vault = node.vault,
                minPin = node.minPinLen.toInt(),
                maxTextBytes = node.maxTextBytes.toInt(),
                maxLabelChars = node.maxLabelChars.toInt(),
                loading = node.phase == Phase.UNLOCKED,
            )
        }
        if (node.phase == Phase.UNLOCKED) refresh()
    }

    fun open(screen: Screen) {
        mutable.update {
            it.copy(
                stack = it.stack.push(screen),
                error = null,
                notice = null,
                preview = null,
                loading = loads(screen, it.phase),
                conversation = if (screen is Screen.Conversation || screen is Screen.Request) emptyList() else it.conversation,
            )
        }
        refresh()
    }

    /** Чи читає екран дані з містка (тоді до кінця читання — заглушки). */
    private fun loads(screen: Screen, phase: Phase?): Boolean = when (screen) {
        Screen.Conversations, is Screen.Conversation, Screen.Requests, is Screen.Request, Screen.MyCard,
        Screen.Settings, Screen.About, is Screen.Label -> phase == Phase.UNLOCKED
        else -> false
    }

    /** Системна дія «Назад»: `false` — уже корінь. */
    fun back(): Boolean {
        val popped = mutable.value.stack.pop() ?: return false
        mutable.update { it.copy(stack = popped, error = null, notice = null, preview = null, loading = loads(popped.top, it.phase)) }
        refresh()
        return true
    }

    fun dismissMessage() = mutable.update { it.copy(error = null, notice = null) }

    // --- Профіль ---------------------------------------------------------------------------------------

    /** Створення. Обидва масиви PIN затираються тут, за будь-якого результату. */
    fun create(pin: ByteArray, repeat: ByteArray, size: ProfileSizeChoice) = launch(wipe = listOf(pin, repeat)) {
        if (!pin.contentEquals(repeat)) {
            fail(R.string.pins_differ)
            return@launch
        }
        bridge.create(pin, size) { done, total -> mutable.update { it.copy(progress = done to total) } }
        mutable.update { it.copy(stack = ScreenStack.of(Screen.Conversations), phase = Phase.UNLOCKED, loading = true, progress = null) }
        refresh()
    }

    fun unlock(pin: ByteArray) = launch(wipe = listOf(pin)) {
        bridge.unlock(pin)
        mutable.update { it.copy(stack = ScreenStack.of(Screen.Conversations), phase = Phase.UNLOCKED, loading = true) }
        refresh()
    }

    /** Блокування: стек — лише розблокування, дані профілю — геть. */
    fun lock() = launch {
        if (mutable.value.phase == Phase.UNLOCKED) bridge.lock()
        forget(Phase.LOCKED)
    }

    /** Знищення профілю (утримання 2 с). */
    fun nuke() = launch {
        bridge.nuke()
        forget(Phase.NO_PROFILE)
        mutable.update { it.copy(stack = ScreenStack.of(Screen.Intro)) }
    }

    fun addPin(kind: PinKind, normal: ByteArray, new: ByteArray, repeat: ByteArray) =
        launch(wipe = listOf(normal, new, repeat)) {
            if (!new.contentEquals(repeat)) {
                fail(R.string.pins_differ)
                return@launch
            }
            bridge.addPin(kind, normal, new)
            mutable.update {
                it.copy(
                    stack = it.stack.pop() ?: it.stack,
                    notice = if (kind == PinKind.DURESS) R.string.duress_added else R.string.nuke_added,
                )
            }
        }

    // --- Контакти й картки -----------------------------------------------------------------------------

    suspend fun exportCard(days: UInt): ByteArray? = guarded { bridge.exportCard(days) }

    fun inspectCard(bytes: ByteArray) = launch {
        val preview = bridge.inspectCard(bytes)
        mutable.update { it.copy(preview = preview) }
    }

    fun addContact(mutual: Boolean, verified: Boolean, label: String) = launch {
        val preview = mutable.value.preview ?: return@launch
        val node = bridge.addContact(preview.token, mutual, verified, label)
        mutable.update { it.copy(stack = it.stack.replace(Screen.Conversation(node)), preview = null, conversation = emptyList(), loading = true) }
        refresh()
    }

    fun setLabel(node: String, label: String) = launch {
        bridge.setLabel(node, label)
        mutable.update { it.copy(stack = it.stack.pop() ?: it.stack) }
        refresh()
    }

    fun verify(node: String) = launch {
        bridge.verify(node)
        refresh()
    }

    fun send(node: String, text: String) = launch {
        bridge.send(node, text)
        refresh()
    }

    fun accept(node: String) = launch {
        bridge.acceptRequest(node)
        mutable.update { it.copy(stack = it.stack.replace(Screen.Conversation(node)), conversation = emptyList(), loading = true) }
        refresh()
    }

    fun decline(node: String) = launch {
        bridge.declineRequest(node)
        mutable.update { it.copy(stack = it.stack.pop() ?: it.stack) }
        refresh()
    }

    fun setPassive(passive: Boolean) = launch {
        bridge.setPresence(passive)
        refresh()
    }

    fun refreshDiagnostics() = mutable.update { it.copy(diagnostics = bridge.diagnostics().asReversed()) }

    // --- Події ядра ------------------------------------------------------------------------------------

    fun onEvent(event: NodeEvent) {
        when (event) {
            is NodeEvent.Stopped -> scope.launch { forget(Phase.LOCKED, R.string.stopped) }
            else -> refresh()
        }
    }

    /** Перечитує дані поточного екрана. Кешу поза екраном немає (п. 7). */
    fun refresh() = launch(quiet = true) {
        val state = mutable.value
        if (state.phase != Phase.UNLOCKED) {
            if (state.screen == Screen.Diagnostics) refreshDiagnostics()
            return@launch
        }
        when (val screen = state.screen) {
            Screen.Conversations -> {
                val contacts = bridge.contacts()
                val requests = bridge.requests()
                // Останнє повідомлення — з розмови кожного контакта: окремого зведення ядро не дає.
                val previews = contacts.mapNotNull { contact ->
                    bridge.conversation(contact.nodeId).lastOrNull { it !is HistoryEntry.Waiting }?.let { contact.nodeId to it }
                }.toMap()
                mutable.update { it.copy(contacts = contacts, requests = requests, previews = previews) }
            }
            is Screen.Conversation -> {
                val history = bridge.conversation(screen.node)
                val contacts = bridge.contacts()
                mutable.update { it.copy(conversation = history, contacts = contacts) }
            }
            Screen.Requests -> {
                val requests = bridge.requests()
                mutable.update { it.copy(requests = requests) }
            }
            is Screen.Request -> {
                val history = bridge.requestConversation(screen.node)
                val requests = bridge.requests()
                mutable.update { it.copy(conversation = history, requests = requests) }
            }
            Screen.MyCard -> {
                val words = bridge.myFingerprint()
                mutable.update { it.copy(fingerprint = words) }
            }
            Screen.Settings, Screen.About -> {
                val status = bridge.status()
                mutable.update { it.copy(status = status, vault = status.vault) }
            }
            Screen.Diagnostics -> refreshDiagnostics()
            is Screen.Label -> {
                val contacts = bridge.contacts()
                mutable.update { it.copy(contacts = contacts) }
            }
            else -> Unit
        }
        mutable.update { it.copy(loading = false) }
    }

    // --- Службове --------------------------------------------------------------------------------------

    private fun forget(phase: Phase, @StringRes error: Int? = null) {
        mutable.update {
            UiState(
                pinFailures = it.pinFailures,
                stack = ScreenStack.of(if (phase == Phase.NO_PROFILE) Screen.Intro else Screen.Unlock),
                phase = phase,
                vault = it.vault,
                minPin = it.minPin,
                maxTextBytes = it.maxTextBytes,
                maxLabelChars = it.maxLabelChars,
                error = error,
            )
        }
    }

    private fun fail(@StringRes error: Int) = mutable.update { it.copy(error = error, busy = false, progress = null) }

    private suspend fun <T> guarded(block: suspend () -> T): T? =
        try {
            block()
        } catch (error: QrierException) {
            fail(messageOf(error))
            null
        }

    private fun launch(
        wipe: List<ByteArray> = emptyList(),
        quiet: Boolean = false,
        block: suspend CoroutineScope.() -> Unit,
    ): Job = scope.launch {
        if (!quiet) mutable.update { it.copy(busy = true, error = null, notice = null) }
        try {
            block()
        } catch (error: QrierException) {
            fail(messageOf(error))
            if (error is QrierException.WrongPin) mutable.update { it.copy(pinFailures = it.pinFailures + 1) }
        } finally {
            if (quiet) mutable.update { it.copy(loading = false) }
            wipe.forEach { it.fill(0) }
            if (!quiet) mutable.update { it.copy(busy = false) }
        }
    }.also { job = it }

    companion object {
        /** Текст для людини за кодом помилки; `detail` видно лише в «Діагностиці». Будь-яка відмова PIN — один текст. */
        @StringRes
        fun messageOf(error: QrierException): Int = when (error) {
            is QrierException.WrongPin -> R.string.pin_wrong
            is QrierException.ShortPin -> R.string.pin_short
            is QrierException.State -> R.string.error_state
            is QrierException.Vault -> R.string.error_vault
            is QrierException.NoCard, is QrierException.BadCard -> R.string.bad_card
            is QrierException.Days -> R.string.error_days
            is QrierException.TextLength -> R.string.text_too_long
            is QrierException.Label -> R.string.error_label
            is QrierException.Other -> R.string.error_other
        }
    }
}
