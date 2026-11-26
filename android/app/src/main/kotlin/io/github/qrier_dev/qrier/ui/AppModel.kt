package io.github.qrier_dev.qrier.ui

import androidx.annotation.StringRes
import io.github.qrier_dev.qrier.R
import io.github.qrier_dev.qrier.bridge.Bridge
import io.github.qrier_dev.qrier.ffi.CardPreview
import io.github.qrier_dev.qrier.ffi.Contact
import io.github.qrier_dev.qrier.ffi.DiagnosticEntry
import io.github.qrier_dev.qrier.ffi.FingerprintBench
import io.github.qrier_dev.qrier.ffi.HistoryEntry
import io.github.qrier_dev.qrier.ffi.Nearby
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
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Майстер PIN: створення профілю (2 кроки), «Замінити другий профіль» (3 кроки й утримання 2 с), PIN
 * стирання (3 кроки) чи «Змінити PIN» відкритого профілю (3 кроки, ADR-0101). Ті самі кроки й тексти в обох
 * профілях (ADR-0098).
 */
enum class PinFlowKind { CREATE, SECOND, NUKE, CHANGE }

/**
 * Крок майстра PIN — стан моделі, а не композиції (знахідка №12): поворот, перемальовування й «наздогінні»
 * натискання його не гублять і не перескакують. Самі PIN — у моделі ([AppModel]), поза станом Compose.
 *
 * @property step крок від 1 до [steps].
 * @property applying останній PIN прийнято, операція йде: панелі немає, натискання нічого не роблять.
 * @property message пояснення, чому майстер повернувся на цей крок.
 * @property confirming усі PIN прийнято, заміна чекає утримання кнопки 2 с ([PinFlowKind.SECOND]).
 */
data class PinFlow(
    val kind: PinFlowKind,
    val step: Int = 1,
    val applying: Boolean = false,
    @StringRes val message: Int? = null,
    val confirming: Boolean = false,
) {
    val steps: Int get() = if (kind == PinFlowKind.CREATE) 2 else 3
}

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
    /** Дія, що змінює профіль, у дорозі: введення заблоковане (див. [AppModel.claim]). */
    val busy: Boolean = false,
    /** Наступний екран ще читає дані, перш ніж з'явитися: введення заблоковане. */
    val navigating: Boolean = false,
    /** Верхній екран змінився, а перехід до нього ще не завершився (`ScreenHost` повідомляє [AppModel.arrived]). */
    val moving: Boolean = false,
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
    /** Майстер PIN, якщо він відкритий. */
    val pinFlow: PinFlow? = null,
    /** «Вузли поруч»: знімок містка. */
    val nearby: Nearby? = null,
    /** Чи чув транспорт хоч один анонс (`null` — транспорт ознаки не дає). */
    val discovery: Boolean? = null,
    /** «Виміряти відбиток»: поступ і результат; `null` — не запускали. */
    val bench: BenchState? = null,
) {
    val screen: Screen get() = stack.top

    /** Введення заблоковане: дія в дорозі, наступний екран читає дані або майстер PIN застосовує. */
    val inputLocked: Boolean get() = busy || navigating || moving || pinFlow?.applying == true

    /** «Назад» знімає екран зі стеку (тоді жест показує попередній екран), а не повертає крок майстра PIN. */
    val backPops: Boolean get() = pinFlow.let { it == null || (it.step == 1 && it.kind != PinFlowKind.CREATE) }
}

/**
 * Логіка екранів над [Bridge]: переходи, виклики містка, помилки. Без Android: тести логіки йдуть на JVM над
 * фальшивим містком (`AppModelTest`).
 *
 * **Стійкість до подвійних і «наздогінних» натискань** (знахідка №12). Кожна дія, що змінює профіль, спершу
 * синхронно, ще в обробнику натискання, займає модель ([claim]); поки дія в дорозі, повторний виклик тієї чи
 * іншої дії нічого не робить (масиви PIN одразу затираються). Інтерфейс поверх цього не пропускає дотиків, поки
 * модель зайнята і поки триває перехід між екранами (`ScreenHost`). Результат дії, що завершилася вже після
 * блокування профілю, відкидається ([epoch]).
 */
/** Вимір відбитка: `done` повторів із `total`; `result` — коли закінчено. */
data class BenchState(val done: UInt = 0u, val total: UInt = 0u, val result: FingerprintBench? = null) {
    val running: Boolean get() = result == null
}

class AppModel(
    private val bridge: Bridge,
    private val scope: CoroutineScope,
    /** Чекати, доки інтерфейс повідомить про кінець переходу ([arrived]); у тестах логіки без інтерфейсу — ні. */
    private val awaitsArrival: Boolean = true,
) {
    private val mutable = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = mutable.asStateFlow()
    private var job: Job? = null

    /** Покоління відкритого профілю: блокування й знищення його збільшують. */
    private var epoch = 0L
    private var locking = false

    /** PIN, уже введені в майстрі; затираються, щойно стають непотрібні. */
    private val entered = ArrayList<ByteArray>()
    private var createSize = ProfileSizeChoice.M256

    /** Дозволи, яких бракує (каже активність); про кожен — екран пояснення раз на запуск процесу (ADR-0097). */
    private var missing: Set<PermissionKind> = emptySet()
    private val offered = mutableSetOf<PermissionKind>()

    /**
     * Зміна стану. Якщо змінився верхній екран — до кінця переходу введення заблоковане ([UiState.moving]):
     * дві навігації поспіль без кадру між ними (подвійне «назад», два дотики в одному кадрі) не проходять.
     * Запобіжник: якщо інтерфейс так і не повідомив про кінець переходу, блок знімається за [ARRIVAL_TIMEOUT_MS].
     */
    private fun update(transform: (UiState) -> UiState) {
        var moved: Screen? = null
        mutable.update { old ->
            val new = transform(old)
            if (awaitsArrival && new.stack.top != old.stack.top) {
                moved = new.stack.top
                new.copy(moving = true)
            } else {
                new
            }
        }
        val target = moved ?: return
        scope.launch {
            kotlinx.coroutines.delay(ARRIVAL_TIMEOUT_MS)
            arrived(target)
        }
    }

    /** Перехід до [screen] завершився: введення знову дозволене. */
    fun arrived(screen: Screen) {
        mutable.update { if (it.moving && it.screen == screen) it.copy(moving = false) else it }
    }

    /** Перше читання стану: вступ і створення, розблокування чи розмови. */
    fun start() = launch(quiet = true) {
        val node = bridge.state()
        val root = when (node.phase) {
            Phase.NO_PROFILE -> Screen.Intro
            Phase.LOCKED -> Screen.Unlock
            Phase.UNLOCKED -> Screen.Conversations
        }
        update {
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

    /**
     * Відкриває екран. Поки модель зайнята — нічого. Екран із даними профілю спершу читає дані (до
     * [PRELOAD_MS]) і лише тоді з'являється: перехід одразу показує вміст, а не порожній екран із заглушками.
     */
    fun open(screen: Screen) {
        val current = mutable.value
        if (current.inputLocked || current.screen == screen) return
        val flow = when (screen) {
            is Screen.ExtraPin -> PinFlow(if (screen.nuke) PinFlowKind.NUKE else PinFlowKind.SECOND)
            Screen.ChangePin -> PinFlow(PinFlowKind.CHANGE)
            else -> null
        }
        if (flow != null) wipeEntered()
        if (!loads(screen, current.phase)) {
            update { it.copy(stack = it.stack.push(screen), error = null, notice = null, preview = null, pinFlow = flow) }
            refresh()
            return
        }
        update { it.copy(navigating = true) }
        val started = epoch
        scope.launch {
            val loaded = try {
                withTimeoutOrNull(PRELOAD_MS) { load(screen) }
            } catch (_: QrierException) {
                null
            }
            if (started != epoch) return@launch
            update {
                val pushed = it.copy(
                    stack = it.stack.push(screen),
                    navigating = false,
                    error = null,
                    notice = null,
                    preview = null,
                    loading = loaded == null,
                    conversation = if (screen is Screen.Conversation || screen is Screen.Request) emptyList() else it.conversation,
                )
                loaded?.invoke(pushed) ?: pushed
            }
            if (loaded == null) refresh()
        }
    }

    /** Чи читає екран дані з містка (тоді до кінця читання — заглушки). */
    private fun loads(screen: Screen, phase: Phase?): Boolean = when (screen) {
        Screen.Conversations, is Screen.Conversation, Screen.Requests, is Screen.Request, Screen.MyCard,
        Screen.Settings, Screen.About, is Screen.Label, is Screen.DeleteContact, Screen.Nearby -> phase == Phase.UNLOCKED
        else -> false
    }

    /**
     * Системна дія «Назад». Поки модель зайнята — поглинається. У майстрі PIN на кроці 2–3 — попередній крок
     * (уведене для нього затирається), на першому кроці створення — вибір розміру. `false` — уже корінь.
     */
    fun back(): Boolean {
        val current = mutable.value
        if (current.inputLocked) return true
        (current.screen as? Screen.Permission)?.let {
            permissionDone(it.kind)
            return true
        }
        val flow = current.pinFlow
        if (flow != null) {
            if (flow.confirming) {
                // З підтвердження — на крок «Ще раз»: повтор нового PIN вводиться знову.
                entered.removeAt(entered.lastIndex).fill(0)
                update { it.copy(pinFlow = flow.copy(confirming = false, message = null), error = null) }
                return true
            }
            if (flow.step > 1) {
                entered.removeAt(entered.lastIndex).fill(0)
                update { it.copy(pinFlow = flow.copy(step = flow.step - 1, message = null), error = null) }
                return true
            }
            if (flow.kind == PinFlowKind.CREATE) {
                wipeEntered()
                update { it.copy(pinFlow = null, error = null) }
                return true
            }
        }
        val popped = current.stack.pop() ?: return false
        wipeEntered()
        update {
            it.copy(stack = popped, error = null, notice = null, preview = null, pinFlow = null, loading = loads(popped.top, it.phase))
        }
        refresh()
        return true
    }

    fun dismissMessage() = update { it.copy(error = null, notice = null) }

    // --- Майстер PIN -------------------------------------------------------------------------------------

    /** Крок створення «PIN»: розмір обрано. */
    fun startCreatePin(size: ProfileSizeChoice) {
        if (mutable.value.inputLocked) return
        wipeEntered()
        createSize = size
        update { it.copy(pinFlow = PinFlow(PinFlowKind.CREATE), error = null) }
    }

    /**
     * Наступний PIN майстра. Масив переходить у власність моделі. Поза майстром, під час застосування чи
     * поки модель зайнята — затирається й ігнорується.
     */
    fun submitPin(pin: ByteArray) {
        val current = mutable.value
        val flow = current.pinFlow
        if (flow == null || flow.confirming || current.inputLocked || pin.size < current.minPin) {
            pin.fill(0)
            return
        }
        entered += pin
        if (entered.size < flow.steps) {
            update { it.copy(pinFlow = flow.copy(step = entered.size + 1, message = null), error = null) }
            return
        }
        when (flow.kind) {
            PinFlowKind.CREATE -> {
                val (first, repeat) = entered
                if (!first.contentEquals(repeat)) {
                    wipeEntered()
                    update { it.copy(pinFlow = flow.copy(step = 1, message = R.string.pins_differ)) }
                    return
                }
                entered.clear()
                update { it.copy(pinFlow = flow.copy(applying = true, message = null)) }
                create(first, repeat, createSize)
            }
            PinFlowKind.SECOND, PinFlowKind.NUKE, PinFlowKind.CHANGE -> {
                val (current, new, repeat) = entered
                if (!new.contentEquals(repeat)) {
                    // Розбіжність нового PIN: назад на крок 2, поточний PIN лишається.
                    entered.removeAt(2).fill(0)
                    entered.removeAt(1).fill(0)
                    update { it.copy(pinFlow = flow.copy(step = 2, message = R.string.new_pins_differ)) }
                    return
                }
                if (flow.kind == PinFlowKind.SECOND) {
                    // Заміна знищує другий профіль: підтвердження утриманням 2 с, як «Знищити все».
                    update { it.copy(pinFlow = flow.copy(confirming = true, message = null), error = null) }
                    return
                }
                entered.clear()
                update { it.copy(pinFlow = flow.copy(applying = true, message = null)) }
                setPin(if (flow.kind == PinFlowKind.CHANGE) PinKind.OWN else PinKind.NUKE, current, new, repeat)
            }
        }
    }

    /** Кнопку заміни другого профілю втримано 2 с: заміна. Поза підтвердженням — нічого. */
    fun confirmPin() {
        val current = mutable.value
        val flow = current.pinFlow
        if (flow == null || !flow.confirming || current.inputLocked || entered.size != flow.steps) return
        val (pin, new, repeat) = entered
        entered.clear()
        update { it.copy(pinFlow = flow.copy(confirming = false, applying = true, message = null)) }
        setPin(PinKind.SECOND_PROFILE, pin, new, repeat)
    }

    private fun wipeEntered() {
        entered.forEach { it.fill(0) }
        entered.clear()
    }

    // --- Профіль ---------------------------------------------------------------------------------------

    /** Створення. Обидва масиви PIN затираються тут, за будь-якого результату. */
    fun create(pin: ByteArray, repeat: ByteArray, size: ProfileSizeChoice) = launch(wipe = listOf(pin, repeat), on = { it == Screen.Create }) { started ->
        if (!pin.contentEquals(repeat)) {
            fail(R.string.pins_differ)
            update { it.copy(pinFlow = it.pinFlow?.copy(step = 1, applying = false, message = R.string.pins_differ)) }
            return@launch
        }
        try {
            bridge.create(pin, size) { done, total -> update { it.copy(progress = done to total) } }
        } catch (error: QrierException) {
            update { it.copy(pinFlow = it.pinFlow?.copy(step = 1, applying = false, message = messageOf(error))) }
            throw error
        }
        if (started != epoch) return@launch
        update {
            it.copy(stack = ScreenStack.of(Screen.Conversations), phase = Phase.UNLOCKED, loading = true, progress = null, pinFlow = null)
        }
        refresh()
        offerPermission()
    }

    fun unlock(pin: ByteArray) = launch(wipe = listOf(pin), on = { it == Screen.Unlock }) { started ->
        bridge.unlock(pin)
        if (started != epoch) return@launch
        update { it.copy(stack = ScreenStack.of(Screen.Conversations), phase = Phase.UNLOCKED, loading = true) }
        refresh()
        offerPermission()
    }

    /**
     * Блокування: стек — лише розблокування, дані профілю — геть. Діє й тоді, коли інша дія в дорозі (екран
     * погас, автоблокування): місток виконає його після неї, а її результат буде відкинуто. Повторне
     * блокування, поки перше не завершилося, нічого не робить.
     */
    fun lock() {
        if (locking) return
        locking = true
        val current = mutable.value
        // Розблокування чи створення, що ще в дорозі, відкриє профіль у містку пізніше: тоді місток теж
        // блокується (після нього — місток виконує команди по черзі), а фаза береться з містка.
        val ask = current.phase == Phase.UNLOCKED || current.busy || current.navigating
        epoch += 1
        scope.launch {
            var phase = if (current.phase == Phase.NO_PROFILE) Phase.NO_PROFILE else Phase.LOCKED
            try {
                if (ask) {
                    try {
                        bridge.lock()
                    } catch (_: QrierException) {
                        // Нічого відкритого не було (`State`): фазу скаже місток.
                    }
                    phase = bridge.state().phase.takeIf { it == Phase.NO_PROFILE } ?: Phase.LOCKED
                }
            } catch (_: QrierException) {
                // Профіль однаково забувається: краще показати екран PIN, ніж лишити дані на екрані.
            } finally {
                forget(phase)
                locking = false
            }
        }
    }

    /** Знищення профілю (утримання 2 с). */
    fun nuke() = launch(on = { it == Screen.Settings }) {
        bridge.nuke()
        epoch += 1
        forget(Phase.NO_PROFILE)
        update { it.copy(stack = ScreenStack.of(Screen.Intro)) }
    }

    /**
     * Дія з PIN відкритого профілю (ADR-0098, ADR-0101). Усі три масиви затираються тут, за будь-якого
     * результату.
     */
    fun setPin(kind: PinKind, current: ByteArray, new: ByteArray, repeat: ByteArray) =
        launch(wipe = listOf(current, new, repeat), on = { it is Screen.ExtraPin || it == Screen.ChangePin }) { started ->
            if (!new.contentEquals(repeat)) {
                fail(R.string.new_pins_differ)
                return@launch
            }
            try {
                bridge.setPin(kind, current, new)
            } catch (error: QrierException) {
                // Чим саме не вдалося (неправильний поточний PIN, PIN іншого профілю, зайнятий новий), не
                // розрізняється: однаково в обох профілях.
                update { it.copy(pinFlow = it.pinFlow?.copy(step = 1, applying = false, message = R.string.extra_pin_failed)) }
                throw error
            }
            if (started != epoch) return@launch
            update {
                it.copy(
                    stack = it.stack.pop() ?: it.stack,
                    pinFlow = null,
                    notice = when (kind) {
                        PinKind.SECOND_PROFILE -> R.string.second_ready
                        PinKind.NUKE -> R.string.nuke_set
                        PinKind.OWN -> R.string.pin_changed
                    },
                )
            }
            refresh()
        }

    // --- Контакти й картки -----------------------------------------------------------------------------

    suspend fun exportCard(days: UInt): ByteArray? = guarded { bridge.exportCard(days) }

    fun inspectCard(bytes: ByteArray) = launch(on = { it == Screen.AddContact }) {
        val preview = bridge.inspectCard(bytes)
        update { it.copy(preview = preview) }
    }

    /** Додає контакт із картки звіреним: інакшого додавання немає (рішення власника 2026-11-25, ADR-0102). */
    fun addContact(mutual: Boolean, label: String) = launch(on = { it == Screen.AddContact }) { started ->
        val preview = mutable.value.preview ?: return@launch
        val node = bridge.addContact(preview.token, mutual, label)
        if (started != epoch) return@launch
        update { it.copy(stack = it.stack.replace(Screen.Conversation(node)), preview = null, conversation = emptyList(), loading = true) }
        refresh()
    }

    fun setLabel(node: String, label: String) = launch(on = { it == Screen.Label(node) }) { started ->
        bridge.setLabel(node, label)
        if (started != epoch) return@launch
        update { it.copy(stack = it.stack.pop() ?: it.stack) }
        refresh()
    }

    /** Уже звірений контакт повторно не звіряється. */
    fun verify(node: String) = launch(on = { top -> top == Screen.Conversation(node) && mutable.value.contacts.none { it.nodeId == node && it.verified } }) {
        bridge.verify(node)
        refresh()
    }

    /** Порожній текст не надсилається: другий дотик «Надіслати» бачить уже очищене поле. Решта дій — лише зі свого екрана. */
    fun send(node: String, text: String) {
        if (text.isBlank()) return
        launch(on = { it == Screen.Conversation(node) }) {
            bridge.send(node, text)
            refresh()
        }
    }

    fun accept(node: String) = launch(on = { it == Screen.Request(node) }) { started ->
        bridge.acceptRequest(node)
        if (started != epoch) return@launch
        update { it.copy(stack = it.stack.replace(Screen.Conversation(node)), conversation = emptyList(), loading = true) }
        refresh()
    }

    fun decline(node: String) = launch(on = { it == Screen.Request(node) }) { started ->
        bridge.declineRequest(node)
        if (started != epoch) return@launch
        update { it.copy(stack = it.stack.pop() ?: it.stack) }
        refresh()
    }

    /** Видаляє контакт з екрана підтвердження (ADR-0105) і повертає до переліку розмов. */
    fun deleteContact(node: String) = launch(on = { it == Screen.DeleteContact(node) }) { started ->
        bridge.deleteContact(node)
        if (started != epoch) return@launch
        update { it.copy(stack = ScreenStack.of(Screen.Conversations), conversation = emptyList()) }
        refresh()
    }

    fun setPassive(passive: Boolean) = launch(on = { it == Screen.Settings }) {
        bridge.setPresence(passive)
        refresh()
    }

    fun refreshDiagnostics() = update { it.copy(diagnostics = bridge.diagnostics().asReversed()) }

    /**
     * «Виміряти відбиток» (`docs/research/crypto-v2.md`, розділ 3.2). Профілю не змінює, тому не займає модель
     * ([claim]): лише один вимір за раз, повторне натискання під час виміру нічого не робить.
     */
    fun benchFingerprint() {
        if (mutable.value.bench?.running == true) return
        update { it.copy(bench = BenchState()) }
        scope.launch {
            try {
                val result = bridge.benchFingerprint { done, total -> update { it.copy(bench = BenchState(done, total)) } }
                update { it.copy(bench = BenchState(result.rows.size.toUInt(), result.rows.size.toUInt(), result)) }
            } catch (error: QrierException) {
                update { it.copy(bench = null) }
                fail(messageOf(error))
            }
        }
    }

    // --- Дозволи (ADR-0097) --------------------------------------------------------------------------------

    /** Яких дозволів бракує зараз: активність каже це на кожному поверненні на екран. */
    fun setMissing(kinds: Set<PermissionKind>) {
        missing = kinds
    }

    /**
     * Після розблокування: екран пояснення до першого дозволу, якого бракує і про який у цьому запуску ще не
     * питали. Один за одним; «Не зараз» — наступний.
     */
    private fun offerPermission() {
        val kind = PermissionKind.entries.firstOrNull { it in missing && it !in offered } ?: return
        offered += kind
        update { it.copy(stack = it.stack.push(Screen.Permission(kind))) }
    }

    /** Пояснення закрито: дозвіл дано, відмовлено чи «Не зараз». Діє лише з його екрана. */
    fun permissionDone(kind: PermissionKind) {
        val current = mutable.value
        if (current.screen != Screen.Permission(kind) || current.busy || current.navigating) return
        update { it.copy(stack = it.stack.pop() ?: ScreenStack.of(Screen.Conversations)) }
        refresh()
        offerPermission()
    }

    // --- Події ядра ------------------------------------------------------------------------------------

    fun onEvent(event: NodeEvent) {
        when (event) {
            is NodeEvent.Stopped -> scope.launch {
                epoch += 1
                forget(Phase.LOCKED, R.string.stopped)
            }
            // Один раз на картку (ADR-0102, ревізія 2): хто писав — невідомо.
            is NodeEvent.SpentCardTried -> update { it.copy(notice = R.string.spent_card_tried) }
            else -> refresh()
        }
    }

    /** Перечитує дані поточного екрана. Кешу поза екраном немає (п. 7). Застарілий результат відкидається. */
    fun refresh() = launch(quiet = true) { started ->
        val state = mutable.value
        if (state.phase != Phase.UNLOCKED) {
            if (state.screen == Screen.Diagnostics) refreshDiagnostics()
            return@launch
        }
        val screen = state.screen
        val loaded = load(screen)
        if (started != epoch) return@launch
        update { if (it.screen == screen) loaded(it).copy(loading = false) else it }
    }

    /** Читає дані екрана; повертає, як вписати їх у стан. */
    private suspend fun load(screen: Screen): (UiState) -> UiState {
        when (screen) {
            Screen.Conversations -> {
                val contacts = bridge.contacts()
                val requests = bridge.requests()
                // Останнє повідомлення — з розмови кожного контакта: окремого зведення ядро не дає.
                val previews = contacts.mapNotNull { contact ->
                    bridge.conversation(contact.nodeId).lastOrNull { it !is HistoryEntry.Waiting }?.let { contact.nodeId to it }
                }.toMap()
                return { it.copy(contacts = contacts, requests = requests, previews = previews) }
            }
            is Screen.Conversation -> {
                val history = bridge.conversation(screen.node)
                val contacts = bridge.contacts()
                return { it.copy(conversation = history, contacts = contacts) }
            }
            Screen.Requests -> {
                val requests = bridge.requests()
                return { it.copy(requests = requests) }
            }
            is Screen.Request -> {
                val history = bridge.requestConversation(screen.node)
                var requests = bridge.requests()
                // Відбиток запиту рахується лише тоді, коли його відкрили (ADR-0075); далі він у сховищі.
                if (requests.any { it.nodeId == screen.node && it.fingerprint.isEmpty() }) {
                    val words = bridge.requestFingerprint(screen.node)
                    if (words.isNotEmpty()) {
                        requests = requests.map { if (it.nodeId == screen.node) it.copy(fingerprint = words) else it }
                    }
                }
                return { it.copy(conversation = history, requests = requests) }
            }
            Screen.MyCard -> {
                val words = bridge.myFingerprint()
                return { it.copy(fingerprint = words) }
            }
            Screen.Settings, Screen.About -> {
                val status = bridge.status()
                return { it.copy(status = status, vault = status.vault) }
            }
            Screen.Diagnostics -> {
                val entries = bridge.diagnostics().asReversed()
                return { it.copy(diagnostics = entries) }
            }
            Screen.Nearby -> {
                val nearby = bridge.nearby()
                val discovery = bridge.discovery()
                return { it.copy(nearby = nearby, discovery = discovery) }
            }
            is Screen.Label, is Screen.DeleteContact -> {
                val contacts = bridge.contacts()
                return { it.copy(contacts = contacts) }
            }
            else -> return { it }
        }
    }

    // --- Службове --------------------------------------------------------------------------------------

    private fun forget(phase: Phase, @StringRes error: Int? = null) {
        wipeEntered()
        update {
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

    private fun fail(@StringRes error: Int) = update { it.copy(error = error, busy = false, progress = null) }

    private suspend fun <T> guarded(block: suspend () -> T): T? =
        try {
            block()
        } catch (error: QrierException) {
            fail(messageOf(error))
            null
        }

    /**
     * Займає модель синхронно, ще до запуску корутини: друга дія в тому самому кадрі вже бачить `busy`.
     * `false` — модель уже зайнята або верхній екран не той, для якого дія ([on]): «наздогінне» натискання,
     * що прийшло вже після переходу, не діє на інший екран.
     */
    private fun claim(on: (Screen) -> Boolean): Boolean {
        while (true) {
            val current = mutable.value
            if (current.busy || current.navigating || current.moving || locking || !on(current.screen)) return false
            if (mutable.compareAndSet(current, current.copy(busy = true, error = null, notice = null))) return true
        }
    }

    /**
     * Дія над містком. Не тиха — спершу [claim]: якщо модель зайнята, масиви [wipe] затираються одразу, а дія
     * не виконується. [block] отримує покоління профілю на початку дії.
     */
    private fun launch(
        wipe: List<ByteArray> = emptyList(),
        quiet: Boolean = false,
        on: (Screen) -> Boolean = { true },
        block: suspend CoroutineScope.(started: Long) -> Unit,
    ): Job? {
        if (!quiet && !claim(on)) {
            wipe.forEach { it.fill(0) }
            return null
        }
        val started = epoch
        return scope.launch {
            try {
                block(started)
            } catch (error: QrierException) {
                if (started == epoch) {
                    fail(messageOf(error))
                    if (error is QrierException.WrongPin) update { it.copy(pinFailures = it.pinFailures + 1) }
                }
            } finally {
                wipe.forEach { it.fill(0) }
                if (started == epoch) {
                    if (quiet) update { it.copy(loading = false) } else update { it.copy(busy = false) }
                }
            }
        }.also { job = it }
    }

    companion object {
        /** Скільки екран із даними чекає на них, перш ніж з'явитися із заглушками. */
        const val PRELOAD_MS = 150L

        /** Запобіжник блоку введення на час переходу: перехід триває 250 мс. */
        const val ARRIVAL_TIMEOUT_MS = 1_000L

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
