package io.github.qrier_dev.qrier.ui

import androidx.activity.compose.PredictiveBackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterExitState
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.SeekableTransitionState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.rememberTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onPlaced
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.IntOffset
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlin.coroutines.cancellation.CancellationException

/**
 * Перехід між екранами стеку, як у звичних месенджерах: новий екран наїжджає збоку поверх попереднього, а
 * той трохи відступає й притемнюється; «назад» — навпаки. Обидва екрани непрозорі весь час: «затухання» — це
 * непрозорий темний шар над нижнім екраном, а не прозорість, тож тло не просвічує й екран не мерехтить. [Motion.LONG] мс. Системний жест «назад» із попереднім переглядом
 * (`enableOnBackInvokedCallback`) веде той самий перехід за пальцем: відпустили — екран знімається, скасували —
 * повертається.
 *
 * Без переходу (миттєво): за вимкнених у системі анімацій і коли стек замінено цілком (розблокування,
 * блокування, створення, знищення профілю) — екран, що йде, не має показувати дані профілю ні мить довше.
 *
 * **Дотики** (знахідка №12): поки триває перехід (зокрема жест «назад») або [locked], поверх екранів лежить
 * щит, що поглинає всі дотики. Екран, що йде, і екран під ним нічого не отримують; дотик, що почався під щитом,
 * новому екрану не дістається — він не бачив `down`. «Назад» у цей час поглинається. Скасований жест повертає
 * екран плавно, з того місця, де його відпустили; щит лежить, доки екран не стане на місце.
 *
 * @param backPops «назад» знімає екран (інакше — крок майстра PIN, без попереднього перегляду).
 */
@Composable
fun ScreenHost(
    stack: ScreenStack,
    locked: Boolean,
    backPops: Boolean,
    onBack: () -> Unit,
    onArrived: (Screen) -> Unit,
    content: @Composable (Screen) -> Unit,
) {
    val reduced = LocalReducedMotion.current
    val top = stack.top
    val state = remember { SeekableTransitionState(top) }
    val scope = rememberCoroutineScope()
    // Глибина кожного екрана в стеку: з неї видно, вперед перехід чи назад.
    val depth = remember { HashMap<Screen, Int>() }
    val root = remember { arrayOf(stack.screens.first()) }
    val replaced = root[0] != stack.screens.first()
    root[0] = stack.screens.first()
    stack.screens.forEachIndexed { index, screen -> depth[screen] = index }

    // Верхній екран, до якого перехід уже дійшов. Поки він не дорівнює [top], перехід триває: стан
    // переходу (`isRunning`, `currentState`) для цього ненадійний, тож межу ставить сама корутина анімації.
    var arrived by remember { mutableStateOf(top) }
    // Жест «назад» уже йде: його обробник лишається ввімкненим до кінця, хоч перехід і «не усталений».
    var gesturing by remember { mutableStateOf(false) }

    // Верхній екран для корутин жесту: якщо він змінився посеред жесту чи повернення (блокування, дія), жест
    // нічого більше не рухає й не знімає, а екран, з якого почали, на екран не повертається.
    val latest by rememberUpdatedState(top)
    // Де стоїть кожен складений екран (частка ширини) — для журналу жесту в debug-збірці.
    val placed = remember { HashMap<Screen, Float>() }
    val journal = gestureJournal

    LaunchedEffect(top) {
        if (replaced) {
            // Стек замінено цілком (блокування, розблокування, створення, знищення): журнал жесту (debug) не
            // має пережити зміну профілю й назвати екрани попереднього.
            journal?.clear()
            journal?.note { "arrive ${name(top)} replaced" }
        } else {
            journal?.note { "arrive ${name(top)}: ${describe(state, depth, placed)}" }
        }
        if (state.currentState != top || state.targetState != top) {
            if (reduced || replaced) state.snapTo(top) else state.animateTo(top)
        }
        // Перехід, що почався жестом (seekTo) і закінчився анімацією, лишає стан у тому самому екрані; явний
        // snapTo скидає все, що лишилося від пошуку, і наступний жест починається з нуля.
        state.snapTo(top)
        arrived = top
        onArrived(top)
    }

    val screens = rememberTransition(state, label = "screens")
    val settled = arrived == top && !gesturing

    // Що зробить «назад», вирішується на початку жесту: зняти екран (з попереднім переглядом), повернути крок
    // майстра PIN (екран той самий, без попереднього перегляду) або нічого — поки перехід чи дія.
    val moving = arrived != top
    val pops = backPops && stack.screens.size > 1 && !locked && !moving
    val steps = !backPops && !locked && !moving && !gesturing
    // Повернення екрана після скасованого жесту; новий жест його перериває.
    val returning = remember { arrayOfNulls<Job>(1) }
    val lockedNow by rememberUpdatedState(locked)
    val movingNow by rememberUpdatedState(moving)

    // Екран [from] плавно повертається з того місця, де його лишив жест, за той самий час, що й перехід на цій
    // відстані. Поки він повертається, дотики поглинаються. Якщо верхній екран тим часом змінився (блокування),
    // повернення зупиняється: стан переходу веде вже новий екран, а цей на екран не повертається.
    val comeBack: (Screen) -> Unit = { from ->
        returning[0] = scope.launch {
            val me = coroutineContext[Job]
            try {
                if (!reduced) {
                    val fraction = state.fraction
                    val span = Motion.LONG * 1_000_000L * fraction
                    val began = withFrameNanos { it }
                    var left = fraction
                    while (left > 0f && latest == from) {
                        val elapsed = withFrameNanos { it } - began
                        left = if (span <= 0f) 0f else fraction * (1f - (elapsed / span).coerceAtMost(1f))
                        if (latest == from) state.seekTo(left)
                    }
                }
                if (latest == from) state.snapTo(from)
                journal?.note { "returned ${name(latest)}: ${describe(state, depth, placed)}" }
            } finally {
                // Новий жест, що перервав повернення, сам веде `gesturing`.
                if (returning[0] === me) {
                    returning[0] = null
                    gesturing = false
                }
            }
        }
    }

    // Один обробник на все (знахідка №17). Застосунок тримає у вікні системний обробник, лише поки ввімкнено хоч
    // один свій, а клавіатура реєструє свій у тому самому вікні, коли з'являється; першим система кличе той, що
    // зареєстровано останнім. Два обробники, що перемикаються (жест і «поглинути»), на мить вимикалися обидва —
    // наприклад, коли модель зайнята надсиланням, — і обробник вікна реєструвався знову, вже над клавіатурою:
    // «назад» закривав розмову замість сховати клавіатуру. Тепер на будь-якому екрані, крім кореня, обробник
    // увімкнений безперервно.
    PredictiveBackHandler(enabled = gesturing || pops || steps || moving || locked) { events ->
        if (!pops) {
            val step = steps
            journal?.note { "start ${if (step) "step" else "swallow"} ${name(top)} locked=$locked moving=$moving gesturing=$gesturing" }
            events.collect { event -> journal?.note { "progress ${event.progress} edge=${event.swipeEdge} (не рухає)" } }
            journal?.note { if (step) "commit step" else "commit swallowed" }
            if (step) onBack()
            return@PredictiveBackHandler
        }
        // Повернення після скасованого жесту ще йде: дочекатися, доки воно справді зупиниться. `cancel()` лише
        // просить: скасована корутина доходить до кінця вже на наступному кадрі й, перервана посеред `seekTo`,
        // доводила перехід до нижнього екрана — уже після того, як новий жест поставив верхній на місце.
        returning[0]?.cancelAndJoin()
        returning[0] = null
        val from = top
        val previous = stack.screens[stack.screens.size - 2]
        gesturing = true
        journal?.note { "start pop ${name(from)} → ${name(previous)}: ${describe(state, depth, placed)}" }
        // Кожен жест — з усталеного верхнього екрана й нульового прогресу. Якщо перехід ще не усталився (новий
        // жест посеред повернення після скасованого), після `snapTo` композиція має кадр прибрати нижній екран
        // зі старого переходу: інакше `seekTo` того самого кадру лишав на екрані лише нижній.
        if (state.currentState != from || state.targetState != from) {
            state.snapTo(from)
            repeat(2) { withFrameNanos { } }
        }
        try {
            events.collect { event ->
                journal?.note { "progress ${event.progress} edge=${event.swipeEdge} x=${event.touchX}: ${describe(state, depth, placed)}" }
                if (!reduced && latest == from) state.seekTo(event.progress, previous)
            }
            journal?.note { "commit at ${state.fraction}${if (latest != from) ", екран уже ${name(latest)}: не знімає" else ""}" }
            if (latest == from) {
                onBack()
                // Модель могла «назад» поглинути (дія в дорозі): тоді верхній екран той самий, і перехід лишився б
                // на частці, де його відпустили. Кадр — на прийом стану моделі, ще кадр — на перекомпонування.
                repeat(2) { withFrameNanos { } }
                if (latest == from) {
                    journal?.note { "commit swallowed: екран лишився ${name(from)}, locked=$lockedNow moving=$movingNow" }
                    comeBack(from)
                    return@PredictiveBackHandler
                }
            }
            gesturing = false
        } catch (cancelled: CancellationException) {
            journal?.note { "cancel at ${state.fraction}: ${describe(state, depth, placed)}" }
            // Жест скасовано (корутина обробника вже скасована, тож повернення — в області екрана).
            comeBack(from)
            throw cancelled
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        screens.AnimatedContent(
            transitionSpec = {
                // Шар екрана — його глибина в стеку (знахідка №14): `AnimatedContent` запам'ятовує шар екрана, коли
                // той з'являється, тож шар «на один вище чи нижче за попередній» після двох переходів назад поспіль
                // давав обом екранам однаковий шар, і нижній малювався поверх верхнього.
                val layer = (depth[targetState] ?: 0).toFloat()
                if (reduced) {
                    (EnterTransition.None togetherWith ExitTransition.None).apply { targetContentZIndex = layer }
                } else {
                    slide(forward = (depth[targetState] ?: 0) >= (depth[initialState] ?: 0), layer = layer)
                }
            },
            contentKey = { it },
        ) { screen ->
            // Нижній з двох екранів (менша глибина) під час переходу притемнюється непрозорим шаром — «затухання»
            // без прозорості: тло не просвічує, а жест «назад» веде притемнення за пальцем.
            val other = if (screen == screens.targetState) screens.currentState else screens.targetState
            val lower = (depth[screen] ?: 0) < (depth[other] ?: 0)
            val dim by transition.animateFloat(
                transitionSpec = { tween(Motion.LONG, easing = FastOutSlowInEasing) },
                label = "dim",
            ) { phase -> if (phase != EnterExitState.Visible && lower && !reduced) DIM else 0f }
            // Кожен екран — на непрозорому тлі: під час зсуву нижній не просвічує крізь верхній.
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .then(
                        if (journal == null) {
                            Modifier
                        } else {
                            Modifier.onPlaced { at ->
                                val width = at.parentLayoutCoordinates?.size?.width ?: at.size.width
                                if (width > 0) placed[screen] = at.positionInRoot().x / width
                            }
                        },
                    )
                    // Тести вимірюють, де стоїть екран під жестом «назад» (знахідка №14).
                    .testTag("screen:" + (screen::class.simpleName ?: "?"))
                    .background(MaterialTheme.colorScheme.background)
                    .drawWithContent {
                        drawContent()
                        if (dim > 0f) drawRect(Color.Black.copy(alpha = dim))
                    },
            ) { content(screen) }
        }
        if (!settled || locked) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .testTag("touch-shield")
                    .pointerInput(Unit) {
                        awaitPointerEventScope {
                            while (true) {
                                awaitPointerEvent(PointerEventPass.Initial).changes.forEach { it.consume() }
                            }
                        }
                    },
            )
        }
    }
}

/** Вид екрана без параметрів (`Conversation`, а не `Conversation(node=…)`): журнал не бачить `node_id`. */
private fun name(screen: Screen): String = screen::class.simpleName ?: "?"

/**
 * Стан переходу для журналу жесту: звідки й куди, частка, напрямок, шар (глибина) і де стоїть кожен із двох
 * екранів (частка ширини; від'ємна — ліворуч).
 */
private fun describe(state: SeekableTransitionState<Screen>, depth: Map<Screen, Int>, placed: Map<Screen, Float>): String {
    val from = state.currentState
    val to = state.targetState
    val way = when {
        from == to -> "стоїть"
        (depth[to] ?: 0) >= (depth[from] ?: 0) -> "вперед"
        else -> "назад"
    }
    fun one(screen: Screen) = "${name(screen)}[шар ${depth[screen] ?: 0}, зсув ${placed[screen]?.let { "%.3f".format(it) } ?: "—"}]"
    return "${one(from)} → ${one(to)} $way частка ${"%.3f".format(state.fraction)}"
}

/** Найбільше притемнення нижнього екрана під час переходу. */
private const val DIM = 0.25f

/**
 * Вперед: новий екран наїжджає на всю ширину поверх, старий відступає на чверть. Назад: верхній з'їжджає
 * праворуч поверх нижнього, що повертається з чверті. [layer] — шар екрана, що з'являється (його глибина в стеку):
 * глибший екран завжди малюється поверх мілкішого, хоч би як кожен із них з'явився.
 */
private fun slide(forward: Boolean, layer: Float): ContentTransform {
    val spec = tween<IntOffset>(Motion.LONG, easing = FastOutSlowInEasing)
    return if (forward) {
        (slideInHorizontally(spec) { width -> width } togetherWith slideOutHorizontally(spec) { width -> -width / 4 })
            .apply { targetContentZIndex = layer }
    } else {
        (slideInHorizontally(spec) { width -> -width / 4 } togetherWith slideOutHorizontally(spec) { width -> width })
            .apply { targetContentZIndex = layer }
    }
}
