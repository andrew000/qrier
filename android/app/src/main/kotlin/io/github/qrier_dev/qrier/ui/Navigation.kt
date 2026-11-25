package io.github.qrier_dev.qrier.ui

import androidx.activity.compose.BackHandler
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.IntOffset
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
 * новому екрану не дістається — він не бачив `down`. «Назад» у цей час поглинається.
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

    LaunchedEffect(top) {
        if (state.currentState != top || state.targetState != top) {
            if (reduced || replaced) state.snapTo(top) else state.animateTo(top)
        }
        // Знахідка №14: перехід, що почався жестом (seekTo) і закінчився анімацією, лишає стан у тому самому
        // екрані; явний snapTo скидає все, що лишилося від пошуку, і наступний жест починається з нуля.
        state.snapTo(top)
        arrived = top
        onArrived(top)
    }

    val screens = rememberTransition(state, label = "screens")
    val settled = arrived == top && !gesturing

    PredictiveBackHandler(enabled = gesturing || (backPops && stack.screens.size > 1 && settled && !locked)) { events ->
        val previous = stack.screens[stack.screens.size - 2]
        gesturing = true
        // Кожен жест — з усталеного верхнього екрана й нульового прогресу (знахідка №14).
        if (state.currentState != top || state.targetState != top) state.snapTo(top)
        try {
            events.collect { event -> if (!reduced) state.seekTo(event.progress, previous) }
            onBack()
            gesturing = false
        } catch (cancelled: CancellationException) {
            // Жест скасовано: корутина обробника вже скасована, тож повернення — в області екрана.
            scope.launch {
                state.snapTo(top)
                gesturing = false
            }
            throw cancelled
        }
    }
    // Крок майстра PIN назад — без попереднього перегляду: екран той самий.
    BackHandler(enabled = !backPops && settled && !locked) { onBack() }
    // Поки перехід чи дія — «назад» поглинається (зареєстровано останнім, тож має перевагу).
    BackHandler(enabled = (arrived != top || locked) && !gesturing) {}

    Box(modifier = Modifier.fillMaxSize()) {
        screens.AnimatedContent(
            transitionSpec = {
                if (reduced) {
                    EnterTransition.None togetherWith ExitTransition.None
                } else {
                    slide(forward = (depth[targetState] ?: 0) >= (depth[initialState] ?: 0))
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

/**
 * Вперед: новий екран наїжджає на всю ширину поверх, старий відступає на чверть. Назад: верхній з'їжджає
 * праворуч поверх нижнього, що повертається з чверті.
 */
/** Найбільше притемнення нижнього екрана під час переходу. */
private const val DIM = 0.25f

private fun slide(forward: Boolean): ContentTransform {
    val spec = tween<IntOffset>(Motion.LONG, easing = FastOutSlowInEasing)
    return if (forward) {
        (slideInHorizontally(spec) { width -> width } togetherWith slideOutHorizontally(spec) { width -> -width / 4 })
            .apply { targetContentZIndex = 1f }
    } else {
        (slideInHorizontally(spec) { width -> -width / 4 } togetherWith slideOutHorizontally(spec) { width -> width })
            .apply { targetContentZIndex = -1f }
    }
}
