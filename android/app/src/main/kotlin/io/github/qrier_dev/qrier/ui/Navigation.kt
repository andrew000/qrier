package io.github.qrier_dev.qrier.ui

import androidx.activity.compose.PredictiveBackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.SeekableTransitionState
import androidx.compose.animation.core.rememberTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.unit.IntOffset
import kotlinx.coroutines.launch
import kotlin.coroutines.cancellation.CancellationException

/**
 * Перехід між екранами стеку: зсув із затуханням, «назад» — у зворотний бік, [Motion.LONG] мс. Системний жест
 * «назад» із попереднім переглядом (Android 13+, `enableOnBackInvokedCallback`) веде той самий перехід за
 * пальцем: відпустили — екран знімається, скасували — повертається.
 *
 * Без переходу (миттєво): за вимкнених у системі анімацій і коли стек замінено цілком (розблокування,
 * блокування, створення, знищення профілю) — екран, що йде, не має показувати дані профілю ні мить довше.
 */
@Composable
fun ScreenHost(stack: ScreenStack, onBack: () -> Unit, content: @Composable (Screen) -> Unit) {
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

    LaunchedEffect(top) {
        if (state.currentState != top || state.targetState != top) {
            if (reduced || replaced) state.snapTo(top) else state.animateTo(top)
        }
    }

    PredictiveBackHandler(enabled = stack.screens.size > 1) { events ->
        val previous = stack.screens[stack.screens.size - 2]
        try {
            events.collect { event -> if (!reduced) state.seekTo(event.progress, previous) }
            onBack()
        } catch (cancelled: CancellationException) {
            // Жест скасовано: корутина обробника вже скасована, тож повернення — в області екрана.
            scope.launch { state.snapTo(top) }
            throw cancelled
        }
    }

    rememberTransition(state, label = "screens").AnimatedContent(
        transitionSpec = {
            if (reduced) {
                EnterTransition.None togetherWith ExitTransition.None
            } else {
                val forward = (depth[targetState] ?: 0) >= (depth[initialState] ?: 0)
                slide(forward)
            }
        },
        contentKey = { it },
    ) { screen -> content(screen) }
}

private fun slide(forward: Boolean): ContentTransform {
    val spec = tween<IntOffset>(Motion.LONG, easing = FastOutSlowInEasing)
    val fade = tween<Float>(Motion.LONG, easing = FastOutSlowInEasing)
    val direction = if (forward) 1 else -1
    return (slideInHorizontally(spec) { width -> direction * width / 4 } + fadeIn(fade)) togetherWith
        (slideOutHorizontally(spec) { width -> -direction * width / 4 } + fadeOut(fade))
}
