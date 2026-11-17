package io.github.qrier_dev.qrier.ui

import android.provider.Settings
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

/**
 * Палітра застосунку — та сама, що в десктопа (`qrier-desktop/src/ui/theme.rs`): синій акцент, власні світла й
 * темна теми, без динамічних кольорів системи (Material You вимкнено). Кольори розмови, яких немає в схемі
 * Material 3, — тут.
 */
@Immutable
data class QrierColors(
    val accent: Color,
    val onAccent: Color,
    val chat: Color,
    val own: Color,
    val onOwn: Color,
    val ownMuted: Color,
    val other: Color,
    val onOther: Color,
    val muted: Color,
    val delivered: Color,
    val danger: Color,
    val warning: Color,
    val line: Color,
)

val LightQrier = QrierColors(
    accent = Color(0xFF3390EC),
    onAccent = Color.White,
    chat = Color(0xFFE6EBEE),
    own = Color(0xFF3390EC),
    onOwn = Color.White,
    ownMuted = Color(0xFFD6E8FB),
    other = Color.White,
    onOther = Color(0xFF1F2328),
    muted = Color(0xFF707579),
    delivered = Color(0xFF4FAE4E),
    danger = Color(0xFFD93B36),
    warning = Color(0xFFFFF3D6),
    line = Color(0xFFDADCE0),
)

val DarkQrier = QrierColors(
    accent = Color(0xFF5288C1),
    onAccent = Color.White,
    chat = Color(0xFF0E1621),
    own = Color(0xFF2B5278),
    onOwn = Color(0xFFF0F2F5),
    ownMuted = Color(0xFFA9C2DC),
    other = Color(0xFF182533),
    onOther = Color(0xFFF0F2F5),
    muted = Color(0xFF708499),
    delivered = Color(0xFF6AC7FF),
    danger = Color(0xFFEF5350),
    warning = Color(0xFF3A2F14),
    line = Color(0xFF0B1219),
)

private val LightScheme = lightColorScheme(
    primary = LightQrier.accent,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD6E8FB),
    onPrimaryContainer = Color(0xFF0B3B6B),
    secondary = Color(0xFF4FA9D8),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE3F0FA),
    onSecondaryContainer = Color(0xFF0B3B6B),
    background = Color.White,
    onBackground = Color(0xFF1F2328),
    surface = Color.White,
    onSurface = Color(0xFF1F2328),
    surfaceVariant = Color(0xFFF1F1F3),
    onSurfaceVariant = Color(0xFF707579),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF7F8F9),
    surfaceContainer = Color(0xFFF1F2F4),
    surfaceContainerHigh = Color(0xFFEBECEE),
    surfaceContainerHighest = Color(0xFFE4E6E8),
    outline = Color(0xFFC4C7CB),
    outlineVariant = Color(0xFFDADCE0),
    error = LightQrier.danger,
    onError = Color.White,
    errorContainer = Color(0xFFFDE2E1),
    onErrorContainer = Color(0xFF6B1210),
)

private val DarkScheme = darkColorScheme(
    primary = DarkQrier.accent,
    onPrimary = Color.White,
    primaryContainer = Color(0xFF2B5278),
    onPrimaryContainer = Color(0xFFE3EEFA),
    secondary = Color(0xFF6AC7FF),
    onSecondary = Color(0xFF0E1621),
    secondaryContainer = Color(0xFF203247),
    onSecondaryContainer = Color(0xFFE3EEFA),
    background = Color(0xFF17212B),
    onBackground = Color(0xFFF0F2F5),
    surface = Color(0xFF17212B),
    onSurface = Color(0xFFF0F2F5),
    surfaceVariant = Color(0xFF202B36),
    onSurfaceVariant = Color(0xFF708499),
    surfaceContainerLowest = Color(0xFF0E1621),
    surfaceContainerLow = Color(0xFF151E28),
    surfaceContainer = Color(0xFF1C2733),
    surfaceContainerHigh = Color(0xFF202B36),
    surfaceContainerHighest = Color(0xFF26323F),
    outline = Color(0xFF3B4A5A),
    outlineVariant = Color(0xFF26323F),
    error = DarkQrier.danger,
    onError = Color.White,
    errorContainer = Color(0xFF4A1A19),
    onErrorContainer = Color(0xFFFDE2E1),
)

val LocalQrierColors = staticCompositionLocalOf { LightQrier }

/** Чи вимкнено анімації в системі («Масштаб тривалості анімації» = 0): тоді всі переходи миттєві. */
val LocalReducedMotion = staticCompositionLocalOf { false }

@Composable
fun QrierTheme(dark: Boolean = isSystemInDarkTheme(), reducedMotion: Boolean? = null, content: @Composable () -> Unit) {
    val context = LocalContext.current
    val reduced = reducedMotion ?: runCatching {
        Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
    }.getOrDefault(false)
    CompositionLocalProvider(
        LocalQrierColors provides if (dark) DarkQrier else LightQrier,
        LocalReducedMotion provides reduced,
    ) {
        MaterialTheme(colorScheme = if (dark) DarkScheme else LightScheme, content = content)
    }
}

/** Тривалості анімацій: 150–250 мс, стандартна крива Material; за вимкнених анімацій — миттєво. */
object Motion {
    const val SHORT = 150
    const val MEDIUM = 200
    const val LONG = 250

    @Composable
    fun <T> spec(duration: Int = MEDIUM): FiniteAnimationSpec<T> = spec(duration, LocalReducedMotion.current)

    /** Те саме поза composable-контекстом (наприклад, у `transitionSpec`). */
    fun <T> spec(duration: Int, reduced: Boolean): FiniteAnimationSpec<T> =
        if (reduced) snap() else tween(duration, easing = FastOutSlowInEasing)
}

/** Колір кружка за `node_id`: той самий контакт — той самий колір (як `avatar_color` десктопа). */
fun avatarColor(nodeHex: String): Color {
    val set = listOf(
        Color(0xFFE17176), Color(0xFFF39D50), Color(0xFF9B7FE0), Color(0xFF55B55D),
        Color(0xFF4FA9D8), Color(0xFF5288C1), Color(0xFFE07AB4),
    )
    val sum = nodeHex.toByteArray(Charsets.UTF_8).fold(0) { acc, b -> acc + (b.toInt() and 0xFF) }
    return set[sum % set.size]
}

/** Ініціали: перші літери двох перших слів назви, великими (як `format::initials` десктопа). */
fun initials(name: String): String =
    name.split(Regex("\\s+")).filter { it.isNotEmpty() }.take(2)
        // Перший символ Unicode (не перша половина сурогатної пари), як `chars().next()` у Rust.
        .joinToString("") { String(Character.toChars(it.codePointAt(0))).uppercase() }
