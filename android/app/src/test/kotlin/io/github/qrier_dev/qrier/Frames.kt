package io.github.qrier_dev.qrier

import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import io.github.qrier_dev.qrier.ui.Actions
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.UiState

/** Ширина, висота й шрифт одного «телефона» в знімку. */
data class Variant(val width: Dp, val height: Dp, val fontScale: Float) {
    val landscape: Boolean get() = width > height
    val label: String get() = "${width.value.toInt()}×${height.value.toInt()} dp · ${"%.1f".format(fontScale).replace('.', ',')}×"
}

/** Вузький телефон і S21/S25 у портреті, звичайний і збільшений (1,3×) шрифт. */
val VARIANTS = listOf(
    Variant(360.dp, 800.dp, 1.0f),
    Variant(360.dp, 800.dp, 1.3f),
    Variant(412.dp, 915.dp, 1.0f),
    Variant(412.dp, 915.dp, 1.3f),
)

/** Ті самі телефони в альбомній орієнтації. */
val LANDSCAPE = listOf(
    Variant(800.dp, 360.dp, 1.3f),
    Variant(915.dp, 412.dp, 1.0f),
)

/**
 * Підставні системні відступи (dp). Портрет: рядок стану з вирізом камери вгорі, смужка жестів унизу.
 * Альбомна: виріз камери — ліворуч, рядок стану вужчий. Клавіатура — нижче за висоту екрана.
 */
data class FakeInsets(val status: Dp, val cutoutLeft: Dp, val gestures: Dp, val keyboard: Dp) {
    companion object {
        val PORTRAIT = FakeInsets(status = 36.dp, cutoutLeft = 0.dp, gestures = 24.dp, keyboard = 300.dp)
        val LANDSCAPE = FakeInsets(status = 24.dp, cutoutLeft = 36.dp, gestures = 24.dp, keyboard = 200.dp)

        fun of(landscape: Boolean) = if (landscape) LANDSCAPE else PORTRAIT
    }
}

/**
 * Один «телефон»: застосунок у рамці заданого розміру й масштабу шрифту. Рядок стану з вирізом камери, смужку
 * жестів і клавіатуру намальовано поверх — там, де їх малює система; відступи під них застосунок бере зі
 * справжніх `WindowInsets` вікна (див. [dispatchInsets]).
 */
@Composable
fun Phone(variant: Variant, dark: Boolean, state: UiState, local: Local, keyboard: Boolean, tag: String? = null) {
    val density = LocalDensity.current
    val insets = FakeInsets.of(variant.landscape)
    Box(
        modifier = Modifier
            .requiredSize(variant.width, variant.height)
            .clipToBounds()
            .then(if (tag != null) Modifier.testTag(tag) else Modifier),
    ) {
        CompositionLocalProvider(LocalDensity provides Density(density.density, variant.fontScale)) {
            QrierTheme(dark = dark, reducedMotion = true) { QrierApp(state, local, object : Actions {}) }
        }
        val bar = if (dark) Color(0x66000000) else Color(0x22000000)
        Box(Modifier.fillMaxWidth().height(insets.status).background(bar), contentAlignment = Alignment.Center) {
            if (!variant.landscape) Box(Modifier.size(14.dp).background(Color.Black, CircleShape))
        }
        if (variant.landscape) {
            Box(Modifier.width(insets.cutoutLeft).fillMaxHeight().background(bar), contentAlignment = Alignment.Center) {
                Box(Modifier.size(14.dp).background(Color.Black, CircleShape))
            }
        }
        Box(Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(if (keyboard) insets.keyboard else insets.gestures)) {
            if (keyboard) {
                Box(Modifier.fillMaxWidth().height(insets.keyboard).background(if (dark) Color(0xFF2B2B2B) else Color(0xFFD5D8DC)), contentAlignment = Alignment.Center) {
                    Text("клавіатура", color = Color(0xFF808080), fontSize = 14.sp)
                }
            } else {
                Box(Modifier.align(Alignment.Center).size(108.dp, 4.dp).background(Color(0x99808080), RoundedCornerShape(2.dp)))
            }
        }
    }
}

/** Кілька «телефонів» поруч із підписами — один знімок на екран і тему. */
@Composable
fun Phones(dark: Boolean, state: UiState, local: Local, keyboard: Boolean, variants: List<Variant> = VARIANTS) {
    Row(
        modifier = Modifier.background(if (dark) Color(0xFF111111) else Color(0xFFF0F0F0)).padding(16.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        for ((index, variant) in variants.withIndex()) {
            Column {
                Text(variant.label, color = Color(0xFF808080), fontSize = 14.sp, modifier = Modifier.width(variant.width).padding(bottom = 8.dp))
                Box(Modifier.background(Color.Black, RoundedCornerShape(4.dp)).padding(1.dp)) {
                    Phone(variant, dark, state, local, keyboard, tag = "phone-$index")
                }
            }
        }
    }
}

/**
 * Віддає вікну підставні системні відступи ([FakeInsets]): рядок стану й виріз камери, смужку жестів, за
 * потреби — клавіатуру. Compose читає їх так само, як на телефоні, тож `Scaffold`, `safeDrawing` й `imePadding`
 * працюють справжнім кодом.
 */
fun dispatchInsets(activity: ComponentActivity, keyboard: Boolean, landscape: Boolean = false) {
    val fake = FakeInsets.of(landscape)
    val content = activity.findViewById<ViewGroup>(android.R.id.content)
    val px = { dp: Dp -> (dp.value * activity.resources.displayMetrics.density).toInt() }
    val cutout = if (landscape) Insets.of(px(fake.cutoutLeft), 0, 0, 0) else Insets.of(0, px(fake.status), 0, 0)
    val insets = WindowInsetsCompat.Builder()
        .setInsets(WindowInsetsCompat.Type.statusBars(), Insets.of(0, px(fake.status), 0, 0))
        .setInsets(WindowInsetsCompat.Type.displayCutout(), cutout)
        .setInsets(WindowInsetsCompat.Type.navigationBars(), Insets.of(0, 0, 0, px(fake.gestures)))
        .setInsets(WindowInsetsCompat.Type.ime(), Insets.of(0, 0, 0, if (keyboard) px(fake.keyboard) else 0))
        .setVisible(WindowInsetsCompat.Type.ime(), keyboard)
        .build()
    for (index in 0 until content.childCount) ViewCompat.dispatchApplyWindowInsets(content.getChildAt(index), insets)
}
