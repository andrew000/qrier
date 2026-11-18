package io.github.qrier_dev.qrier.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.keyframes
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.min
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import kotlin.math.roundToInt

/**
 * Буфер PIN поза станом Compose (docs/plan-android-app.md, п. 3). Стан Compose знає лише кількість цифр
 * ([length]); самі цифри — у [ByteArray], який:
 * - затирається, коли росте (старий масив — `fill(0)`);
 * - віддається викликачу копією точної довжини ([take]), а сам одразу затирається;
 * - затирається на `onStop` активності ([wipe]).
 *
 * `String` для PIN не створюється ніде (lint `QrierPinString`).
 */
class PinBuffer {
    private var bytes = ByteArray(INITIAL)
    var length by mutableIntStateOf(0)
        private set

    fun append(digit: Int) {
        require(digit in 0..9)
        if (length == bytes.size) {
            val grown = bytes.copyOf(bytes.size * 2)
            bytes.fill(0)
            bytes = grown
        }
        bytes[length] = ('0'.code + digit).toByte()
        length += 1
    }

    fun erase() {
        if (length > 0) {
            length -= 1
            bytes[length] = 0
        }
    }

    /** Копія введеного (ASCII-цифри); буфер після цього порожній і затертий. Копію затирає викликач. */
    fun take(): ByteArray {
        val pin = bytes.copyOf(length)
        wipe()
        return pin
    }

    fun wipe() {
        bytes.fill(0)
        length = 0
    }

    private companion object {
        const val INITIAL = 16
    }
}

/**
 * Розкладка екранів PIN (розблокування, створення, додатковий PIN). Портрет: угорі — заголовок, підказка, рядок
 * крапок і рядок помилки; панель цифр — по центру нижньої половини. Альбомна орієнтація (ширина більша за
 * висоту): те саме ліворуч, панель — праворуч, щоб чотири ряди кнопок влізли за висотою.
 *
 * **Служби спеціальних можливостей не бачать нічого** (рішення власника 2026-11-17, ADR-0094): уся розкладка —
 * `clearAndSetSemantics {}`, тож ні цифри, ні крапки, ні їхня кількість не озвучуються й не читаються, а служба
 * не може натиснути панель. Висота рядка крапок і рядка помилки стала: розмітка не стрибає ні від кількості
 * цифр, ні від помилки. Неправильний PIN — рядок крапок тремтить ([failures] змінилося).
 */
@Composable
fun PinLayout(
    title: String,
    prompt: String,
    buffer: PinBuffer,
    minLength: Int,
    enabled: Boolean,
    error: String?,
    failures: Int,
    onSubmit: (ByteArray) -> Unit,
    modifier: Modifier = Modifier,
    footer: @Composable () -> Unit = {},
) {
    // Активність зупинено (екран згорнуто чи погашено): введене стирається.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { buffer.wipe() }
    BoxWithConstraints(modifier = modifier.fillMaxSize().clearAndSetSemantics {}) {
        val landscape = maxWidth > maxHeight
        val promptText: @Composable () -> Unit = {
            Text(
                prompt,
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
        val dotsAndError: @Composable () -> Unit = {
            Dots(buffer.length, failures)
            // Рядок помилки займає місце завжди: поява тексту нічого не зсуває.
            Box(modifier = Modifier.height(ERROR_HEIGHT).fillMaxWidth().testTag("pin-error"), contentAlignment = Alignment.Center) {
                if (error != null) {
                    Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                }
            }
        }
        val info: @Composable (Modifier) -> Unit = { infoModifier ->
            Column(
                modifier = infoModifier.padding(horizontal = 24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = if (landscape) Arrangement.Top else Arrangement.Center,
            ) {
                Text(title, style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
                Spacer(Modifier.height(8.dp))
                if (landscape) {
                    // Альбомна: висоти мало, тож крапки й помилка — одразу під заголовком, завжди на екрані;
                    // пояснення — під ними (його можна прокрутити).
                    dotsAndError()
                    promptText()
                } else {
                    promptText()
                    Spacer(Modifier.height(24.dp))
                    dotsAndError()
                }
            }
        }
        if (landscape) {
            Row(modifier = Modifier.fillMaxSize(), verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f).fillMaxHeight(), horizontalAlignment = Alignment.CenterHorizontally) {
                    info(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()))
                    footer()
                }
                Box(modifier = Modifier.weight(1f).fillMaxHeight(), contentAlignment = Alignment.Center) {
                    Keypad(buffer, minLength, enabled, onSubmit)
                }
            }
        } else {
            Column(modifier = Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
                info(Modifier.weight(1f).fillMaxWidth())
                Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                    Keypad(buffer, minLength, enabled, onSubmit)
                }
                footer()
            }
        }
    }
}

/** Рядок крапок: скільки цифр введено, без самих цифр. Висота стала. */
@Composable
private fun Dots(count: Int, failures: Int) {
    val shake = remember { Animatable(0f) }
    val reduced = LocalReducedMotion.current
    LaunchedEffect(failures) {
        if (failures > 0 && !reduced) {
            shake.snapTo(0f)
            shake.animateTo(
                0f,
                keyframes {
                    durationMillis = Motion.LONG
                    -12f at 30
                    12f at 80
                    -8f at 130
                    6f at 180
                    -2f at 220
                },
            )
        }
    }
    Box(
        modifier = Modifier
            .height(24.dp)
            .fillMaxWidth()
            .offset { IntOffset(shake.value.dp.roundToPx(), 0) }
            .testTag("pin-dots"),
        contentAlignment = Alignment.Center,
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            val shown = maxOf(MIN_DOTS, count.coerceAtMost(MAX_DOTS))
            repeat(shown) { index ->
                val filled = index < count
                Box(
                    modifier = Modifier
                        .size(14.dp)
                        .background(
                            if (filled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                            CircleShape,
                        ),
                )
            }
            if (count > MAX_DOTS) {
                Text("+${count - MAX_DOTS}", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge)
            }
        }
    }
}

/**
 * Власна панель цифр: без `TextField` і системної клавіатури, порядок сталий (`1 2 3 / 4 5 6 / 7 8 9 / ⌫ 0 ✓`).
 * Кнопки круглі й великі: до 80 dp, менші на вузькому екрані. Натискання — легке стискання кнопки. Без вібрації
 * й звуку.
 */
@Composable
private fun Keypad(buffer: PinBuffer, minLength: Int, enabled: Boolean, onSubmit: (ByteArray) -> Unit) {
    BoxWithConstraints(contentAlignment = Alignment.Center) {
        // Розмір кнопки — за шириною й висотою місця (4 ряди, 3 проміжки й поле 16 dp), від 48 до 80 dp.
        val key = min(min(80.dp, (maxWidth - 64.dp) / 3), (maxHeight - 52.dp) / 4).coerceAtLeast(48.dp)
        val gap = 16.dp
        Column(verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            val rows = listOf(listOf("1", "2", "3"), listOf("4", "5", "6"), listOf("7", "8", "9"), listOf("⌫", "0", "✓"))
            for (row in rows) {
                Row(horizontalArrangement = Arrangement.spacedBy(gap)) {
                    for (label in row) {
                        val active = when (label) {
                            "✓" -> enabled && buffer.length >= minLength
                            "⌫" -> enabled && buffer.length > 0
                            else -> enabled
                        }
                        Key(label, key, active, Modifier.testTag("pin-key-$label")) {
                            when (label) {
                                "⌫" -> if (enabled) buffer.erase()
                                // Повторний «✓» у тому самому кадрі бачить уже порожній буфер — нічого не надсилає.
                                "✓" -> if (enabled && buffer.length >= minLength) onSubmit(buffer.take())
                                else -> if (enabled) buffer.append(label.toInt())
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Key(label: String, size: androidx.compose.ui.unit.Dp, enabled: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.9f else 1f, Motion.spec(Motion.SHORT), label = "key")
    FilledTonalButton(
        onClick = onClick,
        enabled = enabled,
        shape = CircleShape,
        interactionSource = interaction,
        contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp),
        modifier = modifier.size(size).scale(scale),
    ) {
        when (label) {
            "⌫" -> Icon(QIcons.Backspace, contentDescription = null, modifier = Modifier.size(28.dp))
            "✓" -> Icon(QIcons.Done, contentDescription = null, modifier = Modifier.size(30.dp))
            else -> Text(label, fontSize = 30.sp, textAlign = TextAlign.Center)
        }
    }
}

/** Кнопка внизу екрана PIN (наприклад, «Діагностика»): місце під неї стале. */
@Composable
fun PinFooterButton(text: String, onClick: () -> Unit) {
    Box(modifier = Modifier.fillMaxWidth().height(56.dp).padding(bottom = 8.dp), contentAlignment = Alignment.Center) {
        TextButton(onClick = onClick) { Text(text) }
    }
}

private const val MAX_DOTS = 12

/** Рядок помилки: два рядки за шрифту 1,3× (найдовші тексти помилок PIN), тож поява тексту нічого не зсуває. */
private val ERROR_HEIGHT = 60.dp
/** Порожній рядок показує стільки «гнізд», скільки цифр мінімум, — довжина не розкривається, а місце стале. */
private const val MIN_DOTS = 6
