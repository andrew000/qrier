package io.github.qrier_dev.qrier.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect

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
 * Власна панель цифр: без `TextField` і системної клавіатури, порядок сталий (`1 2 3 / 4 5 6 / 7 8 9 / ⌫ 0 ✓`).
 *
 * **Служби спеціальних можливостей не бачать нічого** (рішення власника 2026-11-17, відповідь 7 до плану):
 * `clearAndSetSemantics {}` прибирає з дерева семантики і кнопки, і крапки, тож екранний читач не озвучує ні
 * цифр, ні їхньої кількості, а служба не може прочитати чи натиснути панель. Застосунок свідомо недоступний для
 * користувачів екранних читачів. Без вібрації й звуку натискань.
 */
@Composable
fun PinPad(
    buffer: PinBuffer,
    minLength: Int,
    enabled: Boolean,
    onSubmit: (ByteArray) -> Unit,
    modifier: Modifier = Modifier,
) {
    // Активність зупинено (екран згорнуто чи погашено): введене стирається.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { buffer.wipe() }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clearAndSetSemantics {},
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Dots(buffer.length)
        val rows = listOf(listOf("1", "2", "3"), listOf("4", "5", "6"), listOf("7", "8", "9"), listOf("⌫", "0", "✓"))
        for (row in rows) {
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp), modifier = Modifier.padding(vertical = 6.dp)) {
                for (key in row) {
                    val active = when (key) {
                        "✓" -> enabled && buffer.length >= minLength
                        "⌫" -> enabled && buffer.length > 0
                        else -> enabled
                    }
                    FilledTonalButton(
                        onClick = {
                            when (key) {
                                "⌫" -> buffer.erase()
                                "✓" -> onSubmit(buffer.take())
                                else -> buffer.append(key.toInt())
                            }
                        },
                        enabled = active,
                        modifier = Modifier.size(width = 88.dp, height = 64.dp),
                    ) {
                        Text(key, fontSize = 24.sp, textAlign = TextAlign.Center)
                    }
                }
            }
        }
    }
}

@Composable
private fun Dots(count: Int) {
    Box(modifier = Modifier.height(40.dp), contentAlignment = Alignment.Center) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val shown = count.coerceAtMost(MAX_DOTS)
            repeat(shown) {
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .background(MaterialTheme.colorScheme.primary, CircleShape),
                )
            }
            if (count > MAX_DOTS) {
                Box(modifier = Modifier.width(4.dp))
                Text("+${count - MAX_DOTS}", color = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

private const val MAX_DOTS = 16
