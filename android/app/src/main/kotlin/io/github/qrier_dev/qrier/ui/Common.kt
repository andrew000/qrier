package io.github.qrier_dev.qrier.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

/**
 * Тема: Material 3, світла й темна за системою, без динамічних кольорів (палітра як на десктопі;
 * docs/plan-android-app.md, п. 1).
 */
@Composable
fun QrierTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val colors = if (dark) {
        darkColorScheme(primary = Color(0xFF8AB4F8), secondary = Color(0xFF9CC4A8))
    } else {
        lightColorScheme(primary = Color(0xFF1F5FBF), secondary = Color(0xFF2E7D4F))
    }
    MaterialTheme(colorScheme = colors, content = content)
}

/**
 * Позначка для служб спеціальних можливостей: вміст чутливий (рішення власника 2026-11-17, відповідь 7). На
 * Android 14+ (API 34) система показує вузол лише службам, що оголосили себе інструментами доступності
 * (`isAccessibilityTool`); на Android 10–13 позначка не діє (ADR-0094). Тексти повідомлень, чернетка, імена й
 * мітки контактів, відбитки, вміст картки — завжди з нею.
 */
fun Modifier.sensitive(): Modifier = semantics { isSensitiveData = true }

/** Діалог лише з `SecureFlagPolicy.SecureOn` (`FLAG_SECURE`, п. 8; lint `QrierSecureDialog`). */
@Composable
fun SecureConfirm(
    text: String,
    confirm: String,
    dismiss: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onConfirm) { Text(confirm) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(dismiss) } },
        text = { Text(text) },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    )
}
