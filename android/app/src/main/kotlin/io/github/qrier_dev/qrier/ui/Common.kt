package io.github.qrier_dev.qrier.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyItemScope
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.ui.res.stringResource
import io.github.qrier_dev.qrier.R
import io.github.qrier_dev.qrier.ffi.SentStatus

/**
 * Позначка для служб спеціальних можливостей: вміст чутливий (рішення власника 2026-11-17, ADR-0094). На
 * Android 14+ (API 34) система показує вузол лише службам, що оголосили себе інструментами доступності
 * (`isAccessibilityTool`); на Android 10–13 позначка не діє. Тексти повідомлень, чернетка, імена й мітки
 * контактів, відбитки, вміст картки — завжди з нею.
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
        confirmButton = { TextButton(onClick = onConfirm) { Text(confirm, color = MaterialTheme.colorScheme.error) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(dismiss) } },
        text = { Text(text) },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    )
}

/** Дія у верхній панелі: значок з описом для служб доступності. */
data class BarAction(val icon: ImageVector, val label: String, val onClick: () -> Unit)

/**
 * Верхня панель кожного екрана: «назад» (якщо є куди), заголовок і підзаголовок, дії значками. Висота стала —
 * заголовок в один рядок; довгий заголовок закінчується трикрапкою, а повний текст видно на самому екрані.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QTopBar(
    title: String,
    onBack: (() -> Unit)? = null,
    subtitle: String? = null,
    leading: (@Composable () -> Unit)? = null,
    actions: List<BarAction> = emptyList(),
    menu: (@Composable () -> Unit)? = null,
    titleSensitive: Boolean = false,
) {
    TopAppBar(
        modifier = Modifier.testTag("top-bar"),
        navigationIcon = {
            if (onBack != null) {
                IconButton(onClick = onBack) { Icon(QIcons.Back, contentDescription = backLabel()) }
            }
        },
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (leading != null) {
                    leading()
                    Spacer(Modifier.width(12.dp))
                }
                Column {
                    // Довгий заголовок спершу зменшується (до 16 sp); трикрапкою може закінчитися лише ім'я контакта.
                    val style = MaterialTheme.typography.titleLarge
                    BasicText(
                        title,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        autoSize = TextAutoSize.StepBased(minFontSize = 16.sp, maxFontSize = style.fontSize),
                        style = style.copy(color = MaterialTheme.colorScheme.onSurface),
                        modifier = if (titleSensitive) Modifier.sensitive() else Modifier,
                    )
                    if (subtitle != null) {
                        Text(
                            subtitle,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        },
        actions = {
            for (action in actions) {
                IconButton(onClick = action.onClick) { Icon(action.icon, contentDescription = action.label) }
            }
            menu?.invoke()
        },
        colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
    )
}

@Composable
private fun backLabel(): String = stringResource(R.string.back)

/** Кружок з ініціалами кольору контакта (як у десктопа). */
@Composable
fun Avatar(name: String, node: String, size: Dp = 52.dp) {
    Box(
        modifier = Modifier
            .size(size)
            .background(avatarColor(node), CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            initials(name),
            color = androidx.compose.ui.graphics.Color.White,
            fontWeight = FontWeight.SemiBold,
            fontSize = (size.value * 0.36f).sp,
            maxLines = 1,
            modifier = Modifier.sensitive(),
        )
    }
}

/** Порожній стан: значок, коротке пояснення, дія. */
@Composable
fun EmptyState(icon: ImageVector, title: String, text: String, action: String? = null, onAction: () -> Unit = {}) {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            modifier = Modifier.size(88.dp).background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(40.dp))
        }
        Spacer(Modifier.height(20.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
        Spacer(Modifier.height(8.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        if (action != null) {
            Spacer(Modifier.height(20.dp))
            Button(onClick = onAction) { Text(action, textAlign = TextAlign.Center) }
        }
    }
}

/**
 * Відбиток окремою карткою: дванадцять слів великим шрифтом у три рядки по чотири (сітка 4 × 3). Шрифт зменшується, якщо рядок не
 * влазить (вузький екран, збільшений шрифт системи), — слова не обрізаються й не переносяться.
 */
@Composable
fun FingerprintCard(title: String, words: List<String>, note: String? = null) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onPrimaryContainer)
            // Сітка 4 × 3: дванадцять слів по чотири в рядку (макети 03, 08, 09).
            for (line in words.chunked(4)) {
                BasicText(
                    line.joinToString(" "),
                    maxLines = 1,
                    autoSize = TextAutoSize.StepBased(minFontSize = 12.sp, maxFontSize = 28.sp),
                    style = TextStyle(color = MaterialTheme.colorScheme.onPrimaryContainer, fontWeight = FontWeight.SemiBold),
                    modifier = Modifier.fillMaxWidth().sensitive(),
                )
            }
            if (note != null) {
                Text(note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onPrimaryContainer)
            }
        }
    }
}

/** Група налаштувань: заголовок і картка з рядками списку. */
@Composable
fun Section(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            title,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 16.dp, bottom = 8.dp, top = 8.dp),
        )
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        ) {
            Column(content = content)
        }
    }
}

@Composable
fun SectionDivider() = HorizontalDivider(modifier = Modifier.padding(start = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)

/** Значок статусу власного повідомлення (як у десктопа: ○ ✓ ✓✓ ⊘). Зміна статусу — плавна. */
@Composable
fun StatusIcon(
    status: SentStatus,
    tint: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier,
    delivered: androidx.compose.ui.graphics.Color = LocalQrierColors.current.delivered,
) {
    val colors = LocalQrierColors.current
    val reduced = LocalReducedMotion.current
    AnimatedContent(
        targetState = status,
        transitionSpec = { fadeIn(Motion.spec(Motion.MEDIUM, reduced)) togetherWith fadeOut(Motion.spec(Motion.MEDIUM, reduced)) },
        label = "status",
        modifier = modifier,
    ) { current ->
        val (icon, color, label) = when (current) {
            SentStatus.QUEUED -> Triple(QIcons.Clock, tint, R.string.status_queued)
            SentStatus.WITH_COURIERS -> Triple(QIcons.Check, tint, R.string.status_couriers)
            SentStatus.DELIVERED -> Triple(QIcons.DoubleCheck, delivered, R.string.status_delivered)
            SentStatus.EXPIRED -> Triple(QIcons.Expired, colors.danger, R.string.status_expired)
        }
        Icon(icon, contentDescription = stringResource(label), tint = color, modifier = Modifier.size(16.dp))
    }
}

/** Заглушка рядка: того самого розміру, що справжній, — розмітка не стрибає, коли дані приходять. */
@Composable
fun SkeletonBlock(width: Dp, height: Dp, shape: androidx.compose.ui.graphics.Shape = RoundedCornerShape(6.dp)) {
    Box(modifier = Modifier.size(width, height).background(MaterialTheme.colorScheme.surfaceContainerHigh, shape))
}

/** Поява, зникнення й переставляння елемента списку — у межах [Motion] (150–250 мс; без анімацій — миттєво). */
@Composable
fun Modifier.animated(scope: LazyItemScope): Modifier {
    val reduced = LocalReducedMotion.current
    return with(scope) {
        if (reduced) {
            animateItem(fadeInSpec = null, placementSpec = null, fadeOutSpec = null)
        } else {
            animateItem(
                fadeInSpec = Motion.spec(Motion.MEDIUM, false),
                placementSpec = Motion.spec(Motion.MEDIUM, false),
                fadeOutSpec = Motion.spec(Motion.SHORT, false),
            )
        }
    }
}
