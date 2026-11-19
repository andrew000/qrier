package io.github.qrier_dev.qrier.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringArrayResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.qrier_dev.qrier.R
import io.github.qrier_dev.qrier.ffi.FailureReason
import io.github.qrier_dev.qrier.ffi.Meeting
import kotlinx.coroutines.delay

/** Дозвіл, про який застосунок просить з екраном пояснення (ADR-0097, п. 5). */
enum class PermissionKind { NOTIFICATIONS, LOCAL_NETWORK }

/**
 * Стан телефона поза профілем: мережа, дозволи, обмеження у фоні. Дає активність (система), а не місток.
 *
 * @property deafAfterMs через скільки мілісекунд після відчинення воріт без власного анонсу показувати підказку.
 */
data class Device(
    val net: io.github.qrier_dev.qrier.node.NetState = io.github.qrier_dev.qrier.node.NetState(),
    val notifications: Boolean = true,
    val batteryOptimized: Boolean = false,
    val backgroundRestricted: Boolean = false,
    /** Час `SystemClock.elapsedRealtime()`, щоб рахувати 20 с до підказки. */
    val now: Long = 0,
)

/** Чого бракує мережі, якщо вона не працює: текст смуги; `null` — усе гаразд. */
@androidx.annotation.StringRes
fun netProblem(device: Device): Int? = when {
    !device.net.running -> R.string.net_not_running
    !device.net.permitted -> R.string.net_no_permission
    !device.net.wifi -> R.string.net_no_wifi
    else -> null
}

/** Смуга «чого бракує» над розмовами: дотик — «Вузли поруч». */
@Composable
fun NetBanner(device: Device, onClick: () -> Unit) {
    val problem = netProblem(device) ?: return
    Surface(color = MaterialTheme.colorScheme.secondaryContainer, modifier = Modifier.fillMaxWidth().clickable(onClick = onClick).testTag("net-banner")) {
        Row(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(QIcons.Info, contentDescription = null, tint = MaterialTheme.colorScheme.onSecondaryContainer)
            Spacer(Modifier.size(12.dp))
            Text(stringResource(problem), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSecondaryContainer)
        }
    }
}

/** Пояснення перед системним запитом дозволу. «Не зараз» — застосунок працює далі й каже, чого бракує. */
@Composable
fun PermissionScreen(kind: PermissionKind, actions: Actions) {
    val (title, text, without) = when (kind) {
        PermissionKind.NOTIFICATIONS -> Triple(R.string.permission_notifications_title, R.string.permission_notifications_text, R.string.permission_notifications_without)
        PermissionKind.LOCAL_NETWORK -> Triple(R.string.permission_network_title, R.string.permission_network_text, R.string.permission_network_without)
    }
    Column(
        modifier = Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(24.dp))
        Icon(if (kind == PermissionKind.NOTIFICATIONS) QIcons.Bell else QIcons.Wifi, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(56.dp))
        Text(stringResource(title), style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
        Text(stringResource(text), style = MaterialTheme.typography.bodyLarge)
        Text(stringResource(without), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(8.dp))
        Button(onClick = { actions.requestPermission(kind) }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
            Text(stringResource(R.string.permission_allow))
        }
        TextButton(onClick = { actions.permissionDone(kind) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.permission_later))
        }
    }
}

/** Скільки після відчинення воріт чекати власного анонсу, перш ніж показати підказку (як на десктопі, ADR-0084). */
const val DEAF_AFTER_MS = 20_000L

/** Підказка «не чує власного оголошення»: ворота відчинено ≥ 20 с, а транспорт не чув жодного анонсу. */
fun deaf(state: UiState, device: Device, now: Long): Boolean {
    val opened = device.net.openedAt ?: return false
    return device.net.open && state.discovery == false && now - opened >= DEAF_AFTER_MS
}

/**
 * «Вузли поруч»: чого бракує мережі (і кнопка дозволу), підказка, якщо телефон не чує власного анонсу, чесний рядок
 * про локальні адреси, хто видно зараз і нещодавні зустрічі. Перечитується кожні 2 с, поки екран відкрито.
 */
@Composable
fun NearbyScreen(state: UiState, local: Local, actions: Actions) {
    var now by remember { mutableStateOf(local.elapsed()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(TICK_MS)
            now = local.elapsed()
            actions.refresh()
        }
    }
    val device = local.device
    Page(topBar = { QTopBar(stringResource(R.string.nearby_title), onBack = { actions.back() }) }) { padding ->
        ScrollBody(padding) {
            netProblem(device)?.let { problem ->
                Section(stringResource(R.string.net_status)) {
                    Text(stringResource(problem), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp).testTag("net-problem"))
                    if (!device.net.permitted) {
                        Button(onClick = { actions.requestPermission(PermissionKind.LOCAL_NETWORK) }, modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp).fillMaxWidth().heightIn(min = 48.dp)) {
                            Text(stringResource(R.string.net_give_permission))
                        }
                    }
                }
            }
            if (deaf(state, device, now)) {
                var more by remember { mutableStateOf(false) }
                Section(stringResource(R.string.net_status)) {
                    Text(stringResource(R.string.net_deaf), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp).testTag("net-deaf"))
                    if (more) {
                        stringArrayResource(R.array.net_deaf_steps).forEachIndexed { index, step ->
                            Text("${index + 1}. $step", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 8.dp))
                        }
                    }
                    TextButton(onClick = { more = !more }, modifier = Modifier.padding(start = 8.dp, bottom = 8.dp)) {
                        Text(stringResource(if (more) R.string.net_deaf_less else R.string.net_deaf_more))
                    }
                }
            }
            Text(stringResource(R.string.nearby_note), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val nearby = state.nearby
            Section(stringResource(R.string.nearby_now)) {
                if (nearby == null || nearby.peers.isEmpty()) {
                    Text(stringResource(R.string.nearby_none), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp))
                } else {
                    nearby.peers.forEachIndexed { index, peer ->
                        if (index > 0) SectionDivider()
                        ListItem(
                            headlineContent = {
                                Text(stringResource(if (peer.outside) R.string.nearby_outside else R.string.nearby_found, Clock.hm(peer.since)))
                            },
                            supportingContent = when {
                                // Видно, але правило «лише своя підмережа» не дозволяє з'єднання (ADR-0088).
                                peer.outside -> { { Text(stringResource(R.string.nearby_outside_why), modifier = Modifier.testTag("peer-outside")) } }
                                else -> peer.lastMeeting?.let { meeting -> { Text(meetingText(meeting)) } }
                            },
                            leadingContent = { Icon(QIcons.Wifi, contentDescription = null) },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                    }
                }
            }
            if (nearby != null && nearby.recent.isNotEmpty()) {
                Section(stringResource(R.string.nearby_recent)) {
                    nearby.recent.forEachIndexed { index, meeting ->
                        if (index > 0) SectionDivider()
                        Text(meetingText(meeting), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp))
                    }
                }
            }
            if (nearby != null && (nearby.connectFailures > 0u || nearby.largeDeferred > 0u)) {
                Section(stringResource(R.string.nearby_counters)) {
                    val failures = nearby.connectFailures.toInt()
                    Text(stringResource(R.string.nearby_failures, failures, stringResource(Ukrainian.times(failures))), modifier = Modifier.padding(start = 16.dp, top = 16.dp, end = 16.dp).testTag("failures"))
                    nearby.lastFailure?.let { reason ->
                        Text(
                            stringResource(R.string.nearby_last_failure, stringResource(failureText(reason))),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(start = 16.dp, top = 4.dp, end = 16.dp).testTag("last-failure"),
                        )
                    }
                    Text(stringResource(R.string.nearby_deferred, nearby.largeDeferred.toInt()), modifier = Modifier.padding(16.dp))
                }
            }
            Text(stringResource(R.string.network_local_only), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("local-only"))
        }
    }
}

/** Відмінювання українською, незалежне від мови системи. */
object Ukrainian {
    /** «раз» / «рази» / «разів» за числом: 1, 21 — раз; 2–4, 22–24 — рази; 11–14 і решта — разів. */
    fun times(n: Int): Int {
        val rem100 = n % 100
        return when {
            n % 10 == 1 && rem100 != 11 -> R.string.times_one
            n % 10 in 2..4 && rem100 !in 12..14 -> R.string.times_few
            else -> R.string.times_many
        }
    }
}

/** Причина невдалого з'єднання, без адрес. */
private fun failureText(reason: FailureReason): Int = when (reason) {
    FailureReason.TIMED_OUT -> R.string.failure_timed_out
    FailureReason.REFUSED -> R.string.failure_refused
    FailureReason.OUTSIDE_SUBNET -> R.string.failure_outside_subnet
    FailureReason.NO_ADDRESS -> R.string.failure_no_address
    FailureReason.OTHER -> R.string.failure_other
}

@Composable
private fun meetingText(meeting: Meeting): String = stringResource(
    R.string.nearby_meeting,
    Clock.hm(meeting.at),
    stringResource(if (meeting.completed) R.string.meeting_done else R.string.meeting_broken),
    stringResource(if (meeting.initiator) R.string.meeting_dialer else R.string.meeting_listener),
    meeting.received.toInt(),
    meeting.acked.toInt(),
)

private const val TICK_MS = 2_000L
