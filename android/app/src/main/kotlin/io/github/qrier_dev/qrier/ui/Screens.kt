package io.github.qrier_dev.qrier.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.qrier_dev.qrier.R
import io.github.qrier_dev.qrier.ffi.Contact
import io.github.qrier_dev.qrier.ffi.HistoryEntry
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ffi.SentStatus
import io.github.qrier_dev.qrier.ffi.VaultLevel

/** Дії екранів. Справжня реалізація — `MainActivity` над [AppModel]; знімки екранів — порожня. */
interface Actions {
    fun open(screen: Screen) {}
    fun back() {}
    fun create(pin: ByteArray, repeat: ByteArray, size: ProfileSizeChoice) {}
    fun unlock(pin: ByteArray) {}
    fun lock() {}
    fun nuke() {}
    fun addPin(kind: PinKind, normal: ByteArray, new: ByteArray, repeat: ByteArray) {}
    fun saveCard(days: UInt) {}
    fun pickCard() {}
    fun addContact(mutual: Boolean, verified: Boolean, label: String) {}
    fun setLabel(node: String, label: String) {}
    fun verify(node: String) {}
    fun send(node: String, text: String) {}
    fun accept(node: String) {}
    fun decline(node: String) {}
    fun setPassive(passive: Boolean) {}
    fun saveDiagnostics() {}
    fun setLockOnScreenOff(enabled: Boolean) {}
    fun setAutolockMinutes(minutes: Int) {}
    fun setPersistentJournal(enabled: Boolean) {}
    fun dismissMessage() {}
}

/** Локальні налаштування поза профілем (лише вимикачі блокування) і що доступно в цій збірці. */
data class Local(
    val lockOnScreenOff: Boolean = false,
    val autolockMinutes: Int = 0,
    val persistentJournal: Boolean? = null,
    val freeBytes: Long? = null,
    val licenses: String = "",
    val version: String = "",
)

/** Корінь: поточний екран стеку. */
@Composable
fun QrierApp(state: UiState, local: Local, actions: Actions) {
    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(modifier = Modifier.fillMaxSize().safeDrawingPadding()) {
            Message(state, actions)
            when (val screen = state.screen) {
                Screen.Intro -> IntroScreen(actions)
                Screen.Create -> CreateScreen(state, local, actions)
                Screen.Unlock -> UnlockScreen(state, actions)
                Screen.Conversations -> ConversationsScreen(state, actions)
                is Screen.Conversation -> ConversationScreen(state, screen.node, actions)
                Screen.MyCard -> MyCardScreen(state, actions)
                Screen.AddContact -> AddContactScreen(state, actions)
                Screen.Requests -> RequestsScreen(state, actions)
                is Screen.Request -> RequestScreen(state, screen.node, actions)
                is Screen.Label -> LabelScreen(state, screen.node, actions)
                Screen.Settings -> SettingsScreen(state, local, actions)
                is Screen.ExtraPin -> ExtraPinScreen(state, screen.nuke, actions)
                Screen.Diagnostics -> DiagnosticsScreen(state, local, actions)
                Screen.Licenses -> LicensesScreen(local, actions)
                Screen.About -> AboutScreen(state, local, actions)
            }
        }
    }
}

@Composable
private fun Message(state: UiState, actions: Actions) {
    val text = state.error ?: state.notice ?: return
    Surface(
        color = if (state.error != null) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.fillMaxWidth().clickable { actions.dismissMessage() },
    ) {
        Text(stringResource(text), modifier = Modifier.padding(16.dp))
    }
}

@Composable
private fun Page(title: String, actions: Actions?, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().height(56.dp)) {
            if (actions != null) {
                TextButton(onClick = { actions.back() }) { Text("←") }
            }
            Text(title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
        }
        content()
    }
}

@Composable
private fun Scroll(content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        content = content,
    )
}

@Composable
private fun VaultNote(level: VaultLevel) {
    val (text, strong) = when (level) {
        VaultLevel.STRONG_BOX -> R.string.vault_strongbox to false
        VaultLevel.TEE -> R.string.vault_tee to false
        VaultLevel.SOFTWARE -> R.string.vault_software to true
        VaultLevel.UNAVAILABLE -> R.string.vault_unavailable to true
    }
    Text(
        stringResource(text),
        fontWeight = if (strong) FontWeight.Bold else FontWeight.Normal,
        color = if (strong) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
    )
}

// --- Вступ, створення, розблокування ------------------------------------------------------------------

@Composable
fun IntroScreen(actions: Actions) {
    Page(stringResource(R.string.intro_title), null) {
        Scroll {
            Text(stringResource(R.string.intro_text))
            Text(stringResource(R.string.intro_now))
            Text(stringResource(R.string.intro_no_cloud))
            Text(stringResource(R.string.intro_accessibility), style = MaterialTheme.typography.bodySmall)
            Button(onClick = { actions.open(Screen.Create) }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.intro_next))
            }
        }
    }
}

/** Створення: розмір, рівень Keystore до вводу PIN, панель PIN двічі, поступ запису. */
@Composable
fun CreateScreen(state: UiState, local: Local, actions: Actions) {
    var size by remember { mutableStateOf(ProfileSizeChoice.M256) }
    var first by remember { mutableStateOf<ByteArray?>(null) }
    val buffer = remember { PinBuffer() }
    // Перший PIN, уже введений, затирається, коли екран зникає (назад, блокування).
    DisposableEffect(Unit) { onDispose { first?.fill(0) } }
    Page(stringResource(R.string.create_title), actions) {
        Column(modifier = Modifier.fillMaxSize().clearAndSetSemantics {}) {
            VaultNote(state.vault.level)
            Spacer(Modifier.height(8.dp))
            if (first == null) {
                Text(stringResource(R.string.create_size))
                for ((choice, label, bytes) in SIZES) {
                    val room = local.freeBytes == null || local.freeBytes >= 2 * bytes + RESERVE
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = size == choice, onClick = { size = choice }, enabled = room)
                        Text(stringResource(label))
                    }
                }
                Text(
                    stringResource(R.string.create_size_note, sizeText(2 * SIZES.first { it.first == size }.third)),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Spacer(Modifier.height(8.dp))
            val progress = state.progress
            when {
                progress != null -> {
                    Text(stringResource(R.string.create_progress, sizeText(progress.first.toLong()), sizeText(progress.second.toLong())))
                    LinearProgressIndicator(progress = { progress.first.toFloat() / progress.second.toFloat().coerceAtLeast(1f) }, modifier = Modifier.fillMaxWidth())
                }
                state.busy -> Text(stringResource(R.string.create_deriving))
                else -> {
                    Text(stringResource(if (first == null) R.string.create_pin else R.string.create_repeat, state.minPin))
                    PinPad(
                        buffer = buffer,
                        minLength = state.minPin,
                        enabled = state.vault.level != VaultLevel.UNAVAILABLE,
                        onSubmit = { pin ->
                            val saved = first
                            if (saved == null) {
                                first = pin
                            } else {
                                first = null
                                actions.create(saved, pin, size)
                            }
                        },
                    )
                }
            }
        }
    }
}

/** Розблокування. Уся сторінка прихована від служб спеціальних можливостей; «Діагностика» — внизу. */
@Composable
fun UnlockScreen(state: UiState, actions: Actions) {
    val buffer = remember { PinBuffer() }
    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp).clearAndSetSemantics {},
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineMedium)
        Spacer(Modifier.height(16.dp))
        Text(stringResource(if (state.busy) R.string.pin_busy else R.string.pin_enter))
        PinPad(buffer = buffer, minLength = state.minPin, enabled = !state.busy, onSubmit = { actions.unlock(it) })
        if (state.vault.level == VaultLevel.SOFTWARE) VaultNote(state.vault.level)
        Spacer(Modifier.weight(1f))
        TextButton(onClick = { actions.open(Screen.Diagnostics) }) { Text(stringResource(R.string.diagnostics_button)) }
    }
}

// --- Розмови -------------------------------------------------------------------------------------------

private fun contactName(contact: Contact): String =
    contact.label ?: contact.fingerprint.take(2).joinToString(" ")

@Composable
fun ConversationsScreen(state: UiState, actions: Actions) {
    Page(stringResource(R.string.conversations_title), null) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { actions.open(Screen.MyCard) }) { Text(stringResource(R.string.my_card)) }
            OutlinedButton(onClick = { actions.open(Screen.AddContact) }) { Text(stringResource(R.string.add_contact)) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { actions.open(Screen.Settings) }) { Text(stringResource(R.string.settings)) }
            TextButton(onClick = { actions.lock() }) { Text(stringResource(R.string.lock)) }
        }
        if (state.requests.isNotEmpty()) {
            TextButton(onClick = { actions.open(Screen.Requests) }) {
                Text(stringResource(R.string.requests_row, state.requests.size))
            }
        }
        HorizontalDivider()
        if (state.contacts.isEmpty()) {
            Text(stringResource(R.string.no_contacts), modifier = Modifier.padding(top = 16.dp))
        }
        LazyColumn {
            items(state.contacts, key = { it.nodeId }) { contact ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { actions.open(Screen.Conversation(contact.nodeId)) }
                        .padding(vertical = 12.dp),
                ) {
                    Text(contactName(contact), style = MaterialTheme.typography.titleMedium, modifier = Modifier.sensitive())
                    Text(marks(contact), style = MaterialTheme.typography.bodySmall)
                }
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun marks(contact: Contact): String = listOfNotNull(
    stringResource(if (contact.verified) R.string.verified else R.string.not_verified),
    if (contact.mutual) stringResource(R.string.mutual) else null,
    if (contact.heard) stringResource(R.string.heard) else null,
).joinToString(" · ")

@Composable
fun ConversationScreen(state: UiState, node: String, actions: Actions) {
    val contact = state.contacts.firstOrNull { it.nodeId == node }
    var draft by remember(node) { mutableStateOf("") }
    val bytes = draft.toByteArray(Charsets.UTF_8).size
    Page(contact?.let { contactName(it) } ?: "", actions) {
        if (contact != null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (contact.verified) stringResource(R.string.verified) else stringResource(R.string.header_not_verified),
                    style = MaterialTheme.typography.bodySmall,
                )
                if (!contact.verified) {
                    TextButton(onClick = { actions.verify(node) }) { Text(stringResource(R.string.mark_verified)) }
                }
                TextButton(onClick = { actions.open(Screen.Label(node)) }) { Text(stringResource(R.string.label_edit)) }
            }
        }
        LazyColumn(modifier = Modifier.weight(1f)) {
            if (state.conversation.isEmpty()) item { Text(stringResource(R.string.no_messages)) }
            items(state.conversation) { entry -> HistoryRow(entry) }
        }
        Column(modifier = Modifier.imePadding()) {
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it },
                placeholder = { Text(stringResource(R.string.message_placeholder)) },
                modifier = Modifier.fillMaxWidth().sensitive(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.text_bytes, bytes, state.maxTextBytes), style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                Button(
                    onClick = {
                        actions.send(node, draft)
                        draft = ""
                    },
                    enabled = draft.isNotBlank() && bytes <= state.maxTextBytes && !state.busy,
                ) { Text(stringResource(R.string.send)) }
            }
        }
    }
}

@Composable
private fun HistoryRow(entry: HistoryEntry) {
    when (entry) {
        is HistoryEntry.Received -> Card(modifier = Modifier.fillMaxWidth(0.85f).padding(vertical = 4.dp)) {
            Column(Modifier.padding(12.dp)) {
                Text(entry.text, modifier = Modifier.sensitive())
                Text("${Clock.time(entry.sentAt)} · ${stringResource(R.string.sender_clock)}", style = MaterialTheme.typography.bodySmall)
            }
        }
        is HistoryEntry.Sent -> Row(modifier = Modifier.fillMaxWidth()) {
            Spacer(Modifier.weight(0.15f))
            Card(modifier = Modifier.weight(0.85f).padding(vertical = 4.dp)) {
                Column(Modifier.padding(12.dp)) {
                    Text(entry.text, modifier = Modifier.sensitive())
                    Text("${Clock.time(entry.sentAt)} · ${stringResource(statusText(entry.status))}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        is HistoryEntry.Waiting -> Text(stringResource(R.string.waiting), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(8.dp))
    }
}

private fun statusText(status: SentStatus): Int = when (status) {
    SentStatus.QUEUED -> R.string.status_queued
    SentStatus.WITH_COURIERS -> R.string.status_couriers
    SentStatus.DELIVERED -> R.string.status_delivered
    SentStatus.EXPIRED -> R.string.status_expired
}

@Composable
fun LabelScreen(state: UiState, node: String, actions: Actions) {
    val contact = state.contacts.firstOrNull { it.nodeId == node }
    var label by remember(node) { mutableStateOf(contact?.label ?: "") }
    Page(stringResource(R.string.label_edit), actions) {
        OutlinedTextField(
            value = label,
            onValueChange = { if (it.length <= state.maxLabelChars) label = it },
            label = { Text(stringResource(R.string.label)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().sensitive(),
        )
        Button(onClick = { actions.setLabel(node, label) }, modifier = Modifier.padding(top = 12.dp)) {
            Text(stringResource(R.string.save))
        }
    }
}

// --- Картки --------------------------------------------------------------------------------------------

@Composable
fun MyCardScreen(state: UiState, actions: Actions) {
    var days by remember { mutableStateOf(30u) }
    Page(stringResource(R.string.my_card), actions) {
        Scroll {
            Text(stringResource(R.string.my_fingerprint), style = MaterialTheme.typography.titleMedium)
            Text(
                state.fingerprint.chunked(3).joinToString("\n") { it.joinToString(" ") },
                style = MaterialTheme.typography.headlineSmall,
                modifier = Modifier.sensitive(),
            )
            Text(stringResource(R.string.my_fingerprint_note), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.card_days))
            for ((value, label) in listOf(7u to R.string.days_7, 30u to R.string.days_30, 90u to R.string.days_90)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = days == value, onClick = { days = value })
                    Text(stringResource(label))
                }
            }
            Button(onClick = { actions.saveCard(days) }, enabled = !state.busy) { Text(stringResource(R.string.export_card)) }
        }
    }
}

@Composable
fun AddContactScreen(state: UiState, actions: Actions) {
    var verified by remember { mutableStateOf(false) }
    var mutual by remember { mutableStateOf(false) }
    var label by remember { mutableStateOf("") }
    Page(stringResource(R.string.add_contact), actions) {
        Scroll {
            OutlinedButton(onClick = { actions.pickCard() }) { Text(stringResource(R.string.import_card)) }
            val preview = state.preview
            if (preview != null) {
                Text(stringResource(R.string.new_card), style = MaterialTheme.typography.titleMedium)
                if (preview.known) Text(stringResource(R.string.card_known))
                Text(
                    if (preview.expired) stringResource(R.string.card_expired) else stringResource(R.string.card_expires, Clock.date(preview.expiresAt)),
                )
                Text(stringResource(R.string.card_compare))
                Text(
                    preview.fingerprint.chunked(3).joinToString("\n") { it.joinToString(" ") },
                    style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.sensitive(),
                )
                OutlinedTextField(
                    value = label,
                    onValueChange = { if (it.length <= state.maxLabelChars) label = it },
                    label = { Text(stringResource(R.string.label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().sensitive(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = verified, onCheckedChange = { verified = it })
                    Text(stringResource(R.string.card_verified))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = mutual, onCheckedChange = { mutual = it })
                    Text(stringResource(R.string.card_mutual))
                }
                Button(onClick = { actions.addContact(mutual, verified, label) }, enabled = !preview.expired && !state.busy) {
                    Text(stringResource(R.string.add))
                }
            }
        }
    }
}

// --- Запити --------------------------------------------------------------------------------------------

@Composable
fun RequestsScreen(state: UiState, actions: Actions) {
    Page(stringResource(R.string.requests_title), actions) {
        Text(stringResource(R.string.requests_explain), style = MaterialTheme.typography.bodySmall)
        LazyColumn {
            items(state.requests, key = { it.nodeId }) { request ->
                Column(
                    modifier = Modifier.fillMaxWidth().clickable { actions.open(Screen.Request(request.nodeId)) }.padding(vertical = 12.dp),
                ) {
                    Text(request.fingerprint.take(2).joinToString(" "), style = MaterialTheme.typography.titleMedium, modifier = Modifier.sensitive())
                    Text(pluralStringResource(R.plurals.messages_count, request.messages.toInt(), request.messages.toInt()), style = MaterialTheme.typography.bodySmall)
                }
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun RequestScreen(state: UiState, node: String, actions: Actions) {
    val request = state.requests.firstOrNull { it.nodeId == node }
    var confirm by remember { mutableStateOf(false) }
    Page(stringResource(R.string.request_title), actions) {
        Text(stringResource(R.string.request_explain), style = MaterialTheme.typography.bodySmall)
        if (request != null) {
            Text(stringResource(R.string.request_fingerprint))
            Text(request.fingerprint.chunked(3).joinToString("\n") { it.joinToString(" ") }, modifier = Modifier.sensitive())
        }
        LazyColumn(modifier = Modifier.weight(1f)) { items(state.conversation) { HistoryRow(it) } }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { actions.accept(node) }, enabled = !state.busy) { Text(stringResource(R.string.accept)) }
            OutlinedButton(onClick = { confirm = true }, enabled = !state.busy) { Text(stringResource(R.string.decline)) }
        }
    }
    if (confirm) {
        SecureConfirm(
            text = stringResource(R.string.decline_confirm),
            confirm = stringResource(R.string.decline_forever),
            dismiss = stringResource(R.string.cancel),
            onConfirm = {
                confirm = false
                actions.decline(node)
            },
            onDismiss = { confirm = false },
        )
    }
}

// --- Налаштування --------------------------------------------------------------------------------------

@Composable
fun SettingsScreen(state: UiState, local: Local, actions: Actions) {
    Page(stringResource(R.string.settings), actions) {
        Scroll {
            Text(stringResource(R.string.storage), style = MaterialTheme.typography.titleMedium)
            state.status?.let { status ->
                Text(stringResource(R.string.storage_used, status.percent.toInt(), sizeText(status.usedBytes.toLong()), sizeText(status.capacityBytes.toLong()), sizeText(status.profileBytes.toLong())))
            }
            Text(stringResource(R.string.vault_level), style = MaterialTheme.typography.titleMedium)
            VaultNote(state.vault.level)
            HorizontalDivider()
            Text(stringResource(R.string.presence), style = MaterialTheme.typography.titleMedium)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.passive), modifier = Modifier.weight(1f))
                Switch(checked = state.status?.passive == true, onCheckedChange = { actions.setPassive(it) })
            }
            Text(stringResource(R.string.passive_note), style = MaterialTheme.typography.bodySmall)
            HorizontalDivider()
            Text(stringResource(R.string.locking), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.locking_note), style = MaterialTheme.typography.bodySmall)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.lock_screen_off), modifier = Modifier.weight(1f))
                Switch(checked = local.lockOnScreenOff, onCheckedChange = { actions.setLockOnScreenOff(it) })
            }
            Text(stringResource(R.string.autolock))
            for (pair in listOf(listOf(0, 5), listOf(15, 60))) {
                Row {
                    for (minutes in pair) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            RadioButton(selected = local.autolockMinutes == minutes, onClick = { actions.setAutolockMinutes(minutes) })
                            Text(if (minutes == 0) stringResource(R.string.autolock_off) else stringResource(R.string.autolock_minutes, minutes))
                        }
                    }
                }
            }
            Button(onClick = { actions.lock() }) { Text(stringResource(R.string.lock_now)) }
            HorizontalDivider()
            Text(stringResource(R.string.extra_pin), style = MaterialTheme.typography.titleMedium)
            OutlinedButton(onClick = { actions.open(Screen.ExtraPin(nuke = false)) }) { Text(stringResource(R.string.pin_duress)) }
            Text(stringResource(R.string.pin_duress_note), style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = { actions.open(Screen.ExtraPin(nuke = true)) }) { Text(stringResource(R.string.pin_nuke)) }
            Text(stringResource(R.string.pin_nuke_note), style = MaterialTheme.typography.bodySmall)
            HorizontalDivider()
            Text(stringResource(R.string.nuke_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.nuke_note), style = MaterialTheme.typography.bodySmall)
            HoldButton(text = stringResource(R.string.nuke_hold), onHeld = { actions.nuke() })
            HorizontalDivider()
            TextButton(onClick = { actions.open(Screen.Diagnostics) }) { Text(stringResource(R.string.diagnostics_title)) }
            TextButton(onClick = { actions.open(Screen.Licenses) }) { Text(stringResource(R.string.licenses)) }
            TextButton(onClick = { actions.open(Screen.About) }) { Text(stringResource(R.string.about)) }
        }
    }
}

/** Додатковий PIN: ваш PIN, новий, новий ще раз — та сама панель, прихована від служб доступності. */
@Composable
fun ExtraPinScreen(state: UiState, nuke: Boolean, actions: Actions) {
    val buffer = remember { PinBuffer() }
    var entered by remember { mutableStateOf(listOf<ByteArray>()) }
    DisposableEffect(Unit) { onDispose { entered.forEach { it.fill(0) } } }
    val prompts = listOf(R.string.your_pin, R.string.new_pin, R.string.new_pin_repeat)
    Page(stringResource(if (nuke) R.string.pin_nuke else R.string.pin_duress), actions) {
        Column(modifier = Modifier.fillMaxSize().clearAndSetSemantics {}, horizontalAlignment = Alignment.CenterHorizontally) {
            Text(stringResource(if (nuke) R.string.pin_nuke_note else R.string.pin_duress_note))
            Text(stringResource(prompts[entered.size.coerceAtMost(2)]))
            PinPad(buffer = buffer, minLength = state.minPin, enabled = !state.busy, onSubmit = { pin ->
                val all = entered + pin
                if (all.size == 3) {
                    entered = emptyList()
                    actions.addPin(if (nuke) PinKind.NUKE else PinKind.DURESS, all[0], all[1], all[2])
                } else {
                    entered = all
                }
            })
        }
    }
}

// --- Діагностика, ліцензії, про застосунок -------------------------------------------------------------

@Composable
fun DiagnosticsScreen(state: UiState, local: Local, actions: Actions) {
    Page(stringResource(R.string.diagnostics_title), actions) {
        Text(stringResource(R.string.diagnostics_note), style = MaterialTheme.typography.bodySmall)
        local.persistentJournal?.let { enabled ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.diagnostics_persist), modifier = Modifier.weight(1f))
                Switch(checked = enabled, onCheckedChange = { actions.setPersistentJournal(it) })
            }
            Text(stringResource(R.string.diagnostics_persist_note), style = MaterialTheme.typography.bodySmall)
        }
        OutlinedButton(onClick = { actions.saveDiagnostics() }) { Text(stringResource(R.string.diagnostics_save)) }
        if (state.diagnostics.isEmpty()) Text(stringResource(R.string.diagnostics_empty))
        LazyColumn {
            items(state.diagnostics) { entry ->
                Text("${Clock.time(entry.at)}  ${entry.kind.name.lowercase()}  ${entry.detail}", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
fun LicensesScreen(local: Local, actions: Actions) {
    Page(stringResource(R.string.licenses), actions) {
        LazyColumn {
            items(local.licenses.split("\n\n")) { block ->
                Text(block, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 6.dp))
            }
        }
    }
}

@Composable
fun AboutScreen(state: UiState, local: Local, actions: Actions) {
    Page(stringResource(R.string.about), actions) {
        Scroll {
            Text(stringResource(R.string.about_text, local.version))
            Text(stringResource(R.string.about_network))
            VaultNote(state.vault.level)
        }
    }
}

private val SIZES = listOf(
    Triple(ProfileSizeChoice.M256, R.string.size_256, 256L shl 20),
    Triple(ProfileSizeChoice.M512, R.string.size_512, 512L shl 20),
    Triple(ProfileSizeChoice.G1, R.string.size_1024, 1024L shl 20),
)

/** Запас понад 2·S, щоб профіль не забрав останнє місце телефона. */
private const val RESERVE = 64L shl 20

fun sizeText(bytes: Long): String = when {
    bytes >= 1L shl 30 -> "%.1f ГіБ".format(bytes.toDouble() / (1L shl 30))
    bytes >= 1L shl 20 -> "${bytes shr 20} МіБ"
    bytes >= 1L shl 10 -> "${bytes shr 10} КіБ"
    else -> "$bytes Б"
}
