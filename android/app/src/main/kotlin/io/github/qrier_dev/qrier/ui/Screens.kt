package io.github.qrier_dev.qrier.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.qrier_dev.qrier.R
import io.github.qrier_dev.qrier.ffi.Contact
import io.github.qrier_dev.qrier.ffi.HistoryEntry
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ffi.VaultLevel

/** Дії екранів. Справжня реалізація — `MainActivity` над [AppModel]; знімки екранів — порожня. */
interface Actions {
    fun open(screen: Screen) {}
    fun back() {}
    /** Перехід до [screen] завершився (з `ScreenHost`). */
    fun arrived(screen: Screen) {}
    fun startCreatePin(size: ProfileSizeChoice) {}
    fun submitPin(pin: ByteArray) {}
    /** Кнопку заміни другого профілю втримано 2 с. */
    fun confirmPin() {}
    fun unlock(pin: ByteArray) {}
    fun lock() {}
    fun nuke() {}
    fun saveCard(days: UInt) {}
    fun pickCard() {}
    fun addContact(mutual: Boolean, label: String) {}
    fun setLabel(node: String, label: String) {}
    /** Кнопку видалення контакта втримано 2 с (ADR-0105). */
    fun deleteContact(node: String) {}
    fun verify(node: String) {}
    fun send(node: String, text: String) {}
    fun accept(node: String) {}
    fun decline(node: String) {}
    fun setPassive(passive: Boolean) {}
    fun saveDiagnostics() {}
    fun benchFingerprint() {}
    fun setLockOnScreenOff(enabled: Boolean) {}
    fun setAutolockMinutes(minutes: Int) {}
    fun setPersistentJournal(enabled: Boolean) {}
    fun dismissMessage() {}
    /** Перечитати дані поточного екрана («Вузли поруч» — кожні 2 с). */
    fun refresh() {}
    /** Системний запит дозволу (після екрана пояснення чи з «Вузлів поруч»). */
    fun requestPermission(kind: PermissionKind) {}
    /** Екран пояснення дозволу закрито. */
    fun permissionDone(kind: PermissionKind) {}
    /** Налаштування застосунку в системі: дозволи, акумулятор. */
    fun openSystemSettings() {}
}

/** Локальні налаштування поза профілем (лише вимикачі блокування) і що доступно в цій збірці. */
data class Local(
    val lockOnScreenOff: Boolean = false,
    val autolockMinutes: Int = 0,
    val persistentJournal: Boolean? = null,
    val freeBytes: Long? = null,
    val licenses: String = "",
    val version: String = "",
    /** Мережа, дозволи й обмеження у фоні (ADR-0097). */
    val device: Device = Device(),
    /** `SystemClock.elapsedRealtime()`: відлік 20 с до підказки «не чує власного оголошення». */
    val elapsed: () -> Long = { 0L },
)

/** Корінь: стек екранів з переходами. Помилки й повідомлення — знизу поверх вмісту, нічого не зсувають. */
@Composable
fun QrierApp(state: UiState, local: Local, actions: Actions) {
    val snackbar = remember { SnackbarHostState() }
    val message = (if (isPinScreen(state.screen)) null else state.error)?.let { stringResource(it) }
        ?: state.notice?.let { stringResource(it) }
    LaunchedEffect(message) {
        if (message != null) {
            snackbar.showSnackbar(message)
            actions.dismissMessage()
        }
    }
    // Surface задає і тло, і колір тексту: екрани без Scaffold (вступ, PIN) так само читаються в темній темі.
    // PrivateText — правила для клавіатури й буфера обміну на всіх полях вводу (ADR-0100).
    PrivateText {
    Surface(color = MaterialTheme.colorScheme.background, contentColor = MaterialTheme.colorScheme.onBackground, modifier = Modifier.fillMaxSize()) {
        Box {
            ScreenHost(state.stack, locked = state.inputLocked, backPops = state.backPops, onBack = { actions.back() }, onArrived = { actions.arrived(it) }) { screen ->
                // Екран, що йде під час переходу (чи виглядає з-під жесту «назад»), показує свій останній стан, а не
                // дані нового екрана. Профіль закрито — лише живий стан: даних профілю в ньому вже немає.
                val last = remember(screen) { arrayOf(state) }
                val shown = when {
                    screen == state.screen -> state.also { last[0] = it }
                    state.phase != Phase.UNLOCKED -> state
                    else -> last[0]
                }
                ScreenContent(screen, shown, local, actions)
            }
            SnackbarHost(snackbar, modifier = Modifier.align(Alignment.BottomCenter).navigationBarsPadding().imePadding())
        }
    }
    }
}

private fun isPinScreen(screen: Screen) =
    screen == Screen.Unlock || screen == Screen.Create || screen is Screen.ExtraPin || screen == Screen.ChangePin

@Composable
private fun ScreenContent(screen: Screen, state: UiState, local: Local, actions: Actions) {
    when (screen) {
        Screen.Intro -> IntroScreen(actions)
        Screen.Create -> CreateScreen(state, local, actions)
        Screen.Unlock -> UnlockScreen(state, actions)
        Screen.Conversations -> ConversationsScreen(state, local, actions)
        is Screen.Conversation -> ConversationScreen(state, screen.node, actions)
        Screen.MyCard -> MyCardScreen(state, actions)
        Screen.AddContact -> AddContactScreen(state, actions)
        Screen.Requests -> RequestsScreen(state, actions)
        is Screen.Request -> RequestScreen(state, screen.node, actions)
        is Screen.Label -> LabelScreen(state, screen.node, actions)
        is Screen.DeleteContact -> DeleteContactScreen(state, screen.node, actions)
        Screen.Settings -> SettingsScreen(state, local, actions)
        is Screen.ExtraPin -> ExtraPinScreen(state, if (screen.nuke) PinFlowKind.NUKE else PinFlowKind.SECOND, actions)
        Screen.ChangePin -> ExtraPinScreen(state, PinFlowKind.CHANGE, actions)
        Screen.Responsibility -> ResponsibilityScreen(actions)
        Screen.Diagnostics -> DiagnosticsScreen(state, local, actions)
        Screen.Licenses -> LicensesScreen(local, actions)
        Screen.About -> AboutScreen(state, local, actions)
        Screen.Nearby -> NearbyScreen(state, local, actions)
        is Screen.Permission -> PermissionScreen(screen.kind, actions)
    }
}

/** Екран із верхньою панеллю; відступи під системні панелі й виріз камери — від `Scaffold` (edge-to-edge). */
@Composable
internal fun Page(
    topBar: @Composable () -> Unit,
    fab: @Composable () -> Unit = {},
    bottomBar: @Composable () -> Unit = {},
    container: Color = MaterialTheme.colorScheme.background,
    content: @Composable (PaddingValues) -> Unit,
) {
    Scaffold(
        topBar = topBar,
        floatingActionButton = fab,
        bottomBar = bottomBar,
        containerColor = container,
        contentWindowInsets = WindowInsets.safeDrawing,
        content = content,
    )
}

@Composable
internal fun ScrollBody(padding: PaddingValues, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(padding)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        content = content,
    )
}

@Composable
private fun VaultLine(level: VaultLevel) {
    val (text, strong) = when (level) {
        VaultLevel.STRONG_BOX -> R.string.vault_strongbox to false
        VaultLevel.TEE -> R.string.vault_tee to false
        VaultLevel.SOFTWARE -> R.string.vault_software to true
        VaultLevel.UNAVAILABLE -> R.string.vault_unavailable to true
    }
    Text(
        stringResource(text),
        style = MaterialTheme.typography.bodyMedium,
        fontWeight = if (strong) FontWeight.Bold else FontWeight.Normal,
        color = if (strong) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

// --- Вступ, створення, розблокування ------------------------------------------------------------------

@Composable
fun IntroScreen(actions: Actions) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(24.dp))
        Box(
            modifier = Modifier.size(96.dp).background(MaterialTheme.colorScheme.primary, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(QIcons.Chat, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(48.dp))
        }
        Text(stringResource(R.string.intro_title), style = MaterialTheme.typography.headlineMedium)
        Text(stringResource(R.string.intro_text), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
        Text(stringResource(R.string.intro_now), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Text(stringResource(R.string.intro_no_cloud), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Text(stringResource(R.string.intro_accessibility), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Spacer(Modifier.height(8.dp))
        Button(onClick = { actions.open(Screen.Create) }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
            Text(stringResource(R.string.intro_next), textAlign = TextAlign.Center)
        }
    }
}

/**
 * Створення: спершу розмір і сховище ключа (видно до вводу PIN); далі майстер PIN моделі — PIN двічі на панелі,
 * прихованій від служб доступності; далі — поступ запису. Крок майстра живе в моделі ([PinFlow]), не тут.
 */
@Composable
fun CreateScreen(state: UiState, local: Local, actions: Actions) {
    var size by remember { mutableStateOf(ProfileSizeChoice.M256) }
    val buffer = remember { PinBuffer() }
    val flow = state.pinFlow?.takeIf { it.kind == PinFlowKind.CREATE }
    // Крок змінився (зокрема «назад» на попередній): цифри, набрані на панелі, не переходять на інший крок.
    LaunchedEffect(flow?.step, flow?.applying) { buffer.wipe() }
    val progress = state.progress
    when {
        progress != null || flow?.applying == true -> Column(
            modifier = Modifier.fillMaxSize().safeDrawingPadding().padding(32.dp).clearAndSetSemantics {},
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Text(stringResource(R.string.create_title), style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.height(24.dp))
            if (progress != null) {
                Text(stringResource(R.string.create_progress, sizeText(progress.first.toLong()), sizeText(progress.second.toLong())), textAlign = TextAlign.Center)
                Spacer(Modifier.height(12.dp))
                LinearProgressIndicator(progress = { progress.first.toFloat() / progress.second.toFloat().coerceAtLeast(1f) }, modifier = Modifier.fillMaxWidth())
            } else {
                Text(stringResource(R.string.create_deriving), textAlign = TextAlign.Center)
                Spacer(Modifier.height(12.dp))
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
        }
        flow == null -> Page(topBar = { QTopBar(stringResource(R.string.create_title), onBack = { actions.back() }) }) { padding ->
            ScrollBody(padding) {
                Section(stringResource(R.string.vault_level)) {
                    Box(Modifier.padding(16.dp)) { VaultLine(state.vault.level) }
                }
                Section(stringResource(R.string.create_size)) {
                    for ((choice, label, bytes) in SIZES) {
                        val room = local.freeBytes == null || local.freeBytes >= 2 * bytes + RESERVE
                        ListItem(
                            headlineContent = { Text(stringResource(label)) },
                            supportingContent = if (room) null else ({ Text(stringResource(R.string.create_size_no_room)) }),
                            leadingContent = { RadioButton(selected = size == choice, onClick = { size = choice }, enabled = room) },
                            modifier = Modifier.clickable(enabled = room) { size = choice },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        )
                    }
                    Text(
                        stringResource(R.string.create_size_note, sizeText(2 * SIZES.first { it.first == size }.third)),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
                Button(
                    onClick = { actions.startCreatePin(size) },
                    enabled = state.vault.level != VaultLevel.UNAVAILABLE && !state.inputLocked,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                ) { Text(stringResource(R.string.next)) }
            }
        }
        else -> Box(modifier = Modifier.fillMaxSize().safeDrawingPadding()) {
            PinLayout(
                title = stringResource(R.string.create_title),
                prompt = stringResource(R.string.pin_step, flow.step, flow.steps) + "\n" +
                    stringResource(if (flow.step == 1) R.string.create_pin else R.string.create_repeat, state.minPin),
                buffer = buffer,
                minLength = state.minPin,
                enabled = !state.inputLocked,
                error = (flow.message ?: state.error)?.let { stringResource(it) },
                failures = state.pinFailures,
                onSubmit = { pin -> actions.submitPin(pin) },
            )
        }
    }
}

/** Розблокування. Уся сторінка прихована від служб спеціальних можливостей; «Діагностика» — внизу. */
@Composable
fun UnlockScreen(state: UiState, actions: Actions) {
    val buffer = remember { PinBuffer() }
    Box(modifier = Modifier.fillMaxSize().safeDrawingPadding().clearAndSetSemantics {}) {
        PinLayout(
            title = stringResource(R.string.app_name),
            prompt = stringResource(if (state.busy) R.string.pin_busy else R.string.pin_enter),
            buffer = buffer,
            minLength = state.minPin,
            enabled = !state.inputLocked,
            error = state.error?.let { stringResource(it) }
                ?: if (state.vault.level == VaultLevel.SOFTWARE) stringResource(R.string.vault_software_short) else null,
            failures = state.pinFailures,
            onSubmit = { actions.unlock(it) },
            footer = { PinFooterButton(stringResource(R.string.diagnostics_button)) { actions.open(Screen.Diagnostics) } },
        )
    }
}

// --- Розмови -------------------------------------------------------------------------------------------

fun contactName(contact: Contact): String =
    contact.label ?: contact.fingerprint.take(2).joinToString(" ")

private val ROW_HEIGHT = 76.dp

@Composable
fun ConversationsScreen(state: UiState, local: Local, actions: Actions) {
    var menu by remember { mutableStateOf(false) }
    Page(
        topBar = {
            QTopBar(
                title = stringResource(R.string.app_name),
                actions = listOf(BarAction(QIcons.Card, stringResource(R.string.my_card)) { actions.open(Screen.MyCard) }),
                menu = {
                    Box {
                        IconButton(onClick = { menu = true }) { Icon(QIcons.More, contentDescription = stringResource(R.string.menu)) }
                        DropdownMenu(
                            expanded = menu,
                            onDismissRequest = { menu = false },
                            properties = androidx.compose.ui.window.PopupProperties(focusable = true, securePolicy = androidx.compose.ui.window.SecureFlagPolicy.SecureOn),
                        ) {
                            DropdownMenuItem(text = { Text(stringResource(R.string.nearby_title)) }, leadingIcon = { Icon(QIcons.Wifi, null) }, onClick = {
                                menu = false
                                actions.open(Screen.Nearby)
                            })
                            DropdownMenuItem(text = { Text(stringResource(R.string.settings)) }, leadingIcon = { Icon(QIcons.Settings, null) }, onClick = {
                                menu = false
                                actions.open(Screen.Settings)
                            })
                            DropdownMenuItem(text = { Text(stringResource(R.string.lock)) }, leadingIcon = { Icon(QIcons.Lock, null) }, onClick = {
                                menu = false
                                actions.lock()
                            })
                        }
                    }
                },
            )
        },
        fab = {
            FloatingActionButton(onClick = { actions.open(Screen.AddContact) }, containerColor = MaterialTheme.colorScheme.primary) {
                Icon(QIcons.Add, contentDescription = stringResource(R.string.add_contact), tint = MaterialTheme.colorScheme.onPrimary)
            }
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
        // Чого бракує мережі — над розмовами: застосунок працює як «блокнот» і каже це (ADR-0097).
        NetBanner(local.device) { actions.open(Screen.Nearby) }
        when {
            state.loading && state.contacts.isEmpty() && state.requests.isEmpty() -> LazyColumn(modifier = Modifier.fillMaxSize(), userScrollEnabled = false) {
                items(SKELETON_ROWS) { SkeletonContactRow() }
            }
            state.contacts.isEmpty() && state.requests.isEmpty() -> Box(Modifier.fillMaxSize()) {
                EmptyState(
                    icon = QIcons.Chat,
                    title = stringResource(R.string.empty_conversations_title),
                    text = stringResource(R.string.no_contacts),
                    action = stringResource(R.string.add_contact),
                    onAction = { actions.open(Screen.AddContact) },
                )
            }
            else -> LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(bottom = 88.dp),
            ) {
                if (state.requests.isNotEmpty()) {
                    item(key = "requests") {
                        RequestsRow(state.requests.size, Modifier.animated(this)) { actions.open(Screen.Requests) }
                    }
                }
                items(state.contacts, key = { it.nodeId }) { contact ->
                    ContactRow(contact, state.previews[contact.nodeId], Modifier.animated(this)) {
                        actions.open(Screen.Conversation(contact.nodeId))
                    }
                }
            }
        }
        }
    }
}

@Composable
private fun RequestsRow(count: Int, modifier: Modifier, onClick: () -> Unit) {
    Row(
        modifier = modifier.fillMaxWidth().height(ROW_HEIGHT).clickable(onClick = onClick).padding(horizontal = 16.dp).testTag("row-requests"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(modifier = Modifier.size(52.dp).background(MaterialTheme.colorScheme.secondaryContainer, CircleShape), contentAlignment = Alignment.Center) {
            Icon(QIcons.Inbox, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        }
        Spacer(Modifier.width(14.dp))
        Text(stringResource(R.string.requests_row, count), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f), maxLines = 2)
        Box(
            modifier = Modifier.background(MaterialTheme.colorScheme.primary, CircleShape).padding(horizontal = 8.dp, vertical = 2.dp),
        ) { Text("$count", color = MaterialTheme.colorScheme.onPrimary, style = MaterialTheme.typography.labelMedium) }
    }
}

@Composable
private fun ContactRow(contact: Contact, last: HistoryEntry?, modifier: Modifier, onClick: () -> Unit) {
    val name = contactName(contact)
    Row(
        modifier = modifier.fillMaxWidth().height(ROW_HEIGHT).clickable(onClick = onClick).padding(horizontal = 16.dp).testTag("row-contact"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Avatar(name, contact.nodeId)
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                // Ім'я займає все місце до часу; позначка «звірено» — одразу за ім'ям.
                Row(modifier = Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                    Text(name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false).sensitive())
                    if (contact.verified) {
                        Spacer(Modifier.width(4.dp))
                        Icon(QIcons.Shield, contentDescription = stringResource(R.string.verified), tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(16.dp))
                    }
                }
                Spacer(Modifier.width(8.dp))
                val at = when (last) {
                    is HistoryEntry.Received -> last.sentAt
                    is HistoryEntry.Sent -> last.sentAt
                    else -> null
                }
                if (at != null) {
                    Text(Clock.short(at), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                }
            }
            Spacer(Modifier.height(2.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (last is HistoryEntry.Sent) {
                    StatusIcon(last.status, MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.width(4.dp))
                }
                val preview = when (last) {
                    is HistoryEntry.Received -> last.text
                    is HistoryEntry.Sent -> last.text
                    else -> stringResource(R.string.no_messages_short)
                }
                Text(
                    preview,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.sensitive(),
                )
            }
        }
    }
}

@Composable
private fun SkeletonContactRow() {
    Row(
        modifier = Modifier.fillMaxWidth().height(ROW_HEIGHT).padding(horizontal = 16.dp).testTag("row-skeleton"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        SkeletonBlock(52.dp, 52.dp, CircleShape)
        Spacer(Modifier.width(14.dp))
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SkeletonBlock(140.dp, 14.dp)
            SkeletonBlock(220.dp, 12.dp)
        }
    }
}

@Composable
fun ConversationScreen(state: UiState, node: String, actions: Actions) {
    val contact = state.contacts.firstOrNull { it.nodeId == node }
    val name = contact?.let { contactName(it) } ?: ""
    val colors = LocalQrierColors.current
    var draft by remember(node) { mutableStateOf("") }
    var menu by remember { mutableStateOf(false) }
    Page(
        container = colors.chat,
        topBar = {
            QTopBar(
                title = name,
                titleSensitive = true,
                subtitle = when {
                    contact == null -> null
                    contact.verified -> stringResource(R.string.verified)
                    else -> stringResource(R.string.header_not_verified)
                },
                onBack = { actions.back() },
                leading = { if (contact != null) Avatar(name, node, 40.dp) },
                menu = {
                    Box {
                        IconButton(onClick = { menu = true }) { Icon(QIcons.More, contentDescription = stringResource(R.string.menu)) }
                        DropdownMenu(
                            expanded = menu,
                            onDismissRequest = { menu = false },
                            properties = androidx.compose.ui.window.PopupProperties(focusable = true, securePolicy = androidx.compose.ui.window.SecureFlagPolicy.SecureOn),
                        ) {
                            DropdownMenuItem(text = { Text(stringResource(R.string.label_edit)) }, onClick = {
                                menu = false
                                actions.open(Screen.Label(node))
                            })
                            if (contact?.verified == false) {
                                DropdownMenuItem(text = { Text(stringResource(R.string.mark_verified)) }, onClick = {
                                    menu = false
                                    actions.verify(node)
                                })
                            }
                            DropdownMenuItem(text = { Text(stringResource(R.string.delete_contact)) }, onClick = {
                                menu = false
                                actions.open(Screen.DeleteContact(node))
                            })
                        }
                    }
                },
            )
        },
        bottomBar = {
            InputBar(
                draft = draft,
                maxBytes = state.maxTextBytes,
                enabled = !state.busy,
                onChange = { draft = it },
                onSend = {
                    actions.send(node, draft)
                    draft = ""
                },
            )
        },
    ) { padding ->
        when {
            state.loading && state.conversation.isEmpty() -> Box(Modifier.fillMaxSize().padding(padding))
            state.conversation.isEmpty() -> Box(Modifier.fillMaxSize().padding(padding)) {
                EmptyState(QIcons.Chat, stringResource(R.string.no_messages), stringResource(R.string.no_messages_hint))
            }
            // Список догори дриґом: нові повідомлення внизу, позиція тримається внизу без прокручування й смикання.
            else -> LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding),
                reverseLayout = true,
                // Унизу завжди лишається місце під плашку лічильника байтів: вона не закриває останню бульбашку,
                // а список не зсувається, коли плашка з'являється.
                contentPadding = PaddingValues(start = 8.dp, end = 8.dp, top = 8.dp, bottom = 40.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                val entries = state.conversation.asReversed()
                items(entries.size, key = { index -> keyOf(entries[index], index) }) { index ->
                    Box(Modifier.animated(this)) { Bubble(entries[index]) }
                }
            }
        }
    }
}

private fun keyOf(entry: HistoryEntry, index: Int): String = when (entry) {
    is HistoryEntry.Sent -> "s${entry.lamport}"
    is HistoryEntry.Received -> "r${entry.lamport}"
    is HistoryEntry.Waiting -> "w${entry.first}-${entry.last}-$index"
    is HistoryEntry.NoReply -> "n"
}

/** Бульбашка: своя — праворуч акцентом, чужа — ліворуч нейтральна; час і статус дрібно всередині. */
@Composable
private fun Bubble(entry: HistoryEntry) {
    val colors = LocalQrierColors.current
    when (entry) {
        is HistoryEntry.Waiting -> Box(Modifier.fillMaxWidth().padding(vertical = 6.dp), contentAlignment = Alignment.Center) {
            Text(
                stringResource(R.string.waiting),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.background(MaterialTheme.colorScheme.surface.copy(alpha = 0.8f), RoundedCornerShape(12.dp)).padding(horizontal = 12.dp, vertical = 4.dp),
            )
        }
        // Відповіді немає довше за поріг (ADR-0104): підказка попросити нову картку.
        is HistoryEntry.NoReply -> Box(Modifier.fillMaxWidth().padding(vertical = 6.dp), contentAlignment = Alignment.Center) {
            Text(
                stringResource(R.string.no_reply_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.background(MaterialTheme.colorScheme.surface.copy(alpha = 0.9f), RoundedCornerShape(12.dp)).padding(horizontal = 12.dp, vertical = 8.dp),
            )
        }
        // Бульбашка — за шириною тексту, але не ширша за рядок без поля 48 dp з протилежного боку.
        is HistoryEntry.Received -> Row(Modifier.fillMaxWidth()) {
            BubbleBox(entry.text, Clock.hm(entry.sentAt), null, colors.other, colors.onOther, colors.muted, own = false, Modifier.weight(1f, fill = false))
            Spacer(Modifier.width(BUBBLE_GAP))
        }
        is HistoryEntry.Sent -> Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            Spacer(Modifier.width(BUBBLE_GAP))
            BubbleBox(entry.text, Clock.hm(entry.sentAt), entry.status, colors.own, colors.onOwn, colors.ownMuted, own = true, Modifier.weight(1f, fill = false))
        }
    }
}

@Composable
private fun BubbleBox(
    text: String,
    time: String,
    status: io.github.qrier_dev.qrier.ffi.SentStatus?,
    background: Color,
    content: Color,
    meta: Color,
    own: Boolean,
    modifier: Modifier,
) {
    val shape = if (own) RoundedCornerShape(18.dp, 18.dp, 4.dp, 18.dp) else RoundedCornerShape(18.dp, 18.dp, 18.dp, 4.dp)
    Surface(color = background, shape = shape, shadowElevation = 1.dp, modifier = modifier.widthIn(max = 480.dp)) {
        Column(modifier = Modifier.padding(start = 12.dp, end = 10.dp, top = 8.dp, bottom = 6.dp)) {
            Text(text, color = content, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.sensitive())
            Row(modifier = Modifier.align(Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                Text(time, color = meta, style = MaterialTheme.typography.labelSmall)
                if (status != null) {
                    Spacer(Modifier.width(4.dp))
                    StatusIcon(status, meta, delivered = content)
                }
            }
        }
    }
}

private val BUBBLE_GAP = 48.dp

/** Відступи нижньої панелі: смужка жестів, клавіатура й виріз камери збоку. */
private val BOTTOM_BAR_INSETS: WindowInsets
    @Composable get() = WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom)

/**
 * Поле вводу з круглою кнопкою надсилання. Лічильник байтів з'являється лише коли лишається менше 10 %, —
 * плашкою над рядком, поверх розмови: висота рядка не змінюється, текст поля не перекрито. Рядок піднімається
 * разом із клавіатурою (відступи `safeDrawing`: клавіатура, смужка жестів, виріз камери збоку).
 */
@Composable
private fun InputBar(draft: String, maxBytes: Int, enabled: Boolean, onChange: (String) -> Unit, onSend: () -> Unit) {
    val bytes = draft.toByteArray(Charsets.UTF_8).size
    val near = bytes > maxBytes * 9 / 10
    Box(modifier = Modifier.fillMaxWidth()) {
        Surface(color = MaterialTheme.colorScheme.surface, modifier = Modifier.fillMaxWidth()) {
            Row(
                // Низ — над смужкою жестів і клавіатурою; боки — поза вирізом камери в альбомній орієнтації.
                modifier = Modifier.windowInsetsPadding(BOTTOM_BAR_INSETS).padding(horizontal = 8.dp, vertical = 6.dp).testTag("input-bar"),
                verticalAlignment = Alignment.Bottom,
            ) {
                Box(modifier = Modifier.weight(1f)) {
                    TextField(
                        value = draft,
                        onValueChange = onChange,
                        placeholder = { Text(stringResource(R.string.message_placeholder)) },
                        maxLines = 5,
                        shape = RoundedCornerShape(24.dp),
                        colors = TextFieldDefaults.colors(
                            focusedIndicatorColor = Color.Transparent,
                            unfocusedIndicatorColor = Color.Transparent,
                            disabledIndicatorColor = Color.Transparent,
                        ),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).sensitive(),
                    )
                }
                Spacer(Modifier.width(8.dp))
                FilledIconButton(
                    onClick = onSend,
                    enabled = enabled && draft.isNotBlank() && bytes <= maxBytes,
                    modifier = Modifier.size(52.dp),
                ) { Icon(QIcons.Send, contentDescription = stringResource(R.string.send)) }
            }
        }
        if (near) {
            Text(
                stringResource(R.string.text_bytes, bytes, maxBytes),
                style = MaterialTheme.typography.labelMedium,
                color = if (bytes > maxBytes) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .layout { measurable, constraints ->
                        // Плашка стоїть над рядком: її висота не входить у висоту рядка.
                        val placeable = measurable.measure(constraints.copy(minWidth = 0, minHeight = 0))
                        layout(0, 0) { placeable.place(-placeable.width - 12.dp.roundToPx(), -placeable.height - 6.dp.roundToPx()) }
                    }
                    .background(if (bytes > maxBytes) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.surface, RoundedCornerShape(12.dp))
                    .padding(horizontal = 10.dp, vertical = 4.dp)
                    .testTag("byte-counter"),
            )
        }
    }
}

@Composable
fun LabelScreen(state: UiState, node: String, actions: Actions) {
    val contact = state.contacts.firstOrNull { it.nodeId == node }
    var label by remember(node, contact?.label) { mutableStateOf(contact?.label ?: "") }
    Page(topBar = { QTopBar(stringResource(R.string.label_edit), onBack = { actions.back() }) }) { padding ->
        ScrollBody(padding) {
            OutlinedTextField(
                value = label,
                onValueChange = { if (it.length <= state.maxLabelChars) label = it },
                label = { Text(stringResource(R.string.label)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().sensitive(),
            )
            Button(onClick = { actions.setLabel(node, label) }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                Text(stringResource(R.string.save))
            }
        }
    }
}

/** Підтвердження видалення контакта утриманням 2 с (ADR-0105): що зникне і що буде, якщо людина напише знову. */
@Composable
fun DeleteContactScreen(state: UiState, node: String, actions: Actions) {
    val contact = state.contacts.firstOrNull { it.nodeId == node }
    Page(topBar = { QTopBar(stringResource(R.string.delete_contact), onBack = { actions.back() }) }) { padding ->
        ScrollBody(padding) {
            if (contact != null) {
                Text(contactName(contact), style = MaterialTheme.typography.titleMedium, modifier = Modifier.sensitive())
            }
            Text(stringResource(R.string.delete_contact_note), style = MaterialTheme.typography.bodyMedium)
            HoldButton(text = stringResource(R.string.delete_contact_hold), onHeld = { actions.deleteContact(node) })
        }
    }
}

// --- Картки --------------------------------------------------------------------------------------------

@Composable
fun MyCardScreen(state: UiState, actions: Actions) {
    var days by remember { mutableStateOf(30u) }
    Page(topBar = { QTopBar(stringResource(R.string.my_card), onBack = { actions.back() }) }) { padding ->
        ScrollBody(padding) {
            if (state.fingerprint.isEmpty()) {
                FingerprintCard(stringResource(R.string.my_fingerprint), List(12) { "······" })
            } else {
                FingerprintCard(stringResource(R.string.my_fingerprint), state.fingerprint, stringResource(R.string.my_fingerprint_note))
            }
            Section(stringResource(R.string.card_days)) {
                FlowRow(modifier = Modifier.padding(12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for ((value, label) in listOf(7u to R.string.days_7, 30u to R.string.days_30, 90u to R.string.days_90)) {
                        FilterChip(selected = days == value, onClick = { days = value }, label = { Text(stringResource(label)) })
                    }
                }
            }
            Text(stringResource(R.string.card_one_person), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Button(onClick = { actions.saveCard(days) }, enabled = !state.busy, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                Text(stringResource(R.string.export_card), textAlign = TextAlign.Center)
            }
        }
    }
}

@Composable
fun AddContactScreen(state: UiState, actions: Actions) {
    var verified by remember { mutableStateOf(false) }
    var mutual by remember { mutableStateOf(false) }
    var label by remember { mutableStateOf("") }
    val preview = state.preview
    Page(topBar = { QTopBar(stringResource(R.string.add_contact), onBack = { actions.back() }) }) { padding ->
        if (preview == null) {
            Box(Modifier.fillMaxSize().padding(padding)) {
                EmptyState(
                    icon = QIcons.Document,
                    title = stringResource(R.string.add_contact_title),
                    text = stringResource(R.string.add_contact_explain),
                    action = stringResource(R.string.import_card),
                    onAction = { actions.pickCard() },
                )
            }
        } else {
            ScrollBody(padding) {
                if (preview.known) Text(stringResource(R.string.card_known), style = MaterialTheme.typography.bodyMedium)
                Text(
                    if (preview.expired) stringResource(R.string.card_expired) else stringResource(R.string.card_expires, Clock.date(preview.expiresAt)),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (preview.expired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FingerprintCard(stringResource(R.string.card_compare_short), preview.fingerprint, stringResource(R.string.card_compare))
                OutlinedTextField(
                    value = label,
                    onValueChange = { if (it.length <= state.maxLabelChars) label = it },
                    label = { Text(stringResource(R.string.label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().sensitive(),
                )
                Section(stringResource(R.string.card_checks)) {
                    CheckRow(stringResource(R.string.card_verified), verified) { verified = it }
                    SectionDivider()
                    CheckRow(stringResource(R.string.card_mutual), mutual) { mutual = it }
                }
                // Без звірки слів картка не додається (рішення власника 2026-11-25, ADR-0102).
                Button(
                    onClick = { actions.addContact(mutual, label) },
                    enabled = !preview.expired && verified && !state.busy,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                ) { Text(stringResource(R.string.add)) }
                OutlinedButton(onClick = { actions.pickCard() }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.import_other_card), textAlign = TextAlign.Center)
                }
            }
        }
    }
}

@Composable
private fun CheckRow(text: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    ListItem(
        headlineContent = { Text(text) },
        leadingContent = { Checkbox(checked = checked, onCheckedChange = onChange) },
        modifier = Modifier.clickable { onChange(!checked) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
    )
}

// --- Запити --------------------------------------------------------------------------------------------

@Composable
fun RequestsScreen(state: UiState, actions: Actions) {
    Page(topBar = { QTopBar(stringResource(R.string.requests_title), onBack = { actions.back() }) }) { padding ->
        when {
            state.loading && state.requests.isEmpty() -> LazyColumn(Modifier.fillMaxSize().padding(padding), userScrollEnabled = false) {
                items(3) { SkeletonContactRow() }
            }
            state.requests.isEmpty() -> Box(Modifier.fillMaxSize().padding(padding)) {
                EmptyState(QIcons.Inbox, stringResource(R.string.no_requests_title), stringResource(R.string.requests_explain))
            }
            else -> LazyColumn(Modifier.fillMaxSize().padding(padding)) {
                item(key = "explain") {
                    Text(
                        stringResource(R.string.requests_explain),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
                items(state.requests, key = { it.nodeId }) { request ->
                    val name = request.fingerprint.take(2).joinToString(" ").ifEmpty { stringResource(R.string.request_unknown) }
                    Row(
                        modifier = Modifier.animated(this).fillMaxWidth().height(ROW_HEIGHT)
                            .clickable { actions.open(Screen.Request(request.nodeId)) }.padding(horizontal = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Avatar(name, request.nodeId)
                        Spacer(Modifier.width(14.dp))
                        Column(Modifier.weight(1f)) {
                            Text(name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.sensitive())
                            Text(
                                pluralStringResource(R.plurals.messages_count, request.messages.toInt(), request.messages.toInt()),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(Clock.short(request.lastAt), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

@Composable
fun RequestScreen(state: UiState, node: String, actions: Actions) {
    val request = state.requests.firstOrNull { it.nodeId == node }
    var confirm by remember { mutableStateOf(false) }
    val colors = LocalQrierColors.current
    Page(
        topBar = { QTopBar(stringResource(R.string.request_title), onBack = { actions.back() }) },
        bottomBar = {
            Surface(color = MaterialTheme.colorScheme.surface) {
                Row(
                    modifier = Modifier.fillMaxWidth().windowInsetsPadding(BOTTOM_BAR_INSETS).padding(12.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OutlinedButton(onClick = { confirm = true }, enabled = !state.busy, modifier = Modifier.weight(1f).heightIn(min = 52.dp)) {
                        Text(stringResource(R.string.decline), color = MaterialTheme.colorScheme.error)
                    }
                    Button(onClick = { actions.accept(node) }, enabled = !state.busy, modifier = Modifier.weight(1f).heightIn(min = 52.dp)) {
                        Text(stringResource(R.string.accept))
                    }
                }
            }
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding).background(colors.chat),
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item(key = "explain") {
                Text(stringResource(R.string.request_explain), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            item(key = "fingerprint") {
                val words = request?.fingerprint.orEmpty()
                if (words.isEmpty()) {
                    FingerprintCard(stringResource(R.string.request_fingerprint), List(12) { "······" }, stringResource(R.string.fingerprint_computing))
                } else {
                    FingerprintCard(stringResource(R.string.request_fingerprint), words)
                }
            }
            items(state.conversation.size, key = { index -> keyOf(state.conversation[index], index) }) { index ->
                Box(Modifier.animated(this)) { Bubble(state.conversation[index]) }
            }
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
private fun SwitchRow(title: String, note: String?, checked: Boolean, onChange: (Boolean) -> Unit) {
    ListItem(
        headlineContent = { Text(title) },
        supportingContent = note?.let { { Text(it) } },
        trailingContent = { Switch(checked = checked, onCheckedChange = onChange) },
        modifier = Modifier.clickable { onChange(!checked) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
    )
}

@Composable
private fun LinkRow(title: String, note: String? = null, danger: Boolean = false, onClick: () -> Unit) {
    ListItem(
        headlineContent = { Text(title, color = if (danger) MaterialTheme.colorScheme.error else Color.Unspecified) },
        supportingContent = note?.let { { Text(it) } },
        modifier = Modifier.clickable(onClick = onClick),
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
    )
}

@Composable
fun SettingsScreen(state: UiState, local: Local, actions: Actions) {
    Page(topBar = { QTopBar(stringResource(R.string.settings), onBack = { actions.back() }) }) { padding ->
        ScrollBody(padding) {
            Section(stringResource(R.string.storage)) {
                val status = state.status
                ListItem(
                    headlineContent = { Text(stringResource(R.string.storage_profile)) },
                    supportingContent = {
                        Text(
                            if (status == null) "…" else stringResource(R.string.storage_used, status.percent.toInt(), sizeText(status.usedBytes.toLong()), sizeText(status.capacityBytes.toLong()), sizeText(status.profileBytes.toLong())),
                            minLines = 2,
                        )
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                SectionDivider()
                ListItem(
                    headlineContent = { Text(stringResource(R.string.vault_level)) },
                    supportingContent = { VaultLine(state.vault.level) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            Section(stringResource(R.string.network_section)) {
                LinkRow(stringResource(R.string.nearby_title), stringResource(netProblem(local.device) ?: R.string.net_status_open)) { actions.open(Screen.Nearby) }
                SectionDivider()
                ListItem(
                    headlineContent = { Text(stringResource(R.string.background)) },
                    supportingContent = {
                        Text(
                            stringResource(
                                when {
                                    local.device.backgroundRestricted -> R.string.background_restricted
                                    local.device.batteryOptimized -> R.string.background_optimized
                                    else -> R.string.background_ok
                                },
                            ),
                        )
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (!local.device.notifications) {
                    SectionDivider()
                    ListItem(
                        headlineContent = { Text(stringResource(R.string.permission_notifications_title)) },
                        supportingContent = { Text(stringResource(R.string.notifications_off)) },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
                SectionDivider()
                LinkRow(stringResource(R.string.background_settings)) { actions.openSystemSettings() }
            }
            Section(stringResource(R.string.presence)) {
                SwitchRow(stringResource(R.string.passive), stringResource(R.string.passive_note), state.status?.passive == true) { actions.setPassive(it) }
            }
            Section(stringResource(R.string.locking)) {
                LinkRow(stringResource(R.string.lock_now), stringResource(R.string.locking_note)) { actions.lock() }
                SectionDivider()
                SwitchRow(stringResource(R.string.lock_screen_off), null, local.lockOnScreenOff) { actions.setLockOnScreenOff(it) }
                SectionDivider()
                Text(stringResource(R.string.autolock), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp))
                FlowRow(modifier = Modifier.padding(12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (minutes in listOf(0, 5, 15, 60)) {
                        FilterChip(
                            selected = local.autolockMinutes == minutes,
                            onClick = { actions.setAutolockMinutes(minutes) },
                            label = { Text(if (minutes == 0) stringResource(R.string.autolock_off) else stringResource(R.string.autolock_minutes, minutes), maxLines = 1) },
                        )
                    }
                }
            }
            Section(stringResource(R.string.pin_change_section)) {
                LinkRow(stringResource(R.string.pin_change), stringResource(R.string.pin_change_note)) { actions.open(Screen.ChangePin) }
            }
            Section(stringResource(R.string.extra_pin)) {
                LinkRow(stringResource(R.string.pin_second), stringResource(R.string.pin_second_note)) { actions.open(Screen.ExtraPin(nuke = false)) }
                SectionDivider()
                LinkRow(stringResource(R.string.pin_nuke), stringResource(R.string.pin_nuke_note)) { actions.open(Screen.ExtraPin(nuke = true)) }
                SectionDivider()
                LinkRow(stringResource(R.string.responsibility)) { actions.open(Screen.Responsibility) }
            }
            Section(stringResource(R.string.nuke_title)) {
                Text(stringResource(R.string.nuke_note), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                Box(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp)) {
                    HoldButton(text = stringResource(R.string.nuke_hold), onHeld = { actions.nuke() })
                }
            }
            Section(stringResource(R.string.about)) {
                LinkRow(stringResource(R.string.diagnostics_title)) { actions.open(Screen.Diagnostics) }
                SectionDivider()
                LinkRow(stringResource(R.string.licenses)) { actions.open(Screen.Licenses) }
                SectionDivider()
                LinkRow(stringResource(R.string.about)) { actions.open(Screen.About) }
            }
        }
    }
}

/**
 * Другий профіль чи PIN стирання (ADR-0098): поточний PIN, новий, ще раз — та сама панель, прихована від
 * служб доступності; ті самі тексти в обох профілях. Крок — у моделі ([PinFlow]): видно «Крок N з 3»; заміна
 * другого профілю після третього кроку чекає утримання кнопки 2 с; поки PIN записується, панелі немає; при
 * розбіжності нового PIN майстер повертає на крок 2 і каже про це; «назад» на кроці 2–3 — попередній крок.
 */
@Composable
fun ExtraPinScreen(state: UiState, kind: PinFlowKind, actions: Actions) {
    val buffer = remember { PinBuffer() }
    val nuke = kind == PinFlowKind.NUKE
    val change = kind == PinFlowKind.CHANGE
    val flow = state.pinFlow?.takeIf { it.kind == kind }
    // Крок змінився (зокрема «назад» на попередній): цифри, набрані на панелі, не переходять на інший крок.
    LaunchedEffect(flow?.step, flow?.applying, flow?.confirming) { buffer.wipe() }
    val prompts = listOf(
        R.string.current_pin,
        when (kind) {
            PinFlowKind.NUKE -> R.string.new_pin
            PinFlowKind.CHANGE -> R.string.new_own_pin
            else -> R.string.second_pin
        },
        R.string.new_pin_repeat,
    )
    val title = when (kind) {
        PinFlowKind.NUKE -> R.string.pin_nuke
        PinFlowKind.CHANGE -> R.string.pin_change
        else -> R.string.pin_second
    }
    Page(topBar = { QTopBar(stringResource(title), onBack = { actions.back() }) }) { padding ->
        Box(Modifier.fillMaxSize().padding(padding).clearAndSetSemantics {}) {
            if (flow != null && flow.confirming) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp).testTag("pin-confirm"),
                    verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
                ) {
                    Text(stringResource(R.string.replace_confirm), style = MaterialTheme.typography.titleLarge)
                    Text(stringResource(R.string.second_warning), style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.error)
                    HoldButton(text = stringResource(R.string.replace_hold), onHeld = { actions.confirmPin() })
                }
            } else if (flow == null || flow.applying) {
                // Застосування (або екран, що вже йде): без панелі — натискати нічого.
                Column(
                    modifier = Modifier.fillMaxSize().padding(32.dp).testTag("pin-applying"),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Text(stringResource(R.string.extra_pin_applying), style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(16.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
            } else {
                PinLayout(
                    title = stringResource(prompts[flow.step - 1]),
                    // Той самий текст завжди, чи є вже такий PIN чи другий профіль, чи ні (ADR-0096, ADR-0098). Пояснення
                    // другого профілю — у рядку налаштувань; попередження — на першому кроці й на екрані підтвердження,
                    // щоб на кроках 2–3 рядок помилки мав місце й при великому шрифті.
                    prompt = stringResource(R.string.pin_step, flow.step, flow.steps) + when {
                        nuke -> "\n" + stringResource(R.string.pin_nuke_note) + "\n" + stringResource(R.string.pin_nuke_replace)
                        change -> "\n" + stringResource(R.string.pin_change_note)
                        flow.step == 1 -> "\n" + stringResource(R.string.second_warning)
                        else -> ""
                    },
                    buffer = buffer,
                    minLength = state.minPin,
                    enabled = !state.inputLocked,
                    error = (flow.message ?: state.error)?.let { stringResource(it) },
                    failures = state.pinFailures,
                    onSubmit = { pin -> actions.submitPin(pin) },
                )
            }
        }
    }
}

// --- Діагностика, ліцензії, про застосунок -------------------------------------------------------------

@Composable
fun DiagnosticsScreen(state: UiState, local: Local, actions: Actions) {
    Page(
        topBar = {
            QTopBar(
                stringResource(R.string.diagnostics_title),
                onBack = { actions.back() },
                actions = listOf(BarAction(QIcons.Document, stringResource(R.string.diagnostics_save)) { actions.saveDiagnostics() }),
            )
        },
    ) { padding ->
        LazyColumn(modifier = Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item(key = "note") {
                Text(stringResource(R.string.diagnostics_note), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            local.persistentJournal?.let { enabled ->
                item(key = "persist") {
                    Section(stringResource(R.string.diagnostics_debug)) {
                        SwitchRow(stringResource(R.string.diagnostics_persist), stringResource(R.string.diagnostics_persist_note), enabled) { actions.setPersistentJournal(it) }
                    }
                }
            }
            // Debug-збірка: журнал жесту «назад» (знахідка №14) — лише у збереженому файлі; тут стала примітка,
            // щоб екран (і знімки) не залежав від того, скільки переходів уже було.
            if (gestureJournal != null) {
                item(key = "gesture") {
                    Section(stringResource(R.string.diagnostics_gesture)) {
                        Text(stringResource(R.string.diagnostics_gesture_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            item(key = "bench") { BenchSection(state.bench, actions) }
            if (state.diagnostics.isEmpty()) {
                item(key = "empty") {
                    Box(Modifier.fillMaxWidth().heightIn(min = 240.dp)) {
                        EmptyState(QIcons.Document, stringResource(R.string.diagnostics_empty), stringResource(R.string.diagnostics_empty_hint))
                    }
                }
            }
            items(state.diagnostics.size) { index ->
                val entry = state.diagnostics[index]
                Column(Modifier.animated(this)) {
                    Text("${Clock.seconds(entry.at)} · ${entry.kind.name.lowercase()}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                    if (entry.detail.isNotEmpty()) Text(entry.detail, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

/** «Виміряти відбиток»: кнопка, поступ і таблиця результату (для власника; файл — через «Зберегти у файл…»). */
@Composable
private fun BenchSection(bench: BenchState?, actions: Actions) {
    Section(stringResource(R.string.bench_title)) {
        Text(stringResource(R.string.bench_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        OutlinedButton(
            onClick = { actions.benchFingerprint() },
            enabled = bench?.running != true,
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
        ) { Text(stringResource(R.string.bench_run)) }
        if (bench != null && bench.running) {
            Text(stringResource(R.string.bench_progress, bench.done.toInt(), bench.total.toInt()), style = MaterialTheme.typography.bodySmall)
        }
        bench?.result?.let { result ->
            result.rows.forEach { row ->
                val peak = row.peakKib?.let { " · " + stringResource(R.string.bench_peak, (it / 1024u).toInt()) } ?: ""
                Text(
                    stringResource(R.string.bench_row, row.memMib.toInt(), row.iterations.toInt(), row.medianMs.toInt(), row.minMs.toInt(), row.maxMs.toInt()) + peak,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Text(stringResource(R.string.bench_sha, result.sha256Us), style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
fun LicensesScreen(local: Local, actions: Actions) {
    Page(topBar = { QTopBar(stringResource(R.string.licenses), onBack = { actions.back() }) }) { padding ->
        LazyColumn(modifier = Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp)) {
            items(local.licenses.split("\n\n")) { block ->
                Text(block, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 6.dp))
            }
        }
    }
}

/** Довідка «Відповідальність людини» (ADR-0098): однакова в обох профілях. */
@Composable
fun ResponsibilityScreen(actions: Actions) {
    val items = listOf(
        R.string.responsibility_fill to R.string.responsibility_fill_text,
        R.string.responsibility_order to R.string.responsibility_order_text,
        R.string.responsibility_wipe to R.string.responsibility_wipe_text,
        R.string.responsibility_network to R.string.responsibility_network_text,
        R.string.responsibility_cards to R.string.responsibility_cards_text,
    )
    val system = listOf(
        R.string.responsibility_keyboard to R.string.responsibility_keyboard_text,
        R.string.responsibility_clipboard to R.string.responsibility_clipboard_text,
        R.string.responsibility_backup to R.string.responsibility_backup_text,
        R.string.responsibility_vpn to R.string.responsibility_vpn_text,
    )
    Page(topBar = { QTopBar(stringResource(R.string.responsibility), onBack = { actions.back() }) }) { padding ->
        ScrollBody(padding) {
            Text(stringResource(R.string.responsibility_intro), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = 4.dp))
            for ((title, text) in items) {
                Section(stringResource(title)) {
                    Text(stringResource(text), modifier = Modifier.padding(16.dp))
                }
            }
            // Чого застосунок не може в системі (ADR-0100).
            Text(stringResource(R.string.responsibility_system), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(start = 4.dp, top = 8.dp))
            Text(stringResource(R.string.responsibility_system_intro), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = 4.dp))
            for ((title, text) in system) {
                Section(stringResource(title)) {
                    Text(stringResource(text), modifier = Modifier.padding(16.dp))
                }
            }
        }
    }
}

@Composable
fun AboutScreen(state: UiState, local: Local, actions: Actions) {
    Page(topBar = { QTopBar(stringResource(R.string.about), onBack = { actions.back() }) }) { padding ->
        ScrollBody(padding) {
            Section(stringResource(R.string.app_name)) {
                Text(stringResource(R.string.about_text, local.version), modifier = Modifier.padding(16.dp))
                SectionDivider()
                Text(stringResource(R.string.about_network), modifier = Modifier.padding(16.dp))
                SectionDivider()
                Box(Modifier.padding(16.dp)) { VaultLine(state.vault.level) }
            }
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

/** Скільки рядків-заглушок показує список, поки дані читаються. */
private const val SKELETON_ROWS = 6

fun sizeText(bytes: Long): String = when {
    bytes >= 1L shl 30 -> "%.1f ГіБ".format(bytes.toDouble() / (1L shl 30))
    bytes >= 1L shl 20 -> "${bytes shr 20} МіБ"
    bytes >= 1L shl 10 -> "${bytes shr 10} КіБ"
    else -> "$bytes Б"
}
