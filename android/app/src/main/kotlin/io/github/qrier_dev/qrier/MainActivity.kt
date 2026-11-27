package io.github.qrier_dev.qrier

import android.app.ActivityManager
import android.content.BroadcastReceiver
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.os.Bundle
import android.os.SystemClock
import android.os.storage.StorageManager
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewModelScope
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import io.github.qrier_dev.qrier.node.NodeService
import io.github.qrier_dev.qrier.ui.Device
import io.github.qrier_dev.qrier.ui.ModelActions
import io.github.qrier_dev.qrier.ui.PermissionKind
import io.github.qrier_dev.qrier.ui.Platform
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Clock
import io.github.qrier_dev.qrier.ui.PendingClear
import io.github.qrier_dev.qrier.ui.hideFromSystem
import io.github.qrier_dev.qrier.ui.gestureJournal
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/** Модель застосунку на рівні активності: переживає поворот екрана, але не смерть процесу. */
class AppViewModel(application: android.app.Application) : AndroidViewModel(application) {
    private val app = application as QrierApplication
    val model = AppModel(app.bridge, viewModelScope)
    val settings = LocalSettings(application.noBackupFilesDir.resolve("local-settings"))

    init {
        model.start()
        viewModelScope.launch { app.events.collect { model.onEvent(it) } }
        // «Заблокувати» у сповіщенні служби: блокує модель, як кнопка в застосунку.
        viewModelScope.launch { app.lockRequests.collect { model.lock() } }
    }
}

/**
 * Єдина активність (docs/plan-android-app.md, пп. 1, 8). `FLAG_SECURE` — до першого кадру: у переліку
 * нещодавніх заглушка, знімки й запис екрана заборонені. Дотики крізь накладені вікна відкидаються
 * (`filterTouchesWhenObscured`; на Android 16 це ще й позначає вікно чутливим для служб доступності).
 */
class MainActivity : ComponentActivity() {
    private val viewModel: AppViewModel by viewModels()
    private var local by mutableStateOf(Local())
    private var lastTouch = SystemClock.elapsedRealtime()

    private val saveCard = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) pendingCard?.let { write(uri, it) }
        pendingCard?.fill(0)
        pendingCard = null
        filing = false
    }
    private var pendingCard: ByteArray? = null

    /**
     * Системне вікно файлів (SAF) уже відкривається: подвійний дотик не відкриває другого (знахідка №12). Знімається,
     * коли вікно повернуло результат.
     */
    private var filing = false

    private val openCard = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        filing = false
        if (uri != null) readCard(uri)?.let { viewModel.model.inspectCard(it) }
    }

    private val saveDiagnostics = registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        filing = false
        if (uri != null) {
            val events = viewModel.model.state.value.diagnostics.joinToString("\n") { "${Clock.seconds(it.at)}\t${it.kind.name}\t${it.detail}" }
            // Debug-збірка: журнал жесту «назад» — окремим розділом (у release `gestureJournal` — `null`).
            val withGesture = gestureJournal?.let { journal -> events + "\n\n# gesture\n" + journal.lines().joinToString("\n") } ?: events
            // «Виміряти відбиток»: таблиця — окремим розділом, якщо вимір уже був.
            val text = viewModel.model.state.value.bench?.result?.let { withGesture + "\n\n" + it.text } ?: withGesture
            write(uri, text.toByteArray(Charsets.UTF_8))
        }
    }

    /** Дозвіл, про який зараз питає система; результат іде моделі й воротам мережі. */
    private var asking: PermissionKind? = null

    /** Дозволи, яких система більше не запитує (відмова «назавжди»): кнопка відкриває налаштування застосунку. */
    private val refused = mutableSetOf<PermissionKind>()

    private val askPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val kind = asking ?: return@registerForActivityResult
        asking = null
        if (!granted && !shouldShowRequestPermissionRationale(permissionOf(kind) ?: "")) refused += kind
        updateDevice()
        viewModel.model.permissionDone(kind)
    }

    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF && viewModel.settings.lockOnScreenOff) viewModel.model.lock()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // Від краю до краю: вміст під системними панелями й вирізом камери, відступи — від `Scaffold` кожного екрана.
        enableEdgeToEdge()
        super.onCreate(null)
        window.decorView.filterTouchesWhenObscured = true
        // Ні автозаповнення, ні Content Capture не бачать вікна (ADR-0100).
        hideFromSystem(window.decorView)
        ContextCompat.registerReceiver(this, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
        local = Local(
            lockOnScreenOff = viewModel.settings.lockOnScreenOff,
            autolockMinutes = viewModel.settings.autolockMinutes,
            persistentJournal = (application as QrierApplication).bridge.persistentJournal?.enabled(),
            freeBytes = freeBytes(),
            licenses = runCatching { assets.open("licenses.txt").use { it.readBytes().toString(Charsets.UTF_8) } }.getOrDefault(""),
            version = BuildConfig.VERSION_NAME,
            elapsed = { SystemClock.elapsedRealtime() },
        )
        lifecycleScope.launch { autolock() }
        val app = application as QrierApplication
        lifecycleScope.launch { app.network.state.collect { net -> local = local.copy(device = local.device.copy(net = net)) } }
        // Фонова служба — поки профіль відкрито (ADR-0097).
        lifecycleScope.launch {
            viewModel.model.state.map { it.phase }.distinctUntilChanged().collect { phase ->
                if (phase == Phase.UNLOCKED) {
                    if (!NodeService.start(this@MainActivity)) app.note(PlatformEvent.SERVICE_START_FAILED)
                } else if (phase != null) {
                    NodeService.stop(this@MainActivity)
                    // Журнал жесту (debug) називає відкриті екрани: на блокуванні й знищенні — геть, як і кільце діагностики.
                    gestureJournal?.clear()
                }
            }
        }
        setContent {
            val state by viewModel.model.state.collectAsStateWithLifecycle()
            // «Назад» (кнопка, жест із попереднім переглядом) веде ScreenHost; з кореня — вихід системою.
            QrierTheme {
                QrierApp(state, local, actions)
            }
        }
    }

    /** Застосунок знову на екрані: доробити прибирання нашого вмісту з буфера обміну (ADR-0100). */
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) getSystemService(ClipboardManager::class.java)?.let { PendingClear.onFocus(it) }
    }

    override fun onResume() {
        super.onResume()
        updateDevice()
    }

    /** Дозволи, сповіщення й обмеження у фоні — щоразу, як застосунок повертається на екран (їх змінюють у системі). */
    private fun updateDevice() {
        val app = application as QrierApplication
        app.network.permission(app.localNetworkPermitted())
        val restricted = getSystemService(ActivityManager::class.java)?.isBackgroundRestricted == true
        if (restricted && !local.device.backgroundRestricted) app.note(PlatformEvent.BACKGROUND_RESTRICTED)
        local = local.copy(
            device = local.device.copy(
                notifications = NotificationManagerCompat.from(this).areNotificationsEnabled(),
                batteryOptimized = getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(packageName) == false,
                backgroundRestricted = restricted,
            ),
        )
        viewModel.model.setMissing(PermissionKind.entries.filter { kind -> permissionOf(kind)?.let { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED } == true }.toSet())
    }

    /** Системна назва дозволу; `null` — на цій версії Android дозвіл не потрібен. */
    private fun permissionOf(kind: PermissionKind): String? = when (kind) {
        PermissionKind.NOTIFICATIONS -> QrierApplication.NOTIFICATIONS
        PermissionKind.LOCAL_NETWORK -> QrierApplication.LOCAL_NETWORK.takeIf { Build.VERSION.SDK_INT >= QrierApplication.LOCAL_NETWORK_SDK }
    }

    private fun openAppSettings() {
        runCatching { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null))) }
    }

    override fun onDestroy() {
        unregisterReceiver(screenOff)
        super.onDestroy()
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        lastTouch = SystemClock.elapsedRealtime()
        return super.dispatchTouchEvent(event)
    }

    /** Автоблокування без дій: типово вимкнене (відповідь власника 6). */
    private suspend fun autolock() {
        while (true) {
            delay(CHECK_MS)
            val minutes = viewModel.settings.autolockMinutes
            if (minutes > 0 && SystemClock.elapsedRealtime() - lastTouch > minutes * 60_000L) {
                viewModel.model.lock()
                lastTouch = SystemClock.elapsedRealtime()
            }
        }
    }

    private fun freeBytes(): Long? = runCatching {
        val storage = getSystemService(StorageManager::class.java)
        storage.getAllocatableBytes(storage.getUuidForPath(noBackupFilesDir))
    }.getOrNull()

    private fun write(uri: Uri, bytes: ByteArray) {
        runCatching { contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes) } }
    }

    /** Картка не більша за межу формату: файл більший — відмова до читання. */
    private fun readCard(uri: Uri): ByteArray? = runCatching {
        val size = contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize } ?: -1
        if (size !in 1..MAX_CARD) return@runCatching null
        contentResolver.openInputStream(uri)?.use { it.readBytes() }
    }.getOrNull()

    /** Дії екранів: модель — спільна з тестами взаємодії, тут лише те, що вміє тільки активність. */
    private val actions by lazy {
        ModelActions(viewModel.model, object : Platform {
            override fun finish() = this@MainActivity.finish()
            override fun saveCard(days: UInt) {
                if (filing) return
                filing = true
                lifecycleScope.launch {
                    pendingCard = viewModel.model.exportCard(days) ?: run {
                        filing = false
                        return@launch
                    }
                    saveCard.launch("qrier.qrier-card")
                }
            }
            override fun pickCard() {
                if (filing) return
                filing = true
                openCard.launch(arrayOf("*/*"))
            }
            override fun saveDiagnostics() {
                if (filing) return
                filing = true
                saveDiagnostics.launch("qrier-diagnostics.txt")
            }
            override fun setLockOnScreenOff(enabled: Boolean) {
                viewModel.settings.setLockOnScreenOff(enabled)
                local = local.copy(lockOnScreenOff = enabled)
            }
            override fun setAutolockMinutes(minutes: Int) {
                viewModel.settings.setAutolockMinutes(minutes)
                local = local.copy(autolockMinutes = minutes)
            }
            override fun requestPermission(kind: PermissionKind) {
                val permission = permissionOf(kind)
                when {
                    permission == null || checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED -> {
                        updateDevice()
                        viewModel.model.permissionDone(kind)
                    }
                    kind in refused -> openAppSettings()
                    asking == null -> {
                        asking = kind
                        askPermission.launch(permission)
                    }
                }
            }
            override fun openSystemSettings() = openAppSettings()
            override fun setPersistentJournal(enabled: Boolean) {
                val journal = (application as QrierApplication).bridge.persistentJournal ?: return
                runCatching { journal.setEnabled(enabled) }
                local = local.copy(persistentJournal = journal.enabled())
            }
        })
    }

    private companion object {
        const val CHECK_MS = 30_000L
        const val MAX_CARD = 64L * 1024
    }
}
