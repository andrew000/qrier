package io.github.qrier_dev.qrier

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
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
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewModelScope
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ui.Actions
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Clock
import io.github.qrier_dev.qrier.ui.Local
import io.github.qrier_dev.qrier.ui.QrierApp
import io.github.qrier_dev.qrier.ui.QrierTheme
import io.github.qrier_dev.qrier.ui.Screen
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Модель застосунку на рівні активності: переживає поворот екрана, але не смерть процесу. */
class AppViewModel(application: android.app.Application) : AndroidViewModel(application) {
    private val app = application as QrierApplication
    val model = AppModel(app.bridge, viewModelScope)
    val settings = LocalSettings(application.noBackupFilesDir.resolve("local-settings"))

    init {
        model.start()
        viewModelScope.launch { app.events.collect { model.onEvent(it) } }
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
    }
    private var pendingCard: ByteArray? = null

    private val openCard = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) readCard(uri)?.let { viewModel.model.inspectCard(it) }
    }

    private val saveDiagnostics = registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        if (uri != null) {
            val text = viewModel.model.state.value.diagnostics.joinToString("\n") { "${Clock.time(it.at)}\t${it.kind.name}\t${it.detail}" }
            write(uri, text.toByteArray(Charsets.UTF_8))
        }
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
        ContextCompat.registerReceiver(this, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
        local = Local(
            lockOnScreenOff = viewModel.settings.lockOnScreenOff,
            autolockMinutes = viewModel.settings.autolockMinutes,
            persistentJournal = (application as QrierApplication).bridge.persistentJournal?.enabled(),
            freeBytes = freeBytes(),
            licenses = runCatching { assets.open("licenses.txt").use { it.readBytes().toString(Charsets.UTF_8) } }.getOrDefault(""),
            version = BuildConfig.VERSION_NAME,
        )
        lifecycleScope.launch { autolock() }
        setContent {
            val state by viewModel.model.state.collectAsStateWithLifecycle()
            // «Назад» (кнопка, жест із попереднім переглядом) веде ScreenHost; з кореня — вихід системою.
            QrierTheme {
                QrierApp(state, local, actions)
            }
        }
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

    private val actions = object : Actions {
        private val model get() = viewModel.model

        override fun open(screen: Screen) = model.open(screen)
        override fun back() {
            if (!model.back()) finish()
        }
        override fun create(pin: ByteArray, repeat: ByteArray, size: ProfileSizeChoice) {
            model.create(pin, repeat, size)
        }
        override fun unlock(pin: ByteArray) {
            model.unlock(pin)
        }
        override fun lock() {
            model.lock()
        }
        override fun nuke() {
            model.nuke()
        }
        override fun addPin(kind: PinKind, normal: ByteArray, new: ByteArray, repeat: ByteArray) {
            model.addPin(kind, normal, new, repeat)
        }
        override fun saveCard(days: UInt) {
            lifecycleScope.launch {
                pendingCard = model.exportCard(days) ?: return@launch
                saveCard.launch("qrier.qrier-card")
            }
        }
        override fun pickCard() = openCard.launch(arrayOf("*/*"))
        override fun addContact(mutual: Boolean, verified: Boolean, label: String) {
            model.addContact(mutual, verified, label)
        }
        override fun setLabel(node: String, label: String) {
            model.setLabel(node, label)
        }
        override fun verify(node: String) {
            model.verify(node)
        }
        override fun send(node: String, text: String) {
            model.send(node, text)
        }
        override fun accept(node: String) {
            model.accept(node)
        }
        override fun decline(node: String) {
            model.decline(node)
        }
        override fun setPassive(passive: Boolean) {
            model.setPassive(passive)
        }
        override fun saveDiagnostics() = saveDiagnostics.launch("qrier-diagnostics.txt")
        override fun setLockOnScreenOff(enabled: Boolean) {
            viewModel.settings.setLockOnScreenOff(enabled)
            local = local.copy(lockOnScreenOff = enabled)
        }
        override fun setAutolockMinutes(minutes: Int) {
            viewModel.settings.setAutolockMinutes(minutes)
            local = local.copy(autolockMinutes = minutes)
        }
        override fun setPersistentJournal(enabled: Boolean) {
            val journal = (application as QrierApplication).bridge.persistentJournal ?: return
            runCatching { journal.setEnabled(enabled) }
            local = local.copy(persistentJournal = journal.enabled())
        }
        override fun dismissMessage() = model.dismissMessage()
    }

    private companion object {
        const val CHECK_MS = 30_000L
        const val MAX_CARD = 64L * 1024
    }
}
