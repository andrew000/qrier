package io.github.qrier_dev.qrier.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle
import android.view.View
import android.view.inputmethod.EditorInfo
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.Clipboard
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.security.MessageDigest

/**
 * Що застосунок сам робить, щоб система не збирала вміст полів вводу й буфера обміну (ADR-0100, гілка
 * `system-hygiene`). Огортає весь інтерфейс; кожне поле вводу (повідомлення, мітка; PIN вводиться панеллю, не
 * полем) отримує ці правила без власного коду.
 *
 * **Клавіатура.** Кожне поле просить клавіатуру не вчитися на введеному (`IME_FLAG_NO_PERSONALIZED_LEARNING`):
 * Gboard і клавіатура Samsung тоді не додають слів у словник і не надсилають їх на навчання. Це прохання, а не
 * заборона: стороння клавіатура може його ігнорувати (довідка «Відповідальність людини»).
 *
 * **Буфер обміну.** Усе, що застосунок кладе в буфер (копіювання й вирізання з поля вводу), позначається як
 * чутливе (`ClipDescription.EXTRA_IS_SENSITIVE`, Android 13+): система не показує попереднього перегляду
 * вмісту. Через [CLIP_CLEAR_MS] вміст прибирається, якщо в буфері досі наш.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun PrivateText(content: @Composable () -> Unit) {
    val platform = LocalClipboard.current
    val manager = LocalContext.current.getSystemService(ClipboardManager::class.java)
    val scope = rememberCoroutineScope()
    val clipboard = remember(platform, manager) { PrivateClipboard(platform, manager, scope) }
    InterceptPlatformTextInput(
        interceptor = { request, session ->
            session.startInputMethod(
                PlatformTextInputMethodRequest { info -> request.createInputConnection(info).also { privateEditor(info) } },
            )
        },
    ) {
        CompositionLocalProvider(LocalClipboard provides clipboard, content = content)
    }
}

/**
 * Вікно застосунку закрите для автозаповнення (Autofill: менеджер паролів, «Samsung Pass») і для Content Capture
 * (Android 11+: служби системи, що бачать текст на екрані, — підказки, «розумний» вибір тексту). Ставиться на
 * `decorView`: усі вузли під ним виключені.
 */
fun hideFromSystem(view: View) {
    view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        view.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
    }
}

/** Прохання до клавіатури не вчитися на введеному (див. [PrivateText]). */
fun privateEditor(info: EditorInfo) {
    info.imeOptions = info.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
}

/** Через скільки мілісекунд наш вміст прибирається з буфера обміну. */
const val CLIP_CLEAR_MS = 60_000L

/**
 * Позначка чутливого вмісту (`ClipDescription.EXTRA_IS_SENSITIVE`, API 33). Рядком, бо `minSdk` 29: на Android
 * 10–12 система її не знає й мовчки ігнорує.
 */
const val EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"

/**
 * Буфер обміну застосунку: позначає наш вміст як чутливий і прибирає його через [clearAfterMs]. Прибирає лише
 * свій запис: застосунок пам'ятає SHA-256 скопійованого тексту (не сам текст), і якщо людина тим часом
 * скопіювала щось інше, буфер не чіпається. Якщо в мить прибирання застосунок у фоні, Android 10+ не дає
 * прочитати буфер — тоді [PendingClear] доробляє це, щойно застосунок знову на екрані
 * (`MainActivity.onWindowFocusChanged`).
 */
class PrivateClipboard(
    private val platform: Clipboard,
    private val manager: ClipboardManager,
    private val scope: CoroutineScope,
    private val clearAfterMs: Long = CLIP_CLEAR_MS,
) : Clipboard {
    private var job: Job? = null

    override suspend fun getClipEntry(): ClipEntry? = platform.getClipEntry()

    override suspend fun setClipEntry(clipEntry: ClipEntry?) {
        val clip = clipEntry?.clipData
        if (clip == null) {
            platform.setClipEntry(clipEntry)
            return
        }
        clip.description.extras = PersistableBundle().apply { putBoolean(EXTRA_IS_SENSITIVE, true) }
        platform.setClipEntry(clipEntry)
        val digest = digestOf(clip)
        job?.cancel()
        job = scope.launch {
            delay(clearAfterMs)
            if (!clearIfOurs(manager, digest)) PendingClear.digest = digest
        }
    }
}

/** Прибирання, відкладене, бо застосунок був у фоні (див. [PrivateClipboard]). */
object PendingClear {
    @Volatile
    var digest: String? = null

    /** Застосунок знову на екрані: прибрати наш вміст, якщо він досі в буфері. */
    fun onFocus(manager: ClipboardManager) {
        val wanted = digest ?: return
        // Застосунок на екрані, тож буфер читається; порожній буфер — прибирати нічого.
        clearIfOurs(manager, wanted)
        digest = null
    }
}

/**
 * Прибирає буфер, якщо в ньому досі запис із відбитком [digest]. `false` — запису прочитати не вдалося:
 * застосунок у фоні (Android 10+ не дає прочитати буфер) або буфер порожній; спробувати, коли застосунок знову
 * на екрані.
 */
fun clearIfOurs(manager: ClipboardManager, digest: String): Boolean {
    val clip = manager.primaryClip ?: return false
    if (digestOf(clip) == digest) manager.clearPrimaryClip()
    return true
}

/** SHA-256 тексту всіх елементів запису, шістнадцятковим рядком. */
private fun digestOf(clip: ClipData): String {
    val sha = MessageDigest.getInstance("SHA-256")
    for (index in 0 until clip.itemCount) {
        sha.update((clip.getItemAt(index).text ?: "").toString().toByteArray(Charsets.UTF_8))
        sha.update(0)
    }
    return sha.digest().joinToString("") { "%02x".format(it) }
}

/** Чи позначено запис як чутливий ([EXTRA_IS_SENSITIVE]). */
internal fun ClipDescription.isMarkedSensitive(): Boolean = extras?.getBoolean(EXTRA_IS_SENSITIVE) == true
