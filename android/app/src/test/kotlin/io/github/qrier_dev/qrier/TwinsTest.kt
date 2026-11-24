package io.github.qrier_dev.qrier

import io.github.qrier_dev.qrier.bridge.NodeBridge
import io.github.qrier_dev.qrier.ffi.EventSink
import io.github.qrier_dev.qrier.ffi.NodeConfig
import io.github.qrier_dev.qrier.ffi.NodeEvent
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ffi.QrierNode
import io.github.qrier_dev.qrier.ffi.SecretVault
import io.github.qrier_dev.qrier.ffi.VaultException
import io.github.qrier_dev.qrier.ffi.VaultLevel
import io.github.qrier_dev.qrier.ui.AppModel
import io.github.qrier_dev.qrier.ui.Screen
import io.github.qrier_dev.qrier.ui.UiState
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Android Keystore на JVM: AES-256-GCM із програмним ключем (як у `bindings-test`). */
private class JvmVault : SecretVault {
    private val key = AtomicReference<SecretKey?>(null)

    override fun level(): VaultLevel = VaultLevel.TEE

    override fun createKey() {
        if (key.get() == null) key.set(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
    }

    override fun wrapSecrets(plain: ByteArray): ByteArray {
        val secret = key.get() ?: throw VaultException.KeyUnavailable("немає ключа")
        try {
            val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secret, GCMParameterSpec(128, iv))
            return iv + cipher.doFinal(plain)
        } finally {
            plain.fill(0)
        }
    }

    override fun unwrapSecrets(wrapped: ByteArray): ByteArray {
        val secret = key.get() ?: throw VaultException.KeyUnavailable("немає ключа")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, wrapped, 0, 12))
        return cipher.doFinal(wrapped, 12, wrapped.size - 12)
    }

    override fun destroyKey() = key.set(null)
}

private class NoEvents : EventSink {
    override fun onEvent(event: NodeEvent) = Unit
}

/**
 * Тест симетрії на рівні інтерфейсу Android (ADR-0098, рішення власника 2026-11-19): модель застосунку над
 * справжнім містком (`NodeBridge` над `QrierNode`, бібліотека `libqrier_ffi.so` для JVM з тими самими фічами,
 * що й debug-збірка) проходить той самий сценарій з профілю X і з профілю Y. Стан, який бачать екрани, —
 * стек, фаза, повідомлення, помилка, крок майстра, лічильник невдач — збігається на кожному кроці.
 *
 * Бібліотеку збирає `just android-check` (властивість `qrier.lib`); без неї тест пропускається.
 */
class TwinsTest {
    private fun pin(text: String) = text.toByteArray(Charsets.US_ASCII)

    /** Те, що бачать екрани. */
    private data class Seen(
        val stack: List<Screen>,
        val phase: Phase?,
        val error: Int?,
        val notice: Int?,
        val flow: String?,
        val failures: Int,
    )

    private fun seen(state: UiState) = Seen(
        state.stack.screens,
        state.phase,
        state.error,
        state.notice,
        state.pinFlow?.let { "${it.kind} ${it.step} ${it.applying} ${it.confirming} ${it.message}" },
        state.pinFailures,
    )

    /** Чекає, доки стан моделі задовольнить [ready] (блокування й розблокування — у фоні), потім — [idle]. */
    private suspend fun AppModel.until(ready: (UiState) -> Boolean) {
        repeat(6000) {
            if (ready(state.value)) return idle()
            delay(10)
        }
        error("стан не настав: ${state.value}")
    }

    private suspend fun AppModel.idle() {
        repeat(6000) {
            val state = state.value
            if (!state.inputLocked && !state.loading) return
            delay(10)
        }
        error("модель не звільнилася: ${state.value}")
    }

    @Test
    fun `both profiles look the same in the model over the real library`() = runBlocking {
        val lib = System.getProperty("qrier.lib").orEmpty()
        assumeTrue("бібліотеку для JVM задає just android-check (-PqrierLib)", lib.isNotEmpty())
        val dir = Files.createTempDirectory("qrier-twins")
        val node = QrierNode(NodeConfig(dir.toString()), JvmVault(), NoEvents())
        try {
            val model = AppModel(NodeBridge(node, null), this, awaitsArrival = false)
            model.start()
            model.idle()
            model.open(Screen.Create)
            model.startCreatePin(ProfileSizeChoice.M256)
            model.submitPin(pin("111111"))
            model.submitPin(pin("111111"))
            model.until { it.phase == Phase.UNLOCKED && it.screen == Screen.Conversations }
            model.open(Screen.Settings)
            model.idle()
            model.open(Screen.ExtraPin(nuke = false))
            for (step in listOf("111111", "999999", "999999")) model.submitPin(pin(step))
            model.confirmPin()
            model.idle()
            assertEquals(R.string.second_ready, model.state.value.notice)

            val sides = mutableListOf<List<Seen>>()
            for ((own, other) in listOf("111111" to "999999", "999999" to "111111")) {
                val out = mutableListOf<Seen>()
                // Лічильник невдач спільний на пристрій (план, розділ 6, № 14): порівнюється приріст за сторону.
                val base = model.state.value.pinFailures
                suspend fun record() {
                    model.idle()
                    out += seen(model.state.value).let { it.copy(failures = it.failures - base) }
                }
                model.lock()
                model.until { it.phase == Phase.LOCKED && it.screen == Screen.Unlock }
                record()
                model.unlock(pin(own))
                model.until { it.phase == Phase.UNLOCKED && it.screen == Screen.Conversations }
                record()
                model.open(Screen.Settings)
                record()
                // Замінити другий профіль: новий PIN — чинний PIN іншого (дозволено), утримання.
                model.open(Screen.ExtraPin(nuke = false))
                for (step in listOf(own, other, other)) model.submitPin(pin(step))
                record()
                model.confirmPin()
                record()
                // PIN іншого профілю як поточний — як неправильний.
                model.open(Screen.ExtraPin(nuke = false))
                for (step in listOf(other, "555555", "555555")) model.submitPin(pin(step))
                model.confirmPin()
                record()
                model.back()
                record()
                // PIN стирання: успіх, потім PIN іншого профілю як новий — відмова.
                model.open(Screen.ExtraPin(nuke = true))
                for (step in listOf(own, "000000", "000000")) model.submitPin(pin(step))
                record()
                model.open(Screen.ExtraPin(nuke = true))
                for (step in listOf(own, other, other)) model.submitPin(pin(step))
                record()
                model.back()
                // Змінити PIN (ADR-0101): новий PIN — чинний PIN іншого (відмова), потім зміна й повернення
                // старого.
                model.open(Screen.ChangePin)
                record()
                for (step in listOf(own, other, other)) model.submitPin(pin(step))
                record()
                model.back()
                model.open(Screen.ChangePin)
                for (step in listOf(own, "131313", "131313")) model.submitPin(pin(step))
                record()
                model.open(Screen.ChangePin)
                for (step in listOf("131313", own, own)) model.submitPin(pin(step))
                record()
                model.open(Screen.Responsibility)
                record()
                sides += out
            }
            val (x, y) = sides
            assertEquals("X і Y бачать різне", x, y)
            assertEquals(R.string.second_ready, x[4].notice)
            assertEquals(R.string.nuke_set, x[7].notice)
            assertTrue("відмова заміни з PIN іншого профілю", x[5].flow!!.contains(R.string.extra_pin_failed.toString()))
            assertTrue("відмова PIN стирання", x[8].flow!!.contains(R.string.extra_pin_failed.toString()))
            assertTrue("відмова зміни PIN", x[10].flow!!.contains(R.string.extra_pin_failed.toString()))
            assertEquals(R.string.pin_changed, x[11].notice)
            assertEquals(R.string.pin_changed, x[12].notice)
            model.lock()
            model.until { it.phase == Phase.LOCKED }
            coroutineContext.cancelChildren()
        } finally {
            node.destroy()
            dir.toFile().deleteRecursively()
        }
    }
}
