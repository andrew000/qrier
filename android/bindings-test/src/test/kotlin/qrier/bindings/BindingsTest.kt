package qrier.bindings

import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import io.github.qrier_dev.qrier.ffi.CreateProgress
import io.github.qrier_dev.qrier.ffi.zeroizedBlocks
import io.github.qrier_dev.qrier.ffi.DiagnosticKind
import io.github.qrier_dev.qrier.ffi.PlatformEvent
import io.github.qrier_dev.qrier.ffi.EventSink
import io.github.qrier_dev.qrier.ffi.HistoryEntry
import io.github.qrier_dev.qrier.ffi.NodeConfig
import io.github.qrier_dev.qrier.ffi.NodeEvent
import io.github.qrier_dev.qrier.ffi.Phase
import io.github.qrier_dev.qrier.ffi.PinKind
import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice
import io.github.qrier_dev.qrier.ffi.QrierException
import io.github.qrier_dev.qrier.ffi.QrierNode
import io.github.qrier_dev.qrier.ffi.SecretVault
import io.github.qrier_dev.qrier.ffi.SentStatus
import io.github.qrier_dev.qrier.ffi.VaultException
import io.github.qrier_dev.qrier.ffi.VaultLevel

/** Довжина файлу профілю в тестах, як у тестах Rust. */
private const val FILE_LEN: ULong = 4_194_304UL

private fun pin(text: String): ByteArray = text.toByteArray(Charsets.US_ASCII)

/**
 * Сховище секретів на JVM: AES-256-GCM, як Android Keystore, але з програмним ключем. Так саме виглядатиме
 * реалізація застосунку, лише ключ житиме в `AndroidKeyStore`.
 */
private class JvmVault(var level: VaultLevel = VaultLevel.TEE) : SecretVault {
    private val key = AtomicReference<SecretKey?>(null)
    var failUnwrap: (() -> Nothing)? = null

    override fun level(): VaultLevel = level

    override fun createKey() {
        if (key.get() == null) {
            key.set(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
        }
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
        failUnwrap?.invoke()
        val secret = key.get() ?: throw VaultException.KeyUnavailable("немає ключа")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, wrapped, 0, 12))
        return cipher.doFinal(wrapped, 12, wrapped.size - 12)
    }

    override fun destroyKey() {
        key.set(null)
    }

    fun hasKey() = key.get() != null
}

private class Events : EventSink {
    val seen = CopyOnWriteArrayList<NodeEvent>()

    override fun onEvent(event: NodeEvent) {
        seen.add(event)
    }
}

private class Progress : CreateProgress {
    val last = AtomicReference<Pair<ULong, ULong>?>(null)

    override fun onProgress(done: ULong, total: ULong) {
        last.set(done to total)
    }
}

class BindingsTest {
    private val dirs = mutableListOf<Path>()

    private fun node(vault: SecretVault = JvmVault()): QrierNode {
        val dir = Files.createTempDirectory("qrier-bindings")
        dirs.add(dir)
        return QrierNode.forTests(NodeConfig(dir.toString()), vault, Events(), FILE_LEN)
    }

    @AfterTest
    fun cleanUp() {
        dirs.forEach { it.toFile().deleteRecursively() }
    }

    @Test
    fun `the profile lifecycle works through the bindings`() = runBlocking {
        val vault = JvmVault(VaultLevel.STRONG_BOX)
        val node = node(vault)
        val state = node.state()
        assertEquals(Phase.NO_PROFILE, state.phase)
        assertEquals(VaultLevel.STRONG_BOX, state.vault.level)
        assertEquals(6u, state.minPinLen)

        assertFailsWith<QrierException.ShortPin> {
            node.create(pin("12"), ProfileSizeChoice.M256, Progress())
        }
        val progress = Progress()
        node.create(pin("481516"), ProfileSizeChoice.M256, progress)
        assertEquals(2u * FILE_LEN to 2u * FILE_LEN, progress.last.get())
        assertTrue(vault.hasKey())
        assertEquals(Phase.UNLOCKED, node.state().phase)
        assertEquals(6, node.myFingerprint().size)
        assertEquals(VaultLevel.STRONG_BOX, node.status().vault.level)

        node.lock()
        assertEquals(Phase.LOCKED, node.state().phase)
        assertFailsWith<QrierException.WrongPin> { node.unlock(pin("000000")) }
        assertFailsWith<QrierException.State> { node.lock() }
        node.unlock(pin("481516"))
        node.setPin(PinKind.SECOND_PROFILE, pin("481516"), pin("777777"))
        // PIN другого профілю як поточний — як неправильний (ADR-0098).
        assertFailsWith<QrierException.WrongPin> {
            node.setPin(PinKind.NUKE, pin("777777"), pin("888888"))
        }
        node.lock()
        node.unlock(pin("777777"))
        // Другий профіль рівноправний: PIN стирання записується й з нього.
        node.setPin(PinKind.NUKE, pin("777777"), pin("888888"))
        node.lock()
        node.unlock(pin("481516"))
        node.nuke()
        assertEquals(Phase.NO_PROFILE, node.state().phase)
        assertFalse(vault.hasKey(), "ключ знищено")
        node.destroy()
    }

    @Test
    fun `keystore failures from Kotlin become errors in Rust`() = runBlocking {
        val unavailable = node(JvmVault(VaultLevel.UNAVAILABLE))
        assertEquals(VaultLevel.UNAVAILABLE, unavailable.state().vault.level)
        assertFailsWith<QrierException.Vault> {
            unavailable.create(pin("481516"), ProfileSizeChoice.M256, Progress())
        }

        val vault = JvmVault(VaultLevel.SOFTWARE)
        val node = node(vault)
        node.create(pin("481516"), ProfileSizeChoice.M256, Progress())
        assertEquals(VaultLevel.SOFTWARE, node.status().vault.level)
        node.lock()
        // Виняток з переліку VaultException і будь-який інший — для розблокування однаково неправильний PIN.
        vault.failUnwrap = { throw VaultException.Busy("StrongBox зайнятий") }
        assertFailsWith<QrierException.WrongPin> { node.unlock(pin("481516")) }
        vault.failUnwrap = { throw IllegalStateException("неочікуване") }
        assertFailsWith<QrierException.WrongPin> { node.unlock(pin("481516")) }
        vault.failUnwrap = null
        node.unlock(pin("481516"))
        unavailable.destroy()
        node.destroy()
    }

    @Test
    fun `records, sealed classes and errors cross the bridge`() = runBlocking {
        val alice = node()
        val bob = node()
        alice.create(pin("481516"), ProfileSizeChoice.M256, Progress())
        bob.create(pin("481516"), ProfileSizeChoice.M256, Progress())

        assertFailsWith<QrierException.Days> { alice.exportCard(8u) }
        assertFailsWith<QrierException.BadCard> { bob.inspectCard(byteArrayOf(1, 2, 3)) }
        assertFailsWith<QrierException.NoCard> { bob.addContact(99u, true, false, "") }

        val card = alice.exportCard(7u)
        val preview = bob.inspectCard(card)
        assertFalse(preview.expired)
        assertEquals(alice.myFingerprint(), preview.fingerprint)
        val id = bob.addContact(preview.token, true, true, "Аліса")
        assertEquals(preview.nodeId, id)
        val contact = bob.contacts().single()
        assertEquals("Аліса", contact.label)
        assertTrue(contact.verified && contact.mutual)

        assertFailsWith<QrierException.TextLength> { bob.send(id, "   ") }
        val sent = bob.send(id, "привіт, Алісо")
        val entry = bob.conversation(id).single() as HistoryEntry.Sent
        assertEquals("привіт, Алісо", entry.text)
        assertEquals(sent.bundleId, entry.bundleId)
        assertEquals(SentStatus.QUEUED, entry.status)
        assertEquals(0, bob.requests().size)
        assertTrue(bob.nearby().peers.isEmpty())

        bob.setPresence(true)
        assertTrue(bob.status().passive)
        alice.destroy()
        bob.destroy()
    }

    @Test
    fun `the library installs the zeroizing allocator`() = runBlocking {
        // Лічильник росте лише тоді, коли блоки купи Rust звільняє ZeroizingAlloc (ADR-0090). Якби бібліотека
        // не поставила його глобальним, будь-які виклики містка лишили б лічильник нулем.
        val before = zeroizedBlocks()
        val node = node()
        node.state()
        node.diagnostics()
        val after = zeroizedBlocks()
        assertTrue(after > before, "ZeroizingAlloc не звільнив жодного блоку: $before → $after")
    }

    @Test
    fun `parallel coroutines share one node`() = runBlocking {
        val node = node()
        node.create(pin("481516"), ProfileSizeChoice.M256, Progress())
        val phases = (1..32).map { async { node.state().phase } }.awaitAll()
        assertTrue(phases.all { it == Phase.UNLOCKED })
        val fingerprints = (1..32).map { async { node.myFingerprint() } }.awaitAll()
        assertEquals(1, fingerprints.toSet().size)
        node.destroy()
    }

    @Test
    fun `diagnostics carry codes, not data`() = runBlocking {
        val node = node()
        node.create(pin("481516"), ProfileSizeChoice.M256, Progress())
        assertTrue(node.diagnostics().any { it.kind == DiagnosticKind.OPENED })
        node.lock()
        assertTrue(node.diagnostics().isEmpty(), "блокування очищає кільце")
        assertFailsWith<QrierException.WrongPin> { node.unlock(pin("000000")) }
        val failed = node.diagnostics().single()
        assertEquals(DiagnosticKind.FAILED, failed.kind)
        assertEquals("unlock: wrongPin", failed.detail)
        node.destroy()
    }

    @Test
    fun `the network gate and platform events cross the bridge`() = runBlocking {
        val node = node()
        node.setNetwork(true)
        node.setNetwork(false)
        node.notePlatform(PlatformEvent.WIFI_LOST)
        node.notePlatform(PlatformEvent.LOCAL_NETWORK_DENIED)
        val entries = node.diagnostics()
        assertEquals(listOf(DiagnosticKind.PLATFORM, DiagnosticKind.PLATFORM), entries.map { it.kind })
        assertEquals(listOf("Wi-Fi немає", "дозволу на локальну мережу немає"), entries.map { it.detail })
        node.destroy()
    }

    @Test
    fun `the bindings of a build without debug-diagnostics have no persistent journal`() {
        val names = QrierNode::class.java.methods.map { it.name.lowercase() }
        assertTrue(names.contains("diagnostics"))
        assertFalse(names.any { it.contains("persistent") }, "журналу між запусками немає: $names")
    }

    @Test
    fun `byte arrays survive the round trip unchanged`() = runBlocking {
        val node = node()
        node.create(pin("481516"), ProfileSizeChoice.M256, Progress())
        val card = node.exportCard(90u)
        assertContentEquals(card, card.copyOf())
        assertEquals(node.inspectCard(card).nodeId, node.inspectCard(card).nodeId)
        node.destroy()
    }
}
