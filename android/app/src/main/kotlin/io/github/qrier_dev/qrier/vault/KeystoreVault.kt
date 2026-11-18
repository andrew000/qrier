package io.github.qrier_dev.qrier.vault

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import io.github.qrier_dev.qrier.ffi.SecretVault
import io.github.qrier_dev.qrier.ffi.VaultException
import io.github.qrier_dev.qrier.ffi.VaultLevel
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Секрети профілю під ключем Android Keystore (docs/plan-android-app.md, п. 4; ADR-0090).
 *
 * Ключ AES-256-GCM з псевдонімом [ALIAS]: StrongBox, де він є, інакше апаратне сховище (TEE), інакше —
 * програмне (жирне попередження, не відмова). Ключ не прив'язаний до блокування екрана телефона
 * (`setUserAuthenticationRequired(false)`). Загорнуте — `IV ‖ шифротекст ‖ тег`.
 */
class KeystoreVault(private val context: Context) : SecretVault {
    private val keyStore: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun level(): VaultLevel {
        val key = key() ?: return predictedLevel()
        return levelOf(key)
    }

    override fun createKey() {
        try {
            destroyKey()
            if (hasStrongBox()) {
                try {
                    generate(strongBox = true)
                    return
                } catch (_: StrongBoxUnavailableException) {
                    // Повтор у TEE нижче.
                }
            }
            generate(strongBox = false)
        } catch (error: VaultException) {
            throw error
        } catch (error: Exception) {
            throw VaultException.Failed(error.javaClass.simpleName)
        }
    }

    override fun wrapSecrets(plain: ByteArray): ByteArray {
        try {
            val key = key() ?: throw VaultException.KeyUnavailable("немає ключа")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val sealed = cipher.doFinal(plain)
            return cipher.iv + sealed
        } catch (error: VaultException) {
            throw error
        } catch (error: Exception) {
            throw VaultException.Failed(error.javaClass.simpleName)
        } finally {
            plain.fill(0)
        }
    }

    override fun unwrapSecrets(wrapped: ByteArray): ByteArray {
        // Результат UniFFI копіює вже після повернення; затерти його звідси не можна (ADR-0090, обмеження).
        try {
            val key = key() ?: throw VaultException.KeyUnavailable("немає ключа")
            if (wrapped.size <= IV_LEN) throw VaultException.Failed("закоротко")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LEN))
            return cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
        } catch (error: VaultException) {
            throw error
        } catch (error: Exception) {
            throw VaultException.Failed(error.javaClass.simpleName)
        }
    }

    override fun destroyKey() {
        try {
            if (keyStore.containsAlias(ALIAS)) keyStore.deleteEntry(ALIAS)
        } catch (error: Exception) {
            throw VaultException.Failed(error.javaClass.simpleName)
        }
    }

    private fun key(): SecretKey? = keyStore.getKey(ALIAS, null) as SecretKey?

    private fun hasStrongBox(): Boolean =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    /** Рівень, який матиме новий ключ: до створення профілю користувач бачить його заздалегідь. */
    private fun predictedLevel(): VaultLevel =
        if (hasStrongBox()) VaultLevel.STRONG_BOX else probeLevel()

    /** Пробний ключ без StrongBox: рівень TEE чи програмний видно лише зі створеного ключа. */
    private fun probeLevel(): VaultLevel =
        try {
            generate(strongBox = false, alias = PROBE)
            val probe = keyStore.getKey(PROBE, null) as SecretKey
            levelOf(probe).also { keyStore.deleteEntry(PROBE) }
        } catch (_: Exception) {
            VaultLevel.UNAVAILABLE
        }

    private fun levelOf(key: SecretKey): VaultLevel {
        val info = SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> VaultLevel.STRONG_BOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> VaultLevel.TEE
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> VaultLevel.SOFTWARE
                else -> VaultLevel.TEE
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) VaultLevel.TEE else VaultLevel.SOFTWARE
        }
    }

    private fun generate(strongBox: Boolean, alias: String = ALIAS) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(KEY_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).apply {
            init(spec)
            generateKey()
        }
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val ALIAS = "qrier-profile"
        const val PROBE = "qrier-probe"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_BITS = 256
        const val IV_LEN = 12
        const val TAG_BITS = 128
    }
}
