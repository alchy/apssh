package com.autumnpartials.apchat.bridge

import android.app.Application
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardwarovy KeyPort pro TOTP trezor v procesu :totp (volany z C++ pres JNI apchat_totp_open_with_key_port).
 *
 * Bezpecnostni vlastnosti:
 * - Smi bezet VYHRADNE v izolovanem OS procesu `:totp` (fail-closed kontrola pri inicializaci).
 * - Pouziva hardwarovy AES-256-GCM klic `ap.apchat.totp.vault.keyport.kek` v Android Keystore
 *   (StrongBox s fallbackem na TEE; softwarove emulovane klice jsou fail-closed odmitnuty).
 * - Monotonni `epoch` pro ochranu proti rollbacku trezoru a backoff pocitadla na disku je ulozen
 *   v `:totp`-privatnich `SharedPreferences` (`allowBackup="false"`, vylouceno v `data_extraction_rules.xml`).
 */
class TotpKeystoreKeyPort(context: Context) {

    private val appContext: Context = context.applicationContext
    private val lock = Any()

    init {
        val procName = Application.getProcessName()
        if (!procName.endsWith(":totp")) {
            throw SecurityException(
                "TotpKeystoreKeyPort smi bezet vyhradne v procesu ':totp' (aktualne: $procName)"
            )
        }
    }

    private fun prefs() =
        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /**
     * Zabali 32B master/backoff klic trezoru pomoci AES-256-GCM v Android Keystore.
     * Vstupni pole `plainKey` je okamzite vynulovano ve `finally`.
     */
    fun wrapKey(plainKey: ByteArray): ByteArray? = synchronized(lock) {
        try {
            if (plainKey.isEmpty()) return null
            val secretKey = loadOrCreateHardwareKekLocked()
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            if (iv == null || iv.size != GCM_IV_LEN) {
                return null
            }
            cipher.updateAAD(KEYPORT_AAD)
            val ciphertext = cipher.doFinal(plainKey)
            val out = ByteArray(1 + iv.size + ciphertext.size)
            out[0] = WRAP_FORMAT_VERSION
            System.arraycopy(iv, 0, out, 1, iv.size)
            System.arraycopy(ciphertext, 0, out, 1 + iv.size, ciphertext.size)
            out
        } catch (_: Throwable) {
            null
        } finally {
            Arrays.fill(plainKey, 0.toByte())
        }
    }

    /**
     * Rozbali AES-256-GCM zabaleny klic trezoru zpet na 32B surovy klic (JNI volajici okamzite vynuluje).
     */
    fun unwrapKey(wrappedKey: ByteArray): ByteArray? = synchronized(lock) {
        try {
            if (wrappedKey.size <= 1 + GCM_IV_LEN + 16) return null
            if (wrappedKey[0] != WRAP_FORMAT_VERSION) return null
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val secretKey = ks.getKey(KEY_ALIAS, null) as? SecretKey ?: return null
            verifyHardwareKeyFailClosed(ks, secretKey)

            val iv = wrappedKey.copyOfRange(1, 1 + GCM_IV_LEN)
            val ciphertext = wrappedKey.copyOfRange(1 + GCM_IV_LEN, wrappedKey.size)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(KEYPORT_AAD)
            cipher.doFinal(ciphertext)
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Nacte aktualni monotonni epochu trezoru z `:totp`-privatnich SharedPreferences (>= 0, nebo -1 pri chybe).
     */
    fun readEpoch(): Long = synchronized(lock) {
        try {
            val current = prefs().getLong(PREF_KEY_EPOCH, 0L)
            if (current < 0L) 0L else current
        } catch (_: Throwable) {
            -1L
        }
    }

    /**
     * Zapise novou monotonni epochu trezoru. Odmitne pokles hodnoty (AP_VERIFICATION_FAILED = 11).
     */
    fun writeEpoch(epoch: Long): Int = synchronized(lock) {
        if (epoch < 0L) return AP_INVALID_ARGUMENT
        return try {
            val current = prefs().getLong(PREF_KEY_EPOCH, 0L)
            if (epoch < current) {
                return AP_VERIFICATION_FAILED
            }
            val committed = prefs().edit().putLong(PREF_KEY_EPOCH, epoch).commit()
            if (committed) AP_OK else AP_IO
        } catch (_: Throwable) {
            AP_IO
        }
    }

    /**
     * Smaze HW KEK z Android Keystore a vynuluje ulozenou epochu (volano vyhradne pri explicitnim resetVault).
     */
    fun resetKeyPort() = synchronized(lock) {
        try {
            prefs().edit().clear().commit()
        } catch (_: Throwable) {
        }
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Throwable) {
        }
    }

    private fun loadOrCreateHardwareKekLocked(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = if (ks.containsAlias(KEY_ALIAS)) {
            ks.getKey(KEY_ALIAS, null) as? SecretKey
        } else {
            null
        }
        if (existing != null) {
            verifyHardwareKeyFailClosed(ks, existing)
            return existing
        }

        val generated = try {
            generateKekWithSpec(useStrongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generateKekWithSpec(useStrongBox = false)
        }
        verifyHardwareKeyFailClosed(ks, generated)
        return generated
    }

    private fun generateKekWithSpec(useStrongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(useStrongBox)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(spec)
        return generator.generateKey()
    }

    private fun verifyHardwareKeyFailClosed(ks: KeyStore, key: SecretKey) {
        val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
        val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        val isHardware = info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        if (!isHardware) {
            try {
                ks.deleteEntry(KEY_ALIAS)
            } catch (_: Throwable) {
            }
            throw SecurityException(
                "Fail-closed: TotpKeystoreKeyPort vyzaduje hardwarovy Android Keystore (StrongBox/TEE)."
            )
        }
    }

    companion object {
        const val KEY_ALIAS = "ap.apchat.totp.vault.keyport.kek"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val GCM_IV_LEN = 12
        private const val WRAP_FORMAT_VERSION: Byte = 1
        private const val PREFS_NAME = "apchat_totp_enclave_epoch"
        private const val PREF_KEY_EPOCH = "vault_epoch"
        private val KEYPORT_AAD = "apchat.totp.keyport.v1".toByteArray(Charsets.US_ASCII)

        private const val AP_OK = 0
        private const val AP_INVALID_ARGUMENT = 1
        private const val AP_IO = 3
        private const val AP_VERIFICATION_FAILED = 11
    }
}
