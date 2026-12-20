package com.autumnpartials.apchat.totp.enclave

import android.app.Application
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware KeyPort for `TotpVault` (`APTV4` Argon2id(PIN) + Hardware Keystore AES-256-GCM KEK) in `:totp` (C-05, M-28):
 * - Runs strictly inside the isolated `:totp` OS process (fail-closed check).
 * - Uses hardware-backed AES-256-GCM key `ap.apchat.totp.vault.keyport.kek` in Android Keystore
 *   (StrongBox with fallback to TEE; software keys rejected fail-closed).
 * - Atomically persists `master.wrap` (32B hardware installation binding key) and `epoch.wrap`
 *   (authenticated monotonic anti-rollback epoch) in `noBackupFilesDir/ap_totp` using temp file +
 *   `0600` + `fsync` + atomic rename.
 */
class TotpKeystoreKeyPort(context: Context) {

    private val appContext: Context = context.applicationContext
    private val lock = Any()

    init {
        val procName = Application.getProcessName()
        if (!procName.endsWith(":totp")) {
            throw SecurityException(
                "TotpKeystoreKeyPort may only run inside ':totp' process (current: $procName)"
            )
        }
    }

    private fun enclaveDir(): File =
        AtomicSecureFile.ensurePrivateDir(File(appContext.noBackupFilesDir, ENCLAVE_DIR_NAME))

    private fun masterWrapFile(): File = File(enclaveDir(), MASTER_WRAP_FILE)

    private fun epochWrapFile(): File = File(enclaveDir(), EPOCH_WRAP_FILE)

    /**
     * Wraps the 32B TOTP vault master/backoff key using Android Keystore AES-256-GCM bound to `master.wrap`.
     * Always zeroizes input `plainKey` in `finally`.
     */
    fun wrapKey(plainKey: ByteArray): ByteArray? = synchronized(lock) {
        var installationBind: ByteArray? = null
        try {
            if (plainKey.isEmpty()) return null
            val secretKey = loadOrCreateHardwareKekLocked()
            installationBind = loadOrCreateInstallationMasterBindingLocked(secretKey)

            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            if (iv == null || iv.size != GCM_IV_LEN) {
                return null
            }
            cipher.updateAAD(buildKeyPortAad(installationBind))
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
            installationBind?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    /**
     * Unwraps an AES-256-GCM wrapped vault key back into raw bytes (caller in C++ immediately zeroizes).
     */
    fun unwrapKey(wrappedKey: ByteArray): ByteArray? = synchronized(lock) {
        var installationBind: ByteArray? = null
        try {
            if (wrappedKey.size <= 1 + GCM_IV_LEN + 16) return null
            if (wrappedKey[0] != WRAP_FORMAT_VERSION) return null
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val secretKey = ks.getKey(KEY_ALIAS, null) as? SecretKey ?: return null
            verifyHardwareKeyFailClosed(ks, secretKey)

            // Fail-closed: if master.wrap is missing or tampered when unwrapping an existing vault, fail!
            installationBind = readExistingInstallationMasterBindingLocked(secretKey) ?: return null

            val iv = wrappedKey.copyOfRange(1, 1 + GCM_IV_LEN)
            val ciphertext = wrappedKey.copyOfRange(1 + GCM_IV_LEN, wrappedKey.size)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(buildKeyPortAad(installationBind))
            cipher.doFinal(ciphertext)
        } catch (_: Throwable) {
            null
        } finally {
            installationBind?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    /**
     * Reads authenticated monotonic epoch from `epoch.wrap` (>= 0, or -1 on tamper/error).
     */
    fun readEpoch(): Long = synchronized(lock) {
        try {
            val file = epochWrapFile()
            if (!file.exists()) return 0L
            val secretKey = loadOrCreateHardwareKekLocked()
            val epoch = decryptEpochFileLocked(file, secretKey)
            if (epoch < 0L) -1L else epoch
        } catch (_: Throwable) {
            -1L
        }
    }

    /**
     * Atomically writes new authenticated monotonic epoch (`0600` + `fsync` + `ATOMIC_MOVE`),
     * rejecting rollback (`epoch < current` -> `AP_VERIFICATION_FAILED = 11`).
     */
    fun writeEpoch(epoch: Long): Int = synchronized(lock) {
        if (epoch < 0L) return AP_INVALID_ARGUMENT
        return try {
            val file = epochWrapFile()
            val secretKey = loadOrCreateHardwareKekLocked()
            if (file.exists()) {
                val current = decryptEpochFileLocked(file, secretKey)
                if (current < 0L || epoch < current) {
                    return AP_VERIFICATION_FAILED
                }
            }
            val plain = ByteBuffer.allocate(8).putLong(epoch).array()
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            if (iv == null || iv.size != GCM_IV_LEN) return AP_IO
            cipher.updateAAD(EPOCH_AAD)
            val ct = cipher.doFinal(plain)
            Arrays.fill(plain, 0.toByte())

            val payload = ByteArray(4 + 1 + iv.size + ct.size)
            System.arraycopy(EPOCH_MAGIC, 0, payload, 0, 4)
            payload[4] = WRAP_FORMAT_VERSION
            System.arraycopy(iv, 0, payload, 5, iv.size)
            System.arraycopy(ct, 0, payload, 5 + iv.size, ct.size)
            AtomicSecureFile.writeAtomic0600(file, payload)
            AP_OK
        } catch (_: Throwable) {
            AP_IO
        }
    }

    /**
     * Invoked both from C++ `apchat_totp_reset_vault` (`destroy_key` callback) and full device wipe (H-21).
     * Shreds `master.wrap`, `epoch.wrap`, legacy prefs, and deletes `ap.apchat.totp.vault.keyport.kek`.
     */
    fun destroyHardwareKey(): Int = synchronized(lock) {
        val masterOk = AtomicSecureFile.shredAndDelete(masterWrapFile())
        val epochOk = AtomicSecureFile.shredAndDelete(epochWrapFile())
        runCatching {
            appContext.getSharedPreferences(LEGACY_PREFS_NAME, Context.MODE_PRIVATE)
                .edit().clear().commit()
        }
        val ksOk = try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
            !ks.containsAlias(KEY_ALIAS)
        } catch (_: Throwable) {
            false
        }
        if (masterOk && epochOk && ksOk) AP_OK else AP_DEVICE
    }

    private fun loadOrCreateInstallationMasterBindingLocked(secretKey: SecretKey): ByteArray {
        val file = masterWrapFile()
        if (file.exists()) {
            return readExistingInstallationMasterBindingLocked(secretKey)
                ?: throw SecurityException("Corrupted or tampered TOTP master.wrap")
        }
        val raw = ByteArray(32)
        SecureRandom().nextBytes(raw)
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val iv = cipher.iv
        require(iv != null && iv.size == GCM_IV_LEN) { "Invalid GCM IV length" }
        cipher.updateAAD(MASTER_WRAP_AAD)
        val ct = cipher.doFinal(raw)

        val payload = ByteArray(4 + 1 + 1 + iv.size + ct.size)
        System.arraycopy(MASTER_WRAP_MAGIC, 0, payload, 0, 4)
        payload[4] = WRAP_FORMAT_VERSION
        payload[5] = GCM_IV_LEN.toByte()
        System.arraycopy(iv, 0, payload, 6, iv.size)
        System.arraycopy(ct, 0, payload, 6 + iv.size, ct.size)
        AtomicSecureFile.writeAtomic0600(file, payload)
        return raw
    }

    private fun readExistingInstallationMasterBindingLocked(secretKey: SecretKey): ByteArray? {
        val file = masterWrapFile()
        if (!file.exists()) return null
        val blob = file.readBytes()
        if (blob.size != 6 + GCM_IV_LEN + 32 + 16) return null
        for (i in MASTER_WRAP_MAGIC.indices) {
            if (blob[i] != MASTER_WRAP_MAGIC[i]) return null
        }
        if (blob[4] != WRAP_FORMAT_VERSION || (blob[5].toInt() and 0xFF) != GCM_IV_LEN) {
            return null
        }
        val iv = blob.copyOfRange(6, 6 + GCM_IV_LEN)
        val ct = blob.copyOfRange(6 + GCM_IV_LEN, blob.size)
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(MASTER_WRAP_AAD)
        val plain = cipher.doFinal(ct)
        return if (plain.size == 32) plain else {
            Arrays.fill(plain, 0.toByte())
            null
        }
    }

    private fun decryptEpochFileLocked(file: File, secretKey: SecretKey): Long {
        val blob = file.readBytes()
        if (blob.size != 5 + GCM_IV_LEN + 8 + 16) return -1L
        for (i in EPOCH_MAGIC.indices) {
            if (blob[i] != EPOCH_MAGIC[i]) return -1L
        }
        if (blob[4] != WRAP_FORMAT_VERSION) return -1L
        val iv = blob.copyOfRange(5, 5 + GCM_IV_LEN)
        val ct = blob.copyOfRange(5 + GCM_IV_LEN, blob.size)
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(EPOCH_AAD)
        val plain = cipher.doFinal(ct)
        return try {
            if (plain.size != 8) -1L else ByteBuffer.wrap(plain).long
        } finally {
            Arrays.fill(plain, 0.toByte())
        }
    }

    private fun buildKeyPortAad(installationBind32: ByteArray): ByteArray {
        val out = ByteArray(KEYPORT_AAD_PREFIX.size + installationBind32.size)
        System.arraycopy(KEYPORT_AAD_PREFIX, 0, out, 0, KEYPORT_AAD_PREFIX.size)
        System.arraycopy(installationBind32, 0, out, KEYPORT_AAD_PREFIX.size, installationBind32.size)
        return out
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
            runCatching { ks.deleteEntry(KEY_ALIAS) }
            throw SecurityException(
                "Fail-closed: TotpKeystoreKeyPort requires hardware-backed Android Keystore (StrongBox/TEE)."
            )
        }
    }

    companion object {
        const val KEY_ALIAS = "ap.apchat.totp.vault.keyport.kek"
        const val ENCLAVE_DIR_NAME = "ap_totp"
        private const val MASTER_WRAP_FILE = "master.wrap"
        private const val EPOCH_WRAP_FILE = "epoch.wrap"
        private const val LEGACY_PREFS_NAME = "apchat_totp_enclave_epoch"

        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val GCM_IV_LEN = 12
        private const val WRAP_FORMAT_VERSION: Byte = 1

        private val MASTER_WRAP_MAGIC = "APTM".toByteArray(Charsets.US_ASCII)
        private val EPOCH_MAGIC = "APTE".toByteArray(Charsets.US_ASCII)
        private val MASTER_WRAP_AAD = "apchat.totp.master.wrap.v1".toByteArray(Charsets.US_ASCII)
        private val EPOCH_AAD = "apchat.totp.epoch.wrap.v1".toByteArray(Charsets.US_ASCII)
        private val KEYPORT_AAD_PREFIX = "apchat.totp.keyport.v2:".toByteArray(Charsets.US_ASCII)

        private const val AP_OK = 0
        private const val AP_INVALID_ARGUMENT = 1
        private const val AP_IO = 3
        private const val AP_DEVICE = 9
        private const val AP_VERIFICATION_FAILED = 11
    }
}
