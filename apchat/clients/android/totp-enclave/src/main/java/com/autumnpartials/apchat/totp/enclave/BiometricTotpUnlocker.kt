package com.autumnpartials.apchat.totp.enclave

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import java.io.File
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Class 3 (`BIOMETRIC_STRONG`) hardware biometric unlocker for `:totp-enclave`.
 * Stores `biometric.wrap` atomically in `context.noBackupFilesDir/ap_totp/biometric.wrap` (`0600` + `fsync`).
 */
internal object BiometricTotpUnlocker {

    const val KEY_ALIAS = "ap.apchat.totp.biometric.kek"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_LEN = 12
    private const val WRAP_FILE_NAME = "biometric.wrap"
    private const val WRAP_VERSION: Byte = 1
    private val WRAP_MAGIC = byteArrayOf(
        'A'.code.toByte(),
        'P'.code.toByte(),
        'B'.code.toByte(),
        'W'.code.toByte()
    )
    private const val WRAP_HEADER_LEN = 6

    private data class WrapPayload(
        val header: ByteArray,
        val iv: ByteArray,
        val ciphertext: ByteArray
    )

    fun biometricWrapFile(context: Context): File =
        File(
            AtomicSecureFile.ensurePrivateDir(File(context.noBackupFilesDir, TotpKeystoreKeyPort.ENCLAVE_DIR_NAME)),
            WRAP_FILE_NAME
        )

    fun isBiometricAvailable(context: Context): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isEnrolled(context: Context): Boolean {
        val file = biometricWrapFile(context)
        if (!file.exists() || file.length() <= (WRAP_HEADER_LEN + GCM_IV_LEN + 16).toLong()) {
            return false
        }
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.containsAlias(KEY_ALIAS)
        } catch (_: Exception) {
            false
        }
    }

    fun clearEnrollment(context: Context): Boolean {
        val fileOk = AtomicSecureFile.shredAndDelete(biometricWrapFile(context))
        runCatching { File(File(context.filesDir, "totp"), WRAP_FILE_NAME).delete() }
        val ksOk = try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
            true
        } catch (_: Exception) {
            false
        }
        return fileOk && ksOk
    }

    fun enrollPinForBiometry(
        activity: FragmentActivity,
        pinBytes: ByteArray,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
        onCancelled: () -> Unit = {}
    ) {
        val pinCopy = pinBytes.copyOf()
        var lifecycleObserver: DefaultLifecycleObserver? = null

        fun cleanupObserver() {
            lifecycleObserver?.let { obs ->
                runCatching { activity.lifecycle.removeObserver(obs) }
            }
            lifecycleObserver = null
        }

        try {
            if (!isBiometricAvailable(activity)) {
                pinCopy.fill(0)
                onError("BIOMETRIC_STRONG is not available on this device.")
                return
            }

            val secretKey = generateBiometricKey()
            val encryptCipher = Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, secretKey)
            }

            val executor = ContextCompat.getMainExecutor(activity)
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        cleanupObserver()
                        try {
                            val cipher = result.cryptoObject?.cipher
                                ?: throw IllegalStateException("Missing CryptoObject cipher")
                            val iv = cipher.iv
                            require(iv != null && iv.size == GCM_IV_LEN) { "Invalid GCM IV" }
                            val header = buildWrapHeader()
                            cipher.updateAAD(buildGcmAad(header))
                            val ciphertext = cipher.doFinal(pinCopy)
                            writeWrapFile(activity, header, iv, ciphertext)
                            onSuccess()
                        } catch (_: UserNotAuthenticatedException) {
                            clearEnrollment(activity)
                            onError("Biometric authentication was not completed.")
                        } catch (_: InvalidKeyException) {
                            clearEnrollment(activity)
                            onError("Biometric key is invalid.")
                        } catch (_: Exception) {
                            clearEnrollment(activity)
                            onError("Failed to save biometric key securely.")
                        } finally {
                            pinCopy.fill(0)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        cleanupObserver()
                        pinCopy.fill(0)
                        if (isCancellationError(errorCode)) {
                            onCancelled()
                        } else {
                            onError(errString.toString())
                        }
                    }
                }
            )

            val observer = object : DefaultLifecycleObserver {
                override fun onStop(owner: LifecycleOwner) {
                    prompt.cancelAuthentication()
                    pinCopy.fill(0)
                    cleanupObserver()
                }

                override fun onDestroy(owner: LifecycleOwner) {
                    prompt.cancelAuthentication()
                    pinCopy.fill(0)
                    cleanupObserver()
                }
            }
            lifecycleObserver = observer
            activity.lifecycle.addObserver(observer)

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Enable Biometric Unlock")
                .setSubtitle("Confirm biometrics to bind TOTP vault unlock to AndroidKeyStore")
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(encryptCipher))
        } catch (_: Exception) {
            cleanupObserver()
            pinCopy.fill(0)
            clearEnrollment(activity)
            onError("Failed to initialize biometric enrollment.")
        } finally {
            pinBytes.fill(0)
        }
    }

    fun unlockWithBiometry(
        activity: FragmentActivity,
        onPinDecrypted: (ByteArray) -> Unit,
        onError: (String) -> Unit,
        onCancelled: () -> Unit = {}
    ) {
        if (!isBiometricAvailable(activity)) {
            onError("BIOMETRIC_STRONG is not available.")
            return
        }

        val payload = try {
            readWrapFile(activity)
        } catch (_: Exception) {
            clearEnrollment(activity)
            onError("Biometric record missing or corrupted. Enter PIN or pattern.")
            return
        }

        val decryptCipher = try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val secretKey = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (secretKey == null) {
                clearEnrollment(activity)
                onError("Biometric key not found. Enter PIN or pattern.")
                return
            }
            Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, payload.iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearEnrollment(activity)
            onError("Biometric key invalidated by system enrollment change. Enter PIN or pattern.")
            return
        } catch (_: UnrecoverableKeyException) {
            clearEnrollment(activity)
            onError("Biometric key unrecoverable and reset. Enter PIN or pattern.")
            return
        } catch (_: InvalidKeyException) {
            clearEnrollment(activity)
            onError("Biometric key invalid and reset. Enter PIN or pattern.")
            return
        } catch (_: Exception) {
            onError("Cannot prepare biometric decryption. Enter PIN or pattern.")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    var decryptedPin: ByteArray? = null
                    try {
                        val cipher = result.cryptoObject?.cipher
                            ?: throw IllegalStateException("Missing CryptoObject cipher")
                        cipher.updateAAD(buildGcmAad(payload.header))
                        decryptedPin = cipher.doFinal(payload.ciphertext)
                        onPinDecrypted(decryptedPin)
                    } catch (_: KeyPermanentlyInvalidatedException) {
                        clearEnrollment(activity)
                        onError("Biometric key invalidated. Enter PIN or pattern.")
                    } catch (_: AEADBadTagException) {
                        clearEnrollment(activity)
                        onError("Biometric integrity verification failed. Enter PIN or pattern.")
                    } catch (_: Exception) {
                        onError("Biometric decryption failed. Enter PIN or pattern.")
                    } finally {
                        decryptedPin?.fill(0)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (isCancellationError(errorCode)) {
                        onCancelled()
                    } else {
                        onError(errString.toString())
                    }
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock TOTP Vault")
            .setSubtitle("Authenticate to unlock isolated :totp enclave")
            .setNegativeButtonText("Use PIN / Pattern")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(decryptCipher))
    }

    private fun isCancellationError(errorCode: Int): Boolean =
        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
            errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
            errorCode == BiometricPrompt.ERROR_CANCELED

    private fun generateBiometricKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) {
            ks.deleteEntry(KEY_ALIAS)
        }
        return try {
            generateBiometricKeyWithSpec(useStrongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generateBiometricKeyWithSpec(useStrongBox = false)
        }
    }

    private fun generateBiometricKeyWithSpec(useStrongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(useStrongBox)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun buildWrapHeader(): ByteArray = byteArrayOf(
        WRAP_MAGIC[0],
        WRAP_MAGIC[1],
        WRAP_MAGIC[2],
        WRAP_MAGIC[3],
        WRAP_VERSION,
        GCM_IV_LEN.toByte()
    )

    private fun buildGcmAad(header: ByteArray): ByteArray =
        header + KEY_ALIAS.toByteArray(Charsets.UTF_8)

    private fun writeWrapFile(context: Context, header: ByteArray, iv: ByteArray, ciphertext: ByteArray) {
        val payload = ByteArray(header.size + iv.size + ciphertext.size)
        System.arraycopy(header, 0, payload, 0, header.size)
        System.arraycopy(iv, 0, payload, header.size, iv.size)
        System.arraycopy(ciphertext, 0, payload, header.size + iv.size, ciphertext.size)
        AtomicSecureFile.writeAtomic0600(biometricWrapFile(context), payload)
    }

    private fun readWrapFile(context: Context): WrapPayload {
        val raw = biometricWrapFile(context).readBytes()
        require(raw.size > WRAP_HEADER_LEN + GCM_IV_LEN + 16) { "Corrupted biometric file" }
        for (i in WRAP_MAGIC.indices) {
            require(raw[i] == WRAP_MAGIC[i]) { "Invalid biometric header" }
        }
        require(raw[4] == WRAP_VERSION) { "Unsupported biometric version" }
        val ivLen = raw[5].toInt() and 0xFF
        require(ivLen == GCM_IV_LEN) { "Invalid biometric IV length" }
        return WrapPayload(
            header = raw.copyOfRange(0, WRAP_HEADER_LEN),
            iv = raw.copyOfRange(WRAP_HEADER_LEN, WRAP_HEADER_LEN + GCM_IV_LEN),
            ciphertext = raw.copyOfRange(WRAP_HEADER_LEN + GCM_IV_LEN, raw.size)
        )
    }
}
