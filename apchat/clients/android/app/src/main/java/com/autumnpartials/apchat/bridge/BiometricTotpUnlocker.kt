package com.autumnpartials.apchat.bridge

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import android.system.Os
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardwarove biometricke odemykani TOTP trezoru (Class 3 / BIOMETRIC_STRONG).
 *
 * Bezpecnostni vlastnosti:
 * - Klic `ap.apchat.totp.biometric.kek` (AES-256-GCM) je ulozen vyhradne v `AndroidKeyStore`
 *   (StrongBox na API 28+ s fallbackem na TEE pri `StrongBoxUnavailableException`).
 * - `setUserAuthenticationRequired(true)` + `setInvalidatedByBiometricEnrollment(true)`
 *   + `setRandomizedEncryptionRequired(true)`:
 *   pridani noveho otisku v systemu Android klic trvale zneplatni a vynuti zadani PINu/gesta.
 * - API 30+: `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` vyzaduje cerstvy otisk
 *   pri kazdem kryptografickem pouziti; API 26-29 pouziva `setUserAuthenticationValidityDurationSeconds(-1)`.
 * - V `filesDir/totp/biometric.wrap` je ulozena verzovana hlavicka `APBW` + `version=1` + `ivLen=12`,
 *   12B IV a AES-GCM ciphertext chraneny AAD (`header || KEY_ALIAS`), atomicky zapsany s `0700`/`0600` + `fsync`.
 * - Vsechny docasne `ByteArray` s PINem/gestem jsou okamzite nulovany ve `finally` i pri `ON_STOP`/`ON_DESTROY`.
 */
object BiometricTotpUnlocker {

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
    private const val WRAP_HEADER_LEN = 6 // 4B magic + 1B version + 1B ivLen

    private data class WrapPayload(
        val header: ByteArray,
        val iv: ByteArray,
        val ciphertext: ByteArray
    )

    fun biometricWrapFile(context: Context): File =
        File(File(context.filesDir, "totp"), WRAP_FILE_NAME)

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

    fun clearEnrollment(context: Context) {
        try {
            biometricWrapFile(context).delete()
        } catch (_: Exception) {
        }
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Exception) {
        }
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
                try {
                    activity.lifecycle.removeObserver(obs)
                } catch (_: Exception) {
                }
            }
            lifecycleObserver = null
        }

        try {
            if (!isBiometricAvailable(activity)) {
                pinCopy.fill(0)
                onError("Na zařízení není dostupná silná biometrie (BIOMETRIC_STRONG).")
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
                                ?: throw IllegalStateException("Chybí kryptografický objekt BiometricPrompt.")
                            val iv = cipher.iv
                            require(iv != null && iv.size == GCM_IV_LEN) {
                                "Neplatná délka GCM IV"
                            }
                            val header = buildWrapHeader()
                            cipher.updateAAD(buildGcmAad(header))
                            val ciphertext = cipher.doFinal(pinCopy)
                            writeWrapFile(activity, header, iv, ciphertext)
                            onSuccess()
                        } catch (_: UserNotAuthenticatedException) {
                            clearEnrollment(activity)
                            onError("Biometrické ověření nebylo dokončeno. Zkuste aktivaci znovu.")
                        } catch (_: InvalidKeyException) {
                            clearEnrollment(activity)
                            onError("Biometrický klíč je neplatný. Zkuste aktivaci znovu.")
                        } catch (_: Exception) {
                            clearEnrollment(activity)
                            onError("Nepodařilo se bezpečně uložit biometrický klíč.")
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

                    override fun onAuthenticationFailed() {
                        // Uzivatel muze prilozit prst znovu; pinCopy zustava az do uspechu/chyby/ON_STOP.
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
                .setTitle("Aktivovat odemčení otiskem")
                .setSubtitle("Potvrďte otisk pro šifrované uložení PINu/gesta TOTP trezoru")
                .setNegativeButtonText("Zrušit")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(encryptCipher))
        } catch (_: InvalidKeyException) {
            cleanupObserver()
            pinCopy.fill(0)
            clearEnrollment(activity)
            onError("Biometrický klíč se nepodařilo inicializovat.")
        } catch (_: Exception) {
            cleanupObserver()
            pinCopy.fill(0)
            onError("Chyba inicializace biometrie.")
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
            onError("Silná biometrie není na zařízení dostupná.")
            return
        }

        val payload = try {
            readWrapFile(activity)
        } catch (_: Exception) {
            clearEnrollment(activity)
            onError("Biometrický záznam chybí nebo je poškozen. Zadejte prosím PIN nebo gesto.")
            return
        }

        val decryptCipher = try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val secretKey = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (secretKey == null) {
                clearEnrollment(activity)
                onError("Biometrický klíč nebyl nalezen. Zadejte prosím PIN nebo gesto.")
                return
            }
            Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, payload.iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearEnrollment(activity)
            onError("Biometrické odemčení bylo zneplatněno změnou otisků v systému. Zadejte prosím PIN nebo gesto.")
            return
        } catch (_: UnrecoverableKeyException) {
            clearEnrollment(activity)
            onError("Biometrický klíč již nelze načíst a byl resetován. Zadejte prosím PIN nebo gesto.")
            return
        } catch (_: InvalidKeyException) {
            clearEnrollment(activity)
            onError("Biometrický klíč je neplatný a byl resetován. Zadejte prosím PIN nebo gesto.")
            return
        } catch (_: UserNotAuthenticatedException) {
            onError("Vyžadováno čerstvé biometrické ověření. Zkuste to znovu nebo zadejte PIN.")
            return
        } catch (_: Exception) {
            onError("Nelze připravit biometrické dešifrování. Zadejte prosím PIN nebo gesto.")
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
                            ?: throw IllegalStateException("Chybí kryptografický objekt BiometricPrompt.")
                        cipher.updateAAD(buildGcmAad(payload.header))
                        decryptedPin = cipher.doFinal(payload.ciphertext)
                        onPinDecrypted(decryptedPin)
                    } catch (_: KeyPermanentlyInvalidatedException) {
                        clearEnrollment(activity)
                        onError("Biometrické odemčení bylo zneplatněno změnou otisků v systému. Zadejte prosím PIN nebo gesto.")
                    } catch (_: AEADBadTagException) {
                        clearEnrollment(activity)
                        onError("Ověření integrity biometrického záznamu selhalo. Zadejte prosím PIN nebo gesto.")
                    } catch (_: UserNotAuthenticatedException) {
                        onError("Biometrické ověření vypršelo nebo nebylo dokončeno. Zkuste to znovu nebo zadejte PIN.")
                    } catch (_: InvalidKeyException) {
                        clearEnrollment(activity)
                        onError("Biometrický klíč je neplatný a byl resetován. Zadejte prosím PIN nebo gesto.")
                    } catch (_: UnrecoverableKeyException) {
                        clearEnrollment(activity)
                        onError("Biometrický klíč již nelze načíst a byl resetován. Zadejte prosím PIN nebo gesto.")
                    } catch (_: Exception) {
                        onError("Biometrické dešifrování selhalo. Zadejte prosím PIN nebo gesto.")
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
            .setTitle("Odemknout TOTP trezor")
            .setSubtitle("Přiložte prst pro odemčení izolované enklávy :totp")
            .setNegativeButtonText("Použít PIN / gesto")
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

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generateBiometricKeyWithSpec(useStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Fallback na TEE, pokud zarizeni nema StrongBox.
            }
        }
        return generateBiometricKeyWithSpec(useStrongBox = false)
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

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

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
        require(header.size == WRAP_HEADER_LEN) { "Neplatná délka hlavičky" }
        require(iv.size == GCM_IV_LEN) { "Neplatná délka IV: ${iv.size}" }
        val target = biometricWrapFile(context)
        val dir = target.parentFile ?: throw IllegalStateException("Chybí adresář pro biometrický soubor")
        if (!dir.exists()) {
            dir.mkdirs()
        }
        Os.chmod(dir.absolutePath, 448) // 0700

        val payload = ByteArray(header.size + iv.size + ciphertext.size)
        System.arraycopy(header, 0, payload, 0, header.size)
        System.arraycopy(iv, 0, payload, header.size, iv.size)
        System.arraycopy(ciphertext, 0, payload, header.size + iv.size, ciphertext.size)

        val tmp = File(dir, "$WRAP_FILE_NAME.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                Os.chmod(tmp.absolutePath, 384) // 0600
                fos.write(payload)
                fos.flush()
                fos.fd.sync()
            }
            Files.move(
                tmp.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
        } catch (e: Exception) {
            try {
                tmp.delete()
            } catch (_: Exception) {
            }
            throw e
        }
    }

    private fun readWrapFile(context: Context): WrapPayload {
        val raw = biometricWrapFile(context).readBytes()
        require(raw.size > WRAP_HEADER_LEN + GCM_IV_LEN + 16) { "Poškozený biometrický soubor" }
        for (i in WRAP_MAGIC.indices) {
            require(raw[i] == WRAP_MAGIC[i]) { "Neplatná hlavička biometrického souboru" }
        }
        require(raw[4] == WRAP_VERSION) { "Nepodporovaná verze biometrického souboru" }
        val ivLen = raw[5].toInt() and 0xFF
        require(ivLen == GCM_IV_LEN) { "Neplatná délka GCM IV v souboru" }

        val header = raw.copyOfRange(0, WRAP_HEADER_LEN)
        val iv = raw.copyOfRange(WRAP_HEADER_LEN, WRAP_HEADER_LEN + GCM_IV_LEN)
        val ciphertext = raw.copyOfRange(WRAP_HEADER_LEN + GCM_IV_LEN, raw.size)
        return WrapPayload(header, iv, ciphertext)
    }
}
