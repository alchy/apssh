package com.autumnpartials.apchat

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.autumnpartials.apchat.bridge.APChatCorePort
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.AndroidKeystoreAdapter
import com.autumnpartials.apchat.bridge.IpcTotpEnclaveClient
import com.autumnpartials.apchat.bridge.LiveAPChatCoreAdapter
import com.autumnpartials.apchat.ui.APChatApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hlavni aktivita APChat (bezi v hlavnim procesu aplikace).
 * - Dedi z `FragmentActivity` kvuli hardwarovemu `BiometricPrompt` pro TOTP trezor.
 * - Komunikuje s TOTP enklavou VYHRADNE pres `IpcTotpEnclaveClient` (AIDL do procesu `:totp`).
 * - Po pripojeni sluzby `:totp` automaticky otevre trezor v `filesDir/totp/vault.aptotp`.
 * - Pri startu asynchronne na `Dispatchers.IO` otevre a spusti jadro (`corePort.open` + `corePort.start`)
 *   bez blokovani Main threadu; master klic DB je chranen v Android Keystore (AES-256-GCM).
 * - Pri otevrenem TOTP trezoru, QR parovani i DeviceRegistrationWizard nastavuje `FLAG_SECURE`.
 * - Pri `onStop()` okamzite zamyka TOTP enklavu a vola `onBackground()` na jadru chatu.
 */
class MainActivity : FragmentActivity() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var totpClient: IpcTotpEnclaveClient
    private lateinit var viewModel: APChatViewModel
    private var corePort: APChatCorePort? = null
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        val vaultFile = File(File(filesDir, "totp"), "vault.aptotp")
        totpClient = IpcTotpEnclaveClient(
            context = applicationContext,
            onConnected = { client ->
                lifecycleScope.launch(Dispatchers.IO) {
                    client.openVault(vaultFile.absolutePath, kdfIterations = 0)
                }
            }
        ).apply { bind() }

        corePort = try {
            LiveAPChatCoreAdapter()
        } catch (_: UnsatisfiedLinkError) {
            // Fallback pouze pri chybejici nativni knihovne (napr. preview/host prostredi).
            null
        } catch (_: Throwable) {
            null
        }

        viewModel = APChatViewModel(
            corePort = corePort,
            totpPort = totpClient,
            usePreviewData = false
        )

        corePort?.setWakeCallback {
            mainHandler.post { viewModel.onCoreWake() }
        }

        // Zive otevreni a start nativniho jadra na Dispatchers.IO (nikdy neblokovat Main thread).
        if (corePort != null) {
            val storeDir = File(filesDir, "apchat_store")
            lifecycleScope.launch(Dispatchers.IO) {
                if (!storeDir.exists()) {
                    storeDir.mkdirs()
                }
                val masterKeyHexBytes = try {
                    loadOrCreateWrappedCoreMasterKeyHex(storeDir)
                } catch (e: Exception) {
                    viewModel.reportKeystoreFailure(
                        e.message ?: "Nepodařilo se načíst šifrovací klíč lokální databáze z Android Keystore."
                    )
                    return@launch
                }
                viewModel.initializeCore(storeDir.absolutePath, masterKeyHexBytes)
            }
        }

        registerNetworkCallback()

        setContent {
            APChatApp(
                viewModel = viewModel,
                totpEnclave = totpClient,
                onSecureScreenChanged = ::setSecureFlag,
                onCleanupHardwareKeys = {
                    try {
                        AndroidKeystoreAdapter("apchat").deleteAllRealmKeys()
                        deleteCoreMasterKey(File(filesDir, "apchat_store"))
                    } catch (_: Throwable) {
                    }
                }
            )
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.onAppForeground()
    }

    override fun onStop() {
        viewModel.onAppBackground()
        super.onStop()
    }

    override fun onDestroy() {
        unregisterNetworkCallback()
        corePort?.setWakeCallback(null)
        corePort?.close()
        corePort?.free()
        corePort = null
        viewModel.close()
        totpClient.unbind()
        super.onDestroy()
    }

    private fun registerNetworkCallback() {
        val port = corePort ?: return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                port.onNetworkChanged()
            }

            override fun onLost(network: Network) {
                port.onNetworkChanged()
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                port.onNetworkChanged()
            }
        }
        try {
            cm.registerDefaultNetworkCallback(callback)
            connectivityManager = cm
            networkCallback = callback
        } catch (_: SecurityException) {
            // Chybejici ACCESS_NETWORK_STATE v omezenem prostredi.
        } catch (_: RuntimeException) {
            // Limit registraci NetworkCallback v OS.
        }
    }

    private fun unregisterNetworkCallback() {
        val cm = connectivityManager
        val cb = networkCallback
        connectivityManager = null
        networkCallback = null
        if (cm != null && cb != null) {
            try {
                cm.unregisterNetworkCallback(cb)
            } catch (_: IllegalArgumentException) {
                // Jiz odregistrovano.
            }
        }
    }

    private fun setSecureFlag(enabled: Boolean) {
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    /**
     * Nacte nebo vygeneruje 32B master klic lokalni DB zabaleny hardwarovym AES-256-GCM klicem
     * v Android Keystore (`ap.apchat.core.master.kek`). Vraci 64 ASCII hex bajtu (volajici nuluje).
     */
    private fun loadOrCreateWrappedCoreMasterKeyHex(storeDir: File): ByteArray {
        val wrapFile = File(storeDir, "master.wrap")
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val kek: SecretKey = if (ks.containsAlias(CORE_MASTER_KEK_ALIAS)) {
            ks.getKey(CORE_MASTER_KEK_ALIAS, null) as? SecretKey
                ?: generateCoreMasterKek()
        } else {
            generateCoreMasterKek()
        }

        val rawKey = ByteArray(32)
        try {
            if (wrapFile.exists() && wrapFile.length() > GCM_IV_LEN + 16) {
                val blob = wrapFile.readBytes()
                val iv = blob.copyOfRange(0, GCM_IV_LEN)
                val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, kek, GCMParameterSpec(128, iv))
                val plain = cipher.doFinal(ct)
                try {
                    require(plain.size == 32) { "Neplatná délka master klíče databáze" }
                    System.arraycopy(plain, 0, rawKey, 0, 32)
                } finally {
                    Arrays.fill(plain, 0.toByte())
                }
            } else {
                SecureRandom().nextBytes(rawKey)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, kek)
                val iv = cipher.iv
                val ct = cipher.doFinal(rawKey)
                val out = ByteArray(iv.size + ct.size)
                System.arraycopy(iv, 0, out, 0, iv.size)
                System.arraycopy(ct, 0, out, iv.size, ct.size)
                wrapFile.writeBytes(out)
            }
            return bytesToHexUtf8(rawKey)
        } finally {
            Arrays.fill(rawKey, 0.toByte())
        }
    }

    private fun generateCoreMasterKek(): SecretKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generateCoreMasterKekWithSpec(useStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Fallback na TEE
            }
        }
        return generateCoreMasterKekWithSpec(useStrongBox = false)
    }

    private fun generateCoreMasterKekWithSpec(useStrongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            CORE_MASTER_KEK_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(builder.build())
        return gen.generateKey()
    }

    private fun deleteCoreMasterKey(storeDir: File) {
        try {
            File(storeDir, "master.wrap").delete()
        } catch (_: Throwable) {
        }
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(CORE_MASTER_KEK_ALIAS)) {
                ks.deleteEntry(CORE_MASTER_KEK_ALIAS)
            }
        } catch (_: Throwable) {
        }
    }

    private fun bytesToHexUtf8(bytes: ByteArray): ByteArray {
        val hexChars = "0123456789abcdef".toByteArray(Charsets.US_ASCII)
        val out = ByteArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return out
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val CORE_MASTER_KEK_ALIAS = "ap.apchat.core.master.kek"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LEN = 12
    }
}
