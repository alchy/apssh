package com.autumnpartials.apchat

import android.app.Activity
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.autumnpartials.apchat.bridge.APChatCorePort
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.AndroidKeystoreAdapter
import com.autumnpartials.apchat.bridge.IpcTotpEnclaveClient
import com.autumnpartials.apchat.bridge.LiveAPChatCoreAdapter
import com.autumnpartials.apchat.ui.APChatApp
import com.autumnpartials.apchat.ui.TotpEnclaveActivity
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
 * - Komunikuje s TOTP enklavou VYHRADNE pres bez-tajemstvi `IpcTotpEnclaveClient`
 *   (`getStatusJson()`, `lockVault()`, `verifyCurrentCode()`).
 * - Veskere TOTP UI otevira v samostatne `TotpEnclaveActivity` (`android:process=":totp"`)
 *   pres explicitni interni `Intent`.
 * - Pri startu asynchronne na `Dispatchers.IO` otevre a spusti jadro (`openWithHardwareKeys` + `start`)
 *   bez blokovani Main threadu; master klic DB je chranen v Android Keystore (AES-256-GCM)
 *   a identita zarizeni vyuziva dva oddelene EC P-256 HW klice v Android Keystore.
 * - Pri `onStop()` okamzite zamyka TOTP enklavu pres `lockVault()` a vola `onBackground()` na jadru chatu.
 */
class MainActivity : ComponentActivity() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var totpClient: IpcTotpEnclaveClient
    private lateinit var viewModel: APChatViewModel
    private val keystoreAdapter = AndroidKeystoreAdapter("apchat")
    private var corePort: APChatCorePort? = null
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private val totpEnclaveLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        viewModel.refreshTotpEnclaveStatus()
        if (result.resultCode == Activity.RESULT_OK &&
            result.data?.getBooleanExtra(TotpEnclaveActivity.EXTRA_WIPE_DEVICE_REQUESTED, false) == true
        ) {
            viewModel.wipeDevice(onCleanupHardwareKeys = ::cleanupAllHardwareAndVaultFiles)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        totpClient = IpcTotpEnclaveClient(
            context = applicationContext,
            onConnected = {
                if (::viewModel.isInitialized) {
                    viewModel.refreshTotpEnclaveStatus()
                }
            }
        ).apply { bind() }

        corePort = try {
            LiveAPChatCoreAdapter(keystoreAdapter)
        } catch (_: UnsatisfiedLinkError) {
            // Fallback pouze pri chybejici nativni knihovne (napr. preview/host prostredi).
            null
        } catch (_: Throwable) {
            null
        }

        viewModel = APChatViewModel(
            corePort = corePort,
            totpStatusPort = totpClient,
            usePreviewData = false,
            keystoreAdapter = keystoreAdapter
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
                totpStatusPort = totpClient,
                onOpenTotpEnclave = ::launchTotpEnclaveActivity,
                onSecureScreenChanged = ::setSecureFlag,
                onCleanupHardwareKeys = ::cleanupAllHardwareAndVaultFiles
            )
        }
    }

    private fun launchTotpEnclaveActivity() {
        val current = viewModel.state.value
        val intent = TotpEnclaveActivity.createIntent(
            context = this,
            palette = current.palette,
            themeMode = current.themeMode,
            wallpaperKind = current.wallpaperKind,
            surfaceAlpha = current.surfaceAlpha,
            reducedMotion = current.reducedMotion
        )
        totpEnclaveLauncher.launch(intent)
    }

    private fun cleanupAllHardwareAndVaultFiles() {
        try {
            totpClient.lockVault()
        } catch (_: Throwable) {
        }
        try {
            keystoreAdapter.deleteKeys()
            deleteCoreMasterKey(File(filesDir, "apchat_store"))
            File(filesDir, "totp").deleteRecursively()
        } catch (_: Throwable) {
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
        } catch (_: RuntimeException) {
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
                    require(plain.size == 32) { "Neplatna delka master klice databaze" }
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
        return try {
            generateCoreMasterKekWithSpec(useStrongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generateCoreMasterKekWithSpec(useStrongBox = false)
        }
    }

    private fun generateCoreMasterKekWithSpec(useStrongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            CORE_MASTER_KEK_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(useStrongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(spec)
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
