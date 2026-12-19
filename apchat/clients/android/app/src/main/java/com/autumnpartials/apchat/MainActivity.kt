package com.autumnpartials.apchat

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import com.autumnpartials.apchat.bridge.APChatCorePort
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.IpcTotpEnclaveClient
import com.autumnpartials.apchat.bridge.LiveAPChatCoreAdapter
import com.autumnpartials.apchat.ui.APChatApp
import java.io.File

/**
 * Hlavni aktivita APChat (bezi v hlavnim procesu aplikace).
 * - Dedi z `FragmentActivity` kvuli hardwarovemu `BiometricPrompt` pro TOTP trezor.
 * - Komunikuje s TOTP enklavou VYHRADNE pres `IpcTotpEnclaveClient` (AIDL do procesu `:totp`).
 * - M6: Po pripojeni sluzby `:totp` automaticky otevre trezor v `filesDir/totp/vault.aptotp`.
 * - Pri otevrenem TOTP trezoru, QR parovani i DeviceRegistrationWizard nastavuje `FLAG_SECURE`.
 * - Pri `onStop()` okamzite zamyka TOTP enklavu a vola `onBackground()` na jadru chatu.
 * - Zive napojuje `LiveAPChatCoreAdapter` (wake callback -> MainLooper -> `viewModel.onCoreWake()`
 *   a `ConnectivityManager.NetworkCallback` -> `corePort.onNetworkChanged()`).
 */
class MainActivity : FragmentActivity() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var totpClient: IpcTotpEnclaveClient
    private lateinit var viewModel: APChatViewModel
    private var corePort: APChatCorePort? = null
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val vaultFile = File(File(filesDir, "totp"), "vault.aptotp")
        totpClient = IpcTotpEnclaveClient(
            context = applicationContext,
            onConnected = { client ->
                client.openVault(vaultFile.absolutePath, kdfIterations = 0)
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

        registerNetworkCallback()

        setContent {
            APChatApp(
                viewModel = viewModel,
                totpEnclave = totpClient,
                onSecureScreenChanged = ::setSecureFlag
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
            // Chybějící ACCESS_NETWORK_STATE v omezeném prostředí.
        } catch (_: RuntimeException) {
            // Limit registrací NetworkCallback v OS.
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
                // Již odregistrováno.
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
}
