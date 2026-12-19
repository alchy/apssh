package com.autumnpartials.apchat

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.IpcTotpEnclaveClient
import com.autumnpartials.apchat.ui.APChatApp
import java.io.File

/**
 * Hlavni aktivita APChat (bezi v hlavnim procesu aplikace).
 * - Dedi z `FragmentActivity` kvuli hardwarovemu `BiometricPrompt` pro TOTP trezor.
 * - Komunikuje s TOTP enklavou VYHRADNE pres `IpcTotpEnclaveClient` (AIDL do procesu `:totp`).
 * - M6: Po pripojeni sluzby `:totp` automaticky otevre trezor v `filesDir/totp/vault.aptotp`.
 * - Pri otevrenem TOTP trezoru, QR parovani i DeviceRegistrationWizard nastavuje `FLAG_SECURE`.
 * - Pri `onStop()` okamzite zamyka TOTP enklavu a vola `onBackground()` na jadru chatu.
 */
class MainActivity : FragmentActivity() {

    private lateinit var totpClient: IpcTotpEnclaveClient
    private lateinit var viewModel: APChatViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val vaultFile = File(File(filesDir, "totp"), "vault.aptotp")
        totpClient = IpcTotpEnclaveClient(
            context = applicationContext,
            onConnected = { client ->
                client.openVault(vaultFile.absolutePath, kdfIterations = 0)
            }
        ).apply { bind() }

        viewModel = APChatViewModel(corePort = null, totpPort = totpClient)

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
        totpClient.unbind()
        super.onDestroy()
    }

    private fun setSecureFlag(enabled: Boolean) {
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
