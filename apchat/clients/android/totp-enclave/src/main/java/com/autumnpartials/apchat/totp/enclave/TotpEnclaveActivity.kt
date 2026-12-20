package com.autumnpartials.apchat.totp.enclave

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.autumnpartials.apchat.totp.contract.TotpAutoLockController
import com.autumnpartials.apchat.totp.contract.TotpEnclaveIntents
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Isolated TOTP Enclave Activity running strictly in `android:process=":totp"`:
 * - Permanent `WindowManager.LayoutParams.FLAG_SECURE` (M-32).
 * - Zero `libapchat_v2.so` and zero network sockets (C-05, Gate G4).
 * - Supports `ACTION_WIZARD_SETUP_VAULT` and `ACTION_AUTOFILL_GATEWAY_CODE` (granting a 15-second
 *   autofill lease in `TotpEnclaveService` so `:app` can fetch the entry-scoped 6-digit gateway code
 *   via `ITotpEnclave.requestGatewayTotpCode` over AIDL and immediately re-lock!).
 */
class TotpEnclaveActivity : FragmentActivity() {

    private lateinit var localEnclave: LocalTotpEnclaveAdapter
    private lateinit var autoLock: TotpAutoLockController
    private var returningForAutofill: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        // M-32: Permanent FLAG_SECURE before super.onCreate and setContent.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        val procName = Application.getProcessName()
        if (!procName.endsWith(":totp")) {
            finish()
            throw SecurityException(
                "TotpEnclaveActivity must run strictly in ':totp' process (current: $procName)"
            )
        }

        localEnclave = LocalTotpEnclaveAdapter(applicationContext)
        autoLock = TotpAutoLockController(
            onLockRequired = { localEnclave.lock() }
        )
        if (localEnclave.isVaultReady && localEnclave.isUnlocked()) {
            autoLock.onUnlocked(System.currentTimeMillis())
        }

        val action = intent?.action.orEmpty()
        val wizardSetupMode = action == TotpEnclaveIntents.ACTION_WIZARD_SETUP_VAULT
        val autofillMode = action == TotpEnclaveIntents.ACTION_AUTOFILL_GATEWAY_CODE
        val gatewayHost = intent?.getStringExtra(TotpEnclaveIntents.EXTRA_GATEWAY_HOST).orEmpty()
        val accountId = intent?.getStringExtra(TotpEnclaveIntents.EXTRA_ACCOUNT_ID).orEmpty()

        val paletteId = intent?.getStringExtra(TotpEnclaveIntents.EXTRA_PALETTE_ID).orEmpty()
        val palette = EnclavePalette.entries.find { it.id == paletteId } ?: EnclavePalette.Terracotta
        val isLight = intent?.getStringExtra(TotpEnclaveIntents.EXTRA_THEME_MODE) == "light"
        val wallpaperName = intent?.getStringExtra(TotpEnclaveIntents.EXTRA_WALLPAPER).orEmpty()
        val wallpaper = EnclaveWallpaper.entries.find {
            it.name.equals(wallpaperName, ignoreCase = true)
        } ?: EnclaveWallpaper.Outline
        val surfaceAlpha = intent?.getFloatExtra(TotpEnclaveIntents.EXTRA_SURFACE_ALPHA, 0.90f) ?: 0.90f
        val reducedMotion = intent?.getBooleanExtra(TotpEnclaveIntents.EXTRA_REDUCED_MOTION, false) ?: false
        val language = intent?.getStringExtra(TotpEnclaveIntents.EXTRA_LANGUAGE).orEmpty().ifBlank { "cs" }

        setContent {
            var toastMessage by remember { mutableStateOf<String?>(null) }
            var reinitTrigger by remember { mutableIntStateOf(0) }
            val currentEnclave = remember(reinitTrigger) {
                if (reinitTrigger == 0) localEnclave else LocalTotpEnclaveAdapter(applicationContext).also {
                    localEnclave = it
                }
            }

            LaunchedEffect(toastMessage) {
                if (toastMessage != null) {
                    delay(2400L)
                    toastMessage = null
                }
            }

            EnclaveTheme(
                palette = palette,
                isLight = isLight,
                surfaceAlpha = surfaceAlpha,
                languageTag = language
            ) {
                val colors = LocalEnclaveColors.current
                EnclaveWallpaperLayer(wallpaper = wallpaper) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .safeDrawingPadding()
                            .imePadding()
                    ) {
                        TotpVaultScreen(
                            totpEnclave = currentEnclave,
                            autoLock = autoLock,
                            reducedMotion = reducedMotion,
                            wizardSetupMode = wizardSetupMode,
                            autofillMode = autofillMode,
                            gatewayHostHint = gatewayHost,
                            accountIdHint = accountId,
                            onBackFromLocked = { finish() },
                            onWizardSetupCompleted = {
                                setResult(
                                    Activity.RESULT_OK,
                                    Intent().putExtra(TotpEnclaveIntents.EXTRA_VAULT_INITIALIZED, true)
                                )
                                finish()
                            },
                            onAutofillReady = {
                                returningForAutofill = true
                                TotpEnclaveService.grantAutofillLease()
                                setResult(
                                    Activity.RESULT_OK,
                                    Intent().putExtra(TotpEnclaveIntents.EXTRA_AUTOFILL_READY, true)
                                )
                                finish()
                            },
                            onRetryInit = { reinitTrigger += 1 },
                            onToast = { msg -> toastMessage = msg },
                            onWipeDevice = {
                                lifecycleScope.launch {
                                    val rc = withContext(Dispatchers.IO) {
                                        currentEnclave.resetVault()
                                    }
                                    if (rc == 0) {
                                        setResult(
                                            Activity.RESULT_OK,
                                            Intent().putExtra(TotpEnclaveIntents.EXTRA_WIPE_DEVICE_REQUESTED, true)
                                        )
                                        finish()
                                    } else {
                                        toastMessage = currentEnclave.lastError().ifBlank { "Vault wipe failed" }
                                    }
                                }
                            }
                        )

                        if (!toastMessage.isNullOrBlank()) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = colors.bgActive,
                                border = BorderStroke(1.dp, colors.borderStrong),
                                modifier = Modifier
                                    .align(Alignment.BottomCenter)
                                    .padding(12.dp)
                            ) {
                                Text(
                                    text = toastMessage!!,
                                    color = colors.textPrimary,
                                    fontSize = 12.sp,
                                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onStop() {
        if (!returningForAutofill && !TotpEnclaveService.hasActiveAutofillLease()) {
            autoLock.onAppBackground()
            runCatching { localEnclave.lock() }
        }
        super.onStop()
    }
}
