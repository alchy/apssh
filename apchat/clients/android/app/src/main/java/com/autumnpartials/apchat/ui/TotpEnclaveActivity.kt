package com.autumnpartials.apchat.ui

import android.app.Activity
import android.app.Application
import android.content.Context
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.autumnpartials.apchat.bridge.LocalTotpEnclaveAdapter
import com.autumnpartials.apchat.bridge.TotpAutoLockController
import com.autumnpartials.apchat.design.APColorPalette
import com.autumnpartials.apchat.design.APTheme
import com.autumnpartials.apchat.design.APThemeMode
import com.autumnpartials.apchat.design.APThemeSpec
import com.autumnpartials.apchat.design.APWallpaperKind
import com.autumnpartials.apchat.design.APWallpaperLayer
import com.autumnpartials.apchat.design.LocalAPColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Samostatna UI aktivita TOTP enklavy registrovana v `AndroidManifest.xml` s:
 * - `android:process=":totp"`
 * - `android:exported="false"`
 * - `android:excludeFromRecents="true"`
 * - Trvalym `WindowManager.LayoutParams.FLAG_SECURE` na okne.
 *
 * Veskere TOTP UI (PIN/gesto, `BiometricTotpUnlocker` s hardwarovym `BiometricPrompt.CryptoObject`,
 * pridani `otpauth://`, `.aptotp` export/import, multi-QR karusel a skenovani) bezi primo
 * v procesu `:totp` — zadny seed, PIN ani seznam TOTP kodu nikdy neopousti adresni prostor `:totp`.
 */
class TotpEnclaveActivity : FragmentActivity() {

    private lateinit var localEnclave: LocalTotpEnclaveAdapter
    private lateinit var autoLock: TotpAutoLockController

    override fun onCreate(savedInstanceState: Bundle?) {
        // Trvale nastaveni FLAG_SECURE jeste pred super.onCreate a setContent.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        // Fail-closed overeni, ze tato aktivita bezi VYHRADNE v izolovanem procesu :totp.
        val procName = Application.getProcessName()
        if (!procName.endsWith(":totp")) {
            finish()
            throw SecurityException(
                "TotpEnclaveActivity smi bezet vyhradne v procesu ':totp' (aktualne: $procName)"
            )
        }

        localEnclave = LocalTotpEnclaveAdapter(applicationContext)
        autoLock = TotpAutoLockController(
            onLockRequired = { localEnclave.lock() }
        )
        if (localEnclave.isUnlocked()) {
            autoLock.onUnlocked(System.currentTimeMillis())
        }

        val paletteId = intent?.getStringExtra(EXTRA_PALETTE_ID).orEmpty()
        val palette = APColorPalette.entries.find { it.id == paletteId } ?: APColorPalette.Terracotta
        val themeMode = if (intent?.getStringExtra(EXTRA_THEME_MODE) == "light") {
            APThemeMode.Light
        } else {
            APThemeMode.Dark
        }
        val wallpaperName = intent?.getStringExtra(EXTRA_WALLPAPER).orEmpty()
        val wallpaperKind = APWallpaperKind.entries.find {
            it.name.equals(wallpaperName, ignoreCase = true)
        } ?: APWallpaperKind.Outline
        val surfaceAlpha = intent?.getFloatExtra(EXTRA_SURFACE_ALPHA, APThemeSpec.DEFAULT_SURFACE_ALPHA)
            ?: APThemeSpec.DEFAULT_SURFACE_ALPHA
        val reducedMotion = intent?.getBooleanExtra(EXTRA_REDUCED_MOTION, false) ?: false

        setContent {
            var toastMessage by remember { mutableStateOf<String?>(null) }

            LaunchedEffect(toastMessage) {
                if (toastMessage != null) {
                    delay(2400L)
                    toastMessage = null
                }
            }

            APTheme(
                palette = palette,
                mode = themeMode,
                surfaceAlpha = surfaceAlpha
            ) {
                val colors = LocalAPColors.current
                APWallpaperLayer(wallpaperKind = wallpaperKind) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .safeDrawingPadding()
                            .imePadding()
                    ) {
                        TotpVaultScreen(
                            totpEnclave = localEnclave,
                            autoLock = autoLock,
                            reducedMotion = reducedMotion,
                            onBackFromLocked = { finish() },
                            onSecureScreenChanged = {
                                // Okno TotpEnclaveActivity ma FLAG_SECURE zapnuty trvale.
                                window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                            },
                            onToast = { msg -> toastMessage = msg },
                            onWipeDevice = {
                                lifecycleScope.launch {
                                    withContext(Dispatchers.IO) {
                                        localEnclave.resetVault()
                                    }
                                    setResult(
                                        Activity.RESULT_OK,
                                        Intent().putExtra(EXTRA_WIPE_DEVICE_REQUESTED, true)
                                    )
                                    finish()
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
        autoLock.onAppBackground()
        try {
            localEnclave.lock()
        } catch (_: Throwable) {
        }
        super.onStop()
    }

    companion object {
        const val EXTRA_PALETTE_ID = "apchat.totp.extra.PALETTE_ID"
        const val EXTRA_THEME_MODE = "apchat.totp.extra.THEME_MODE"
        const val EXTRA_WALLPAPER = "apchat.totp.extra.WALLPAPER"
        const val EXTRA_SURFACE_ALPHA = "apchat.totp.extra.SURFACE_ALPHA"
        const val EXTRA_REDUCED_MOTION = "apchat.totp.extra.REDUCED_MOTION"
        const val EXTRA_WIPE_DEVICE_REQUESTED = "apchat.totp.extra.WIPE_DEVICE_REQUESTED"

        fun createIntent(
            context: Context,
            palette: APColorPalette = APColorPalette.Terracotta,
            themeMode: APThemeMode = APThemeMode.Dark,
            wallpaperKind: APWallpaperKind = APWallpaperKind.Outline,
            surfaceAlpha: Float = APThemeSpec.DEFAULT_SURFACE_ALPHA,
            reducedMotion: Boolean = false
        ): Intent = Intent(context, TotpEnclaveActivity::class.java).apply {
            putExtra(EXTRA_PALETTE_ID, palette.id)
            putExtra(EXTRA_THEME_MODE, if (themeMode == APThemeMode.Light) "light" else "dark")
            putExtra(EXTRA_WALLPAPER, wallpaperKind.name)
            putExtra(EXTRA_SURFACE_ALPHA, surfaceAlpha)
            putExtra(EXTRA_REDUCED_MOTION, reducedMotion)
        }
    }
}
