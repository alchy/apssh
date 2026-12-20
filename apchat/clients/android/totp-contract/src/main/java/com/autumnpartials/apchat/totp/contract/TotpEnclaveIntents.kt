package com.autumnpartials.apchat.totp.contract

import android.content.ComponentName
import android.content.Context
import android.content.Intent

/**
 * Explicit internal component names and intent builders for communicating between `:app` and `:totp-enclave`
 * without `:app` ever compiling against `:totp-enclave` classes or JNI libraries.
 */
object TotpEnclaveIntents {
    const val ENCLAVE_ACTIVITY_CLASS = "com.autumnpartials.apchat.totp.enclave.TotpEnclaveActivity"
    const val ENCLAVE_SERVICE_CLASS = "com.autumnpartials.apchat.totp.enclave.TotpEnclaveService"

    const val ACTION_OPEN_VAULT = "com.autumnpartials.apchat.totp.action.OPEN_VAULT"
    const val ACTION_WIZARD_SETUP_VAULT = "com.autumnpartials.apchat.totp.action.WIZARD_SETUP_VAULT"
    const val ACTION_AUTOFILL_GATEWAY_CODE = "com.autumnpartials.apchat.totp.action.AUTOFILL_GATEWAY_CODE"

    const val EXTRA_PALETTE_ID = "apchat.totp.extra.PALETTE_ID"
    const val EXTRA_THEME_MODE = "apchat.totp.extra.THEME_MODE"
    const val EXTRA_WALLPAPER = "apchat.totp.extra.WALLPAPER"
    const val EXTRA_SURFACE_ALPHA = "apchat.totp.extra.SURFACE_ALPHA"
    const val EXTRA_REDUCED_MOTION = "apchat.totp.extra.REDUCED_MOTION"
    const val EXTRA_LANGUAGE = "apchat.totp.extra.LANGUAGE"

    const val EXTRA_GATEWAY_HOST = "apchat.totp.extra.GATEWAY_HOST"
    const val EXTRA_ACCOUNT_ID = "apchat.totp.extra.ACCOUNT_ID"

    const val EXTRA_WIPE_DEVICE_REQUESTED = "apchat.totp.extra.WIPE_DEVICE_REQUESTED"
    const val EXTRA_AUTOFILL_READY = "apchat.totp.extra.AUTOFILL_READY"
    const val EXTRA_VAULT_INITIALIZED = "apchat.totp.extra.VAULT_INITIALIZED"

    fun createServiceIntent(context: Context): Intent =
        Intent().setComponent(ComponentName(context.packageName, ENCLAVE_SERVICE_CLASS))

    fun createActivityIntent(
        context: Context,
        action: String = ACTION_OPEN_VAULT,
        paletteId: String = "terracotta",
        isLightTheme: Boolean = false,
        wallpaperName: String = "Outline",
        surfaceAlpha: Float = 0.90f,
        reducedMotion: Boolean = false,
        language: String = "cs",
        gatewayHost: String = "",
        accountId: String = ""
    ): Intent = Intent(action).apply {
        component = ComponentName(context.packageName, ENCLAVE_ACTIVITY_CLASS)
        putExtra(EXTRA_PALETTE_ID, paletteId)
        putExtra(EXTRA_THEME_MODE, if (isLightTheme) "light" else "dark")
        putExtra(EXTRA_WALLPAPER, wallpaperName)
        putExtra(EXTRA_SURFACE_ALPHA, surfaceAlpha)
        putExtra(EXTRA_REDUCED_MOTION, reducedMotion)
        putExtra(EXTRA_LANGUAGE, language)
        if (gatewayHost.isNotBlank()) {
            putExtra(EXTRA_GATEWAY_HOST, gatewayHost)
        }
        if (accountId.isNotBlank()) {
            putExtra(EXTRA_ACCOUNT_ID, accountId)
        }
    }
}
