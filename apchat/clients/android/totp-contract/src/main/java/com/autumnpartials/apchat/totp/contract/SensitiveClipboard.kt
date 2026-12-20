package com.autumnpartials.apchat.totp.contract

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Sensitive clipboard helper (M-32):
 * - Marks copied TOTP codes, invite tokens, safety codes, and 64-hex device IDs with
 *   `ClipDescription.EXTRA_IS_SENSITIVE = true` so Android 13+ masks the preview and keyboard history.
 * - Automatically clears the system clipboard after `autoClearMs` (default 30 seconds).
 */
object SensitiveClipboard {
    const val DEFAULT_AUTO_CLEAR_MS: Long = 30_000L

    private val mainHandler = Handler(Looper.getMainLooper())
    private val lock = Any()
    private var pendingClearRunnable: Runnable? = null

    fun copy(
        context: Context,
        label: String,
        value: String,
        isSensitive: Boolean = true,
        autoClearMs: Long = DEFAULT_AUTO_CLEAR_MS
    ) {
        if (value.isEmpty()) return
        val appContext = context.applicationContext
        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = ClipData.newPlainText(label, value)
        if (isSensitive) {
            clip.description.extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
        }
        cm.setPrimaryClip(clip)

        if (isSensitive && autoClearMs > 0L) {
            val clearTask = Runnable {
                try {
                    cm.clearPrimaryClip()
                } catch (_: Throwable) {
                }
            }
            synchronized(lock) {
                pendingClearRunnable?.let { mainHandler.removeCallbacks(it) }
                pendingClearRunnable = clearTask
                mainHandler.postDelayed(clearTask, autoClearMs)
            }
        }
    }
}
