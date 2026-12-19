package com.autumnpartials.apchat.bridge

import android.app.Application
import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.Process
import com.autumnpartials.apchat.totp.ITotpEnclave
import java.io.File
import java.util.Arrays

/**
 * Fyzicky izolovana TOTP enklava bezici v samostatnem procesu `android:process=":totp"`.
 *
 * BEZPECNOSTNI IZOLACE:
 * - C1: Veskerou praci s `vaultHandle`, `lastErrorMessage` i `native*` volani synchronizuje `vaultLock`.
 * - H1: Kazda IPC metoda overuje `Binder.getCallingUid() == Process.myUid()`.
 * - H6: Vsechny UTF-8 vystupy z JNI chodi jako `ByteArray` a dekoduji se pres `Charsets.UTF_8`.
 * - M1: `lastErrorMessage` se cte ihned pri chybe na stejnem vlakne uvnitr `synchronized(vaultLock)`.
 * - M2: `vaultPath` je omezen na `File(filesDir, "totp").canonicalPath`, `kdfIterations` musi byt 0 nebo >= 600_000.
 * - L1: `System.loadLibrary("apchat_totp_jni")` se nacita az v `onCreate()` po overeni procesu `:totp`.
 */
class TotpEnclaveService : Service() {

    private val vaultLock = Any()
    private var vaultHandle: Long = 0L
    private var multiQrHandle: Long = 0L
    private var lastErrorMessage: String = ""

    private fun resetMultiQrLocked() {
        val prev = multiQrHandle
        multiQrHandle = 0L
        if (prev != 0L) {
            nativeMultiQrDestroy(prev)
        }
    }

    private fun requireSameUid() {
        if (Binder.getCallingUid() != Process.myUid()) {
            throw SecurityException("Nepovolený UID volajícího vůči TOTP enklávě")
        }
    }

    private fun captureLastErrorLocked() {
        val bytes = nativeLastError()
        lastErrorMessage = if (bytes != null) String(bytes, Charsets.UTF_8) else ""
    }

    private fun validateVaultPath(vaultPath: String): File {
        val allowedDir = File(filesDir, "totp")
        if (!allowedDir.exists()) {
            allowedDir.mkdirs()
        }
        val allowedPrefix = allowedDir.canonicalPath + File.separator
        val candidate = File(vaultPath).canonicalFile
        if (!candidate.path.startsWith(allowedPrefix)) {
            throw SecurityException("Cesta k TOTP trezoru je mimo povolený adresář enklávy")
        }
        return candidate
    }

    private val binder = object : ITotpEnclave.Stub() {
        override fun apiVersion(): Int {
            requireSameUid()
            synchronized(vaultLock) {
                return nativeApiVersion()
            }
        }

        override fun openVault(vaultPath: String, kdfIterations: Int): Int {
            requireSameUid()
            synchronized(vaultLock) {
                if (kdfIterations in 1 until MIN_KDF_ITERATIONS || kdfIterations < 0) {
                    lastErrorMessage = "Neplatný počet KDF iterací (povoleno 0 nebo >= $MIN_KDF_ITERATIONS)"
                    return -1
                }
                val safeFile = try {
                    validateVaultPath(vaultPath)
                } catch (e: SecurityException) {
                    lastErrorMessage = e.message ?: "Neplatná cesta k trezoru"
                    return -1
                } catch (e: Exception) {
                    lastErrorMessage = "Chyba ověření cesty k trezoru"
                    return -1
                }

                val opened = nativeOpen(safeFile.path, kdfIterations)
                if (opened == 0L) {
                    captureLastErrorLocked()
                    return -1
                }
                val prev = vaultHandle
                vaultHandle = opened
                lastErrorMessage = ""
                if (prev != 0L) {
                    nativeLock(prev)
                    nativeFree(prev)
                }
                return 0
            }
        }

        override fun createPin(pinUtf8: ByteArray): Int {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return -1
                    }
                    val rc = nativeCreatePin(vaultHandle, pinUtf8)
                    if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                    rc
                }
            } finally {
                Arrays.fill(pinUtf8, 0.toByte())
            }
        }

        override fun unlockPin(pinUtf8: ByteArray, nowMs: Long): Int {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return -1
                    }
                    val rc = nativeUnlockPin(vaultHandle, pinUtf8, nowMs)
                    if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                    rc
                }
            } finally {
                Arrays.fill(pinUtf8, 0.toByte())
            }
        }

        override fun lockVault(): Int {
            requireSameUid()
            synchronized(vaultLock) {
                resetMultiQrLocked()
                if (vaultHandle == 0L) return 0
                val rc = nativeLock(vaultHandle)
                if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                return rc
            }
        }

        override fun isUnlocked(): Boolean {
            requireSameUid()
            synchronized(vaultLock) {
                return vaultHandle != 0L && nativeIsUnlocked(vaultHandle)
            }
        }

        override fun addUri(otpauthUriUtf8: ByteArray): String? {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return null
                    }
                    val bytes = nativeAddUri(vaultHandle, otpauthUriUtf8)
                    if (bytes == null) {
                        captureLastErrorLocked()
                        null
                    } else {
                        lastErrorMessage = ""
                        String(bytes, Charsets.UTF_8)
                    }
                }
            } finally {
                Arrays.fill(otpauthUriUtf8, 0.toByte())
            }
        }

        override fun removeEntry(entryIdHex: String): Int {
            requireSameUid()
            synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    lastErrorMessage = "TOTP trezor není otevřen"
                    return -1
                }
                val rc = nativeRemoveEntry(vaultHandle, entryIdHex)
                if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                return rc
            }
        }

        override fun listCodes(nowSec: Long): String? {
            requireSameUid()
            synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    lastErrorMessage = "TOTP trezor není otevřen"
                    return null
                }
                val bytes = nativeListCodes(vaultHandle, nowSec)
                if (bytes == null) {
                    captureLastErrorLocked()
                    return null
                }
                lastErrorMessage = ""
                return String(bytes, Charsets.UTF_8)
            }
        }

        override fun exportAptotp(passphraseUtf8: ByteArray): ByteArray? {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return null
                    }
                    val bytes = nativeExportAptotp(vaultHandle, passphraseUtf8)
                    if (bytes == null) {
                        captureLastErrorLocked()
                        null
                    } else {
                        lastErrorMessage = ""
                        bytes
                    }
                }
            } finally {
                Arrays.fill(passphraseUtf8, 0.toByte())
            }
        }

        override fun importAptotp(data: ByteArray, passphraseUtf8: ByteArray): String? {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return null
                    }
                    val bytes = nativeImportAptotp(vaultHandle, data, passphraseUtf8)
                    if (bytes == null) {
                        captureLastErrorLocked()
                        null
                    } else {
                        lastErrorMessage = ""
                        String(bytes, Charsets.UTF_8)
                    }
                }
            } finally {
                Arrays.fill(passphraseUtf8, 0.toByte())
            }
        }

        override fun exportMultiQr(pin6Utf8: ByteArray): String? {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return null
                    }
                    val bytes = nativeExportMultiQr(vaultHandle, pin6Utf8)
                    if (bytes == null) {
                        captureLastErrorLocked()
                        null
                    } else {
                        lastErrorMessage = ""
                        String(bytes, Charsets.UTF_8)
                    }
                }
            } finally {
                Arrays.fill(pin6Utf8, 0.toByte())
            }
        }

        override fun importMultiQr(
            frames: Array<String>,
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): String? {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return null
                    }
                    val bytes = nativeImportMultiQr(vaultHandle, frames, qrKeyHexUtf8, pin6Utf8)
                    if (bytes == null) {
                        captureLastErrorLocked()
                        null
                    } else {
                        lastErrorMessage = ""
                        String(bytes, Charsets.UTF_8)
                    }
                }
            } finally {
                Arrays.fill(qrKeyHexUtf8, 0.toByte())
                Arrays.fill(pin6Utf8, 0.toByte())
            }
        }

        override fun multiQrReset(): Int {
            requireSameUid()
            synchronized(vaultLock) {
                resetMultiQrLocked()
                multiQrHandle = nativeMultiQrCreate()
                if (multiQrHandle == 0L) {
                    captureLastErrorLocked()
                    return -1
                }
                lastErrorMessage = ""
                return 0
            }
        }

        override fun multiQrFeed(frame: String): String? {
            requireSameUid()
            synchronized(vaultLock) {
                if (multiQrHandle == 0L) {
                    multiQrHandle = nativeMultiQrCreate()
                    if (multiQrHandle == 0L) {
                        captureLastErrorLocked()
                        return null
                    }
                }
                val bytes = nativeMultiQrFeed(multiQrHandle, frame)
                if (bytes == null) {
                    captureLastErrorLocked()
                    return null
                }
                lastErrorMessage = ""
                return String(bytes, Charsets.UTF_8)
            }
        }

        override fun multiQrFinalizeImport(qrKeyHexUtf8: ByteArray, pin6Utf8: ByteArray): String? {
            requireSameUid()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor není otevřen"
                        return null
                    }
                    if (multiQrHandle == 0L) {
                        lastErrorMessage = "Nebyl naskenován žádný multi-QR rámec"
                        return null
                    }
                    val bytes = nativeMultiQrFinalizeImport(
                        multiQrHandle,
                        vaultHandle,
                        qrKeyHexUtf8,
                        pin6Utf8
                    )
                    if (bytes == null) {
                        captureLastErrorLocked()
                        null
                    } else {
                        resetMultiQrLocked()
                        lastErrorMessage = ""
                        String(bytes, Charsets.UTF_8)
                    }
                }
            } finally {
                Arrays.fill(qrKeyHexUtf8, 0.toByte())
                Arrays.fill(pin6Utf8, 0.toByte())
            }
        }

        override fun generatePassphrase(): ByteArray? {
            requireSameUid()
            synchronized(vaultLock) {
                val bytes = nativeGeneratePassphrase()
                if (bytes == null) {
                    captureLastErrorLocked()
                    return null
                }
                lastErrorMessage = ""
                return bytes
            }
        }

        override fun exportEntryUri(entryIdHex: String): ByteArray? {
            requireSameUid()
            synchronized(vaultLock) {
                if (vaultHandle == 0L || !nativeIsUnlocked(vaultHandle)) {
                    lastErrorMessage = "TOTP trezor musí být odemčený pro jednorázový export"
                    return null
                }
                val bytes = nativeExportEntryUri(vaultHandle, entryIdHex)
                if (bytes == null) {
                    captureLastErrorLocked()
                    return null
                }
                lastErrorMessage = ""
                return bytes
            }
        }

        override fun backoffStatus(): String? {
            requireSameUid()
            synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    return null
                }
                val bytes = nativeBackoffStatus(vaultHandle)
                if (bytes == null) {
                    captureLastErrorLocked()
                    return null
                }
                lastErrorMessage = ""
                return String(bytes, Charsets.UTF_8)
            }
        }

        override fun lastError(): String {
            requireSameUid()
            synchronized(vaultLock) {
                return lastErrorMessage
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        // L1: Fail-closed overeni, ze bezime vyhradne v izolovanem procesu `:totp` pred nactenim knihovny.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val procName = Application.getProcessName()
            if (!procName.endsWith(":totp")) {
                throw SecurityException("TotpEnclaveService smí běžet výhradně v procesu ':totp' (aktuálně: $procName)")
            }
        }
        ensureTotpLibraryLoaded()
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onUnbind(intent: Intent?): Boolean {
        synchronized(vaultLock) {
            resetMultiQrLocked()
            if (vaultHandle != 0L) {
                nativeLock(vaultHandle)
            }
        }
        return false
    }

    override fun onDestroy() {
        synchronized(vaultLock) {
            resetMultiQrLocked()
            val h = vaultHandle
            vaultHandle = 0L
            if (h != 0L) {
                nativeLock(h)
                nativeFree(h)
            }
            lastErrorMessage = ""
        }
        super.onDestroy()
    }

    companion object {
        private const val MIN_KDF_ITERATIONS = 600_000
        private val loadLock = Any()

        @Volatile
        private var libraryLoaded = false

        private fun ensureTotpLibraryLoaded() {
            if (!libraryLoaded) {
                synchronized(loadLock) {
                    if (!libraryLoaded) {
                        System.loadLibrary("apchat_totp_jni")
                        libraryLoaded = true
                    }
                }
            }
        }

        @JvmStatic
        private external fun nativeApiVersion(): Int

        @JvmStatic
        private external fun nativeOpen(vaultPath: String, kdfIterations: Int): Long

        @JvmStatic
        private external fun nativeCreatePin(handle: Long, pinUtf8: ByteArray): Int

        @JvmStatic
        private external fun nativeUnlockPin(handle: Long, pinUtf8: ByteArray, nowMs: Long): Int

        @JvmStatic
        private external fun nativeLock(handle: Long): Int

        @JvmStatic
        private external fun nativeIsUnlocked(handle: Long): Boolean

        @JvmStatic
        private external fun nativeAddUri(handle: Long, otpauthUriUtf8: ByteArray): ByteArray?

        @JvmStatic
        private external fun nativeRemoveEntry(handle: Long, entryIdHex: String): Int

        @JvmStatic
        private external fun nativeListCodes(handle: Long, nowSec: Long): ByteArray?

        @JvmStatic
        private external fun nativeExportAptotp(handle: Long, passphraseUtf8: ByteArray): ByteArray?

        @JvmStatic
        private external fun nativeImportAptotp(
            handle: Long,
            dataBytes: ByteArray,
            passphraseUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeExportMultiQr(handle: Long, pin6Utf8: ByteArray): ByteArray?

        @JvmStatic
        private external fun nativeImportMultiQr(
            handle: Long,
            framesArray: Array<String>,
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeMultiQrCreate(): Long

        @JvmStatic
        private external fun nativeMultiQrDestroy(assemblerHandle: Long)

        @JvmStatic
        private external fun nativeMultiQrFeed(assemblerHandle: Long, frameStr: String): ByteArray?

        @JvmStatic
        private external fun nativeMultiQrFinalizeImport(
            assemblerHandle: Long,
            vaultHandle: Long,
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeGeneratePassphrase(): ByteArray?

        @JvmStatic
        private external fun nativeExportEntryUri(handle: Long, entryIdHex: String): ByteArray?

        @JvmStatic
        private external fun nativeBackoffStatus(handle: Long): ByteArray?

        @JvmStatic
        private external fun nativeFree(handle: Long)

        @JvmStatic
        private external fun nativeLastError(): ByteArray?
    }
}
