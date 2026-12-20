package com.autumnpartials.apchat.bridge

import android.app.Application
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Process
import com.autumnpartials.apchat.totp.ITotpEnclave
import org.json.JSONObject
import java.io.File
import java.util.Arrays

/**
 * In-process adapter TOTP enklavy pro `TotpEnclaveActivity` bezici primo v procesu `:totp`.
 * Vsechna tajemstvi (PIN, seedy, `.aptotp`, `K_qr`, `otpauth://`) zustavaji vyhradne v procesu `:totp`.
 */
class LocalTotpEnclaveAdapter(context: Context) : TotpEnclavePort {
    private val appContext: Context = context.applicationContext

    init {
        TotpEnclaveService.requireTotpProcess()
        TotpEnclaveService.ensureDefaultVaultOpened(appContext)
    }

    override fun apiVersion(): Int = TotpEnclaveService.engineApiVersion()

    override fun openVault(vaultPath: String, kdfIterations: Int): Int =
        TotpEnclaveService.engineOpenVault(appContext, vaultPath, kdfIterations)

    override fun resetVault(): Int = TotpEnclaveService.engineResetVault(appContext)

    override fun createPin(pinUtf8: ByteArray): Int = TotpEnclaveService.engineCreatePin(appContext, pinUtf8)

    override fun unlockPin(pinUtf8: ByteArray): Int = TotpEnclaveService.engineUnlockPinNow(appContext, pinUtf8)

    override fun lock(): Int = TotpEnclaveService.engineLockVault()

    override fun isUnlocked(): Boolean = TotpEnclaveService.engineIsUnlocked()

    override fun addUri(otpauthUriUtf8: ByteArray): String? =
        TotpEnclaveService.engineAddUri(appContext, otpauthUriUtf8)

    override fun removeEntry(entryIdHex: String): Int =
        TotpEnclaveService.engineRemoveEntry(entryIdHex)

    override fun listCodes(): List<TotpEntryCode> =
        TotpEnclaveService.engineListCodesNow()

    override fun verifyCurrentCode(entryIdHex: String, code6: String): Boolean =
        TotpEnclaveService.engineVerifyCurrentCode(appContext, entryIdHex, code6)

    override fun exportAptotp(passphraseUtf8: ByteArray): ByteArray? =
        TotpEnclaveService.engineExportAptotp(passphraseUtf8)

    override fun importAptotp(data: ByteArray, passphraseUtf8: ByteArray): TotpImportSummary? =
        TotpEnclaveService.engineImportAptotp(data, passphraseUtf8)

    override fun exportMultiQr(pin6Utf8: ByteArray): TotpMultiQrExport? =
        TotpEnclaveService.engineExportMultiQr(pin6Utf8)

    override fun importMultiQr(
        frames: List<String>,
        qrKeyHexUtf8: ByteArray,
        pin6Utf8: ByteArray
    ): TotpImportSummary? = TotpEnclaveService.engineImportMultiQr(frames, qrKeyHexUtf8, pin6Utf8)

    override fun multiQrReset(): Int = TotpEnclaveService.engineMultiQrReset()

    override fun multiQrFeed(frame: String): TotpMultiQrProgress? =
        TotpEnclaveService.engineMultiQrFeed(frame)

    override fun multiQrFinalizeImport(
        qrKeyHexUtf8: ByteArray,
        pin6Utf8: ByteArray
    ): TotpImportSummary? = TotpEnclaveService.engineMultiQrFinalizeImport(qrKeyHexUtf8, pin6Utf8)

    override fun generatePassphrase(): ByteArray? =
        TotpEnclaveService.engineGeneratePassphrase()

    override fun exportEntryUri(entryIdHex: String): ByteArray? =
        TotpEnclaveService.engineExportEntryUri(entryIdHex)

    override fun backoffStatus(): TotpBackoffStatus =
        TotpEnclaveService.engineBackoffStatus(appContext)

    override fun lastError(): String = TotpEnclaveService.engineLastError()
}

/**
 * Fyzicky izolovana TOTP enklava bezici v samostatnem procesu `android:process=":totp"`.
 *
 * BEZPECNOSTNI IZOLACE (REV-CRIT-11, REV-HIGH-12):
 * - Pres Binder IPC (`ITotpEnclave.aidl`) vystavuje POUZE 3 bez-tajemstvi metody:
 *   `getStatusJson()`, `lockVault()`, `verifyCurrentCode(entryIdHex, code6)`.
 * - Veskerou manipulaci s PINem, TOTP seedy, `.aptotp`, multi-QR i vykreslovanim kodu provadi
 *   `TotpEnclaveActivity` primo uvnitr procesu `:totp` pres `LocalTotpEnclaveAdapter`.
 * - Trezor se otevira s hardwarovym `TotpKeystoreKeyPort` (`apchat_totp_open_with_key_port`):
 *   AES-256-GCM wrap/unwrap v Android Keystore + monotonni `epoch` v `:totp`-privatnich SharedPreferences.
 * - Pri `JNI_OnLoad` knihovna `libapchat_totp_jni.so` vola `prctl(PR_SET_DUMPABLE, 0)`.
 */
class TotpEnclaveService : Service() {

    private fun requireSameUid() {
        if (Binder.getCallingUid() != Process.myUid()) {
            throw SecurityException("Nepovoleny UID volajiciho vuci TOTP enklave")
        }
    }

    private val binder = object : ITotpEnclave.Stub() {
        override fun getStatusJson(): String {
            requireSameUid()
            return engineStatusJson(applicationContext)
        }

        override fun lockVault(): Int {
            requireSameUid()
            return engineLockVault()
        }

        override fun verifyCurrentCode(entryIdHex: String?, code6: String?): Boolean {
            requireSameUid()
            val safeCode = code6 ?: return false
            return engineVerifyCurrentCode(applicationContext, entryIdHex.orEmpty(), safeCode)
        }
    }

    override fun onCreate() {
        super.onCreate()
        requireTotpProcess()
        ensureDefaultVaultOpened(applicationContext)
    }

    override fun onBind(intent: Intent?): IBinder = binder

    companion object {
        private const val MIN_KDF_ITERATIONS = 600_000
        private const val VAULT_DIR_NAME = "totp"
        private const val VAULT_FILE_NAME = "vault.aptotp"

        private val loadLock = Any()
        private val vaultLock = Any()

        @Volatile
        private var libraryLoaded = false

        private var vaultHandle: Long = 0L
        private var multiQrHandle: Long = 0L
        private var keyPortInstance: TotpKeystoreKeyPort? = null
        private var currentVaultFile: File? = null
        private var lastErrorMessage: String = ""

        internal fun requireTotpProcess() {
            val procName = Application.getProcessName()
            if (!procName.endsWith(":totp")) {
                throw SecurityException(
                    "TOTP enklava smi bezet vyhradne v procesu ':totp' (aktualne: $procName)"
                )
            }
            ensureTotpLibraryLoaded()
        }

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

        internal fun defaultVaultFile(context: Context): File =
            File(File(context.filesDir, VAULT_DIR_NAME), VAULT_FILE_NAME)

        private fun validateVaultPath(context: Context, vaultPath: String): File {
            val allowedDir = File(context.filesDir, VAULT_DIR_NAME)
            if (!allowedDir.exists()) {
                allowedDir.mkdirs()
            }
            val allowedPrefix = allowedDir.canonicalPath + File.separator
            val candidate = File(vaultPath).canonicalFile
            if (!candidate.path.startsWith(allowedPrefix)) {
                throw SecurityException("Cesta k TOTP trezoru je mimo povoleny adresar enklavy")
            }
            return candidate
        }

        private fun resetMultiQrLocked() {
            val prev = multiQrHandle
            multiQrHandle = 0L
            if (prev != 0L) {
                nativeMultiQrDestroy(prev)
            }
        }

        private fun captureLastErrorLocked() {
            val bytes = nativeLastError()
            lastErrorMessage = if (bytes != null) String(bytes, Charsets.UTF_8) else ""
        }

        internal fun ensureDefaultVaultOpened(context: Context): Int {
            requireTotpProcess()
            synchronized(vaultLock) {
                if (vaultHandle != 0L) return 0
                val file = defaultVaultFile(context)
                return openVaultLocked(context, file.absolutePath, 0)
            }
        }

        private fun openVaultLocked(context: Context, vaultPath: String, kdfIterations: Int): Int {
            if (kdfIterations in 1 until MIN_KDF_ITERATIONS || kdfIterations < 0) {
                lastErrorMessage = "Neplatny pocet KDF iteraci (povoleno 0 nebo >= $MIN_KDF_ITERATIONS)"
                return -1
            }
            val safeFile = try {
                validateVaultPath(context, vaultPath)
            } catch (e: SecurityException) {
                lastErrorMessage = e.message ?: "Neplatna cesta k trezoru"
                return -1
            } catch (_: Exception) {
                lastErrorMessage = "Chyba overeni cesty k trezoru"
                return -1
            }

            val kp = keyPortInstance ?: TotpKeystoreKeyPort(context.applicationContext).also {
                keyPortInstance = it
            }
            val opened = nativeOpenWithKeyPort(safeFile.path, kdfIterations, kp)
            if (opened == 0L) {
                captureLastErrorLocked()
                return -1
            }
            val prev = vaultHandle
            vaultHandle = opened
            currentVaultFile = safeFile
            lastErrorMessage = ""
            if (prev != 0L) {
                nativeLock(prev)
                nativeFree(prev)
            }
            return 0
        }

        internal fun engineApiVersion(): Int {
            requireTotpProcess()
            synchronized(vaultLock) {
                return nativeApiVersion()
            }
        }

        internal fun engineOpenVault(context: Context, vaultPath: String, kdfIterations: Int): Int {
            requireTotpProcess()
            synchronized(vaultLock) {
                return openVaultLocked(context, vaultPath, kdfIterations)
            }
        }

        internal fun engineResetVault(context: Context): Int {
            requireTotpProcess()
            synchronized(vaultLock) {
                resetMultiQrLocked()
                if (vaultHandle == 0L) {
                    openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                }
                val rc = if (vaultHandle != 0L) nativeResetVault(vaultHandle) else 0
                if (rc != 0) {
                    captureLastErrorLocked()
                } else {
                    lastErrorMessage = ""
                    keyPortInstance?.resetKeyPort()
                    BiometricTotpUnlocker.clearEnrollment(context)
                }
                return rc
            }
        }

        internal fun engineCreatePin(context: Context, pinUtf8: ByteArray): Int {
            requireTotpProcess()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                    }
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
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

        internal fun engineUnlockPinNow(context: Context, pinUtf8: ByteArray): Int {
            requireTotpProcess()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                    }
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
                        return -1
                    }
                    val rc = nativeUnlockPinNow(vaultHandle, pinUtf8)
                    if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                    rc
                }
            } finally {
                Arrays.fill(pinUtf8, 0.toByte())
            }
        }

        internal fun engineLockVault(): Int {
            requireTotpProcess()
            synchronized(vaultLock) {
                resetMultiQrLocked()
                if (vaultHandle == 0L) return 0
                val rc = nativeLock(vaultHandle)
                if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                return rc
            }
        }

        internal fun engineIsUnlocked(): Boolean {
            requireTotpProcess()
            synchronized(vaultLock) {
                return vaultHandle != 0L && nativeIsUnlocked(vaultHandle)
            }
        }

        internal fun engineAddUri(context: Context, otpauthUriUtf8: ByteArray): String? {
            requireTotpProcess()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                    }
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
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

        internal fun engineRemoveEntry(entryIdHex: String): Int {
            requireTotpProcess()
            synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    lastErrorMessage = "TOTP trezor neni otevren"
                    return -1
                }
                val rc = nativeRemoveEntry(vaultHandle, entryIdHex)
                if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                return rc
            }
        }

        internal fun engineListCodesNow(): List<TotpEntryCode> {
            requireTotpProcess()
            val json = synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    lastErrorMessage = "TOTP trezor neni otevren"
                    return emptyList()
                }
                val bytes = nativeListCodesNow(vaultHandle)
                if (bytes == null) {
                    captureLastErrorLocked()
                    return emptyList()
                }
                lastErrorMessage = ""
                val str = String(bytes, Charsets.UTF_8)
                Arrays.fill(bytes, 0.toByte())
                str
            }
            return IpcTotpEnclaveClient.parseCodesJson(json)
        }

        internal fun engineVerifyCurrentCode(context: Context, entryIdHex: String, code6: String): Boolean {
            requireTotpProcess()
            val trimmed = code6.trim()
            if (trimmed.length != 6 || trimmed.any { !it.isDigit() }) {
                return false
            }
            synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                }
                if (vaultHandle == 0L || !nativeIsUnlocked(vaultHandle)) {
                    return false
                }
                return nativeVerifyCurrentCode(vaultHandle, entryIdHex, trimmed)
            }
        }

        internal fun engineExportAptotp(passphraseUtf8: ByteArray): ByteArray? {
            requireTotpProcess()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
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

        internal fun engineImportAptotp(data: ByteArray, passphraseUtf8: ByteArray): TotpImportSummary? {
            requireTotpProcess()
            val raw = try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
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
            } ?: return null
            return IpcTotpEnclaveClient.parseImportSummary(raw)
        }

        internal fun engineExportMultiQr(pin6Utf8: ByteArray): TotpMultiQrExport? {
            requireTotpProcess()
            val raw = try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
                        return null
                    }
                    val bytes = nativeExportMultiQr(vaultHandle, pin6Utf8)
                    if (bytes == null) {
                        captureLastErrorLocked()
                        null
                    } else {
                        lastErrorMessage = ""
                        val s = String(bytes, Charsets.UTF_8)
                        Arrays.fill(bytes, 0.toByte())
                        s
                    }
                }
            } finally {
                Arrays.fill(pin6Utf8, 0.toByte())
            } ?: return null
            return IpcTotpEnclaveClient.parseMultiQrExport(raw)
        }

        internal fun engineImportMultiQr(
            frames: List<String>,
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): TotpImportSummary? {
            requireTotpProcess()
            val raw = try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
                        return null
                    }
                    val bytes = nativeImportMultiQr(
                        vaultHandle,
                        frames.toTypedArray(),
                        qrKeyHexUtf8,
                        pin6Utf8
                    )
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
            } ?: return null
            return IpcTotpEnclaveClient.parseImportSummary(raw)
        }

        internal fun engineMultiQrReset(): Int {
            requireTotpProcess()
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

        internal fun engineMultiQrFeed(frame: String): TotpMultiQrProgress? {
            requireTotpProcess()
            val raw = synchronized(vaultLock) {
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
                String(bytes, Charsets.UTF_8)
            }
            return IpcTotpEnclaveClient.parseMultiQrProgress(raw)
        }

        internal fun engineMultiQrFinalizeImport(
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): TotpImportSummary? {
            requireTotpProcess()
            val raw = try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP trezor neni otevren"
                        return null
                    }
                    if (multiQrHandle == 0L) {
                        lastErrorMessage = "Nebyl naskenovan zadny multi-QR ramec"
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
            } ?: return null
            return IpcTotpEnclaveClient.parseImportSummary(raw)
        }

        internal fun engineGeneratePassphrase(): ByteArray? {
            requireTotpProcess()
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

        internal fun engineExportEntryUri(entryIdHex: String): ByteArray? {
            requireTotpProcess()
            synchronized(vaultLock) {
                if (vaultHandle == 0L || !nativeIsUnlocked(vaultHandle)) {
                    lastErrorMessage = "TOTP trezor musi byt odemceny pro jednorazovy export"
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

        internal fun engineBackoffStatus(context: Context): TotpBackoffStatus {
            requireTotpProcess()
            val raw = synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                }
                if (vaultHandle == 0L) return TotpBackoffStatus()
                val bytes = nativeBackoffStatus(vaultHandle) ?: return TotpBackoffStatus()
                String(bytes, Charsets.UTF_8)
            }
            return IpcTotpEnclaveClient.parseBackoffStatus(raw)
        }

        internal fun engineStatusJson(context: Context): String {
            requireTotpProcess()
            synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                }
                val file = currentVaultFile ?: defaultVaultFile(context)
                val unlocked = vaultHandle != 0L && nativeIsUnlocked(vaultHandle)
                val backoff = if (vaultHandle != 0L) {
                    nativeBackoffStatus(vaultHandle)?.let {
                        IpcTotpEnclaveClient.parseBackoffStatus(String(it, Charsets.UTF_8))
                    } ?: TotpBackoffStatus()
                } else {
                    TotpBackoffStatus()
                }
                return JSONObject().apply {
                    put("api_version", nativeApiVersion())
                    put("vault_open", vaultHandle != 0L)
                    put("vault_exists", file.exists() && file.length() > 0L)
                    put("unlocked", unlocked)
                    put("failed_attempts", backoff.failedAttempts)
                    put("lockout_until_ms", backoff.lockoutUntilMs)
                    put("last_error", lastErrorMessage)
                }.toString()
            }
        }

        internal fun engineLastError(): String {
            requireTotpProcess()
            synchronized(vaultLock) {
                return lastErrorMessage
            }
        }

        @JvmStatic
        private external fun nativeApiVersion(): Int

        @JvmStatic
        private external fun nativeOpenWithKeyPort(
            vaultPath: String,
            kdfIterations: Int,
            keyPort: TotpKeystoreKeyPort?
        ): Long

        @JvmStatic
        private external fun nativeResetVault(handle: Long): Int

        @JvmStatic
        private external fun nativeCreatePin(handle: Long, pinUtf8: ByteArray): Int

        @JvmStatic
        private external fun nativeUnlockPinNow(handle: Long, pinUtf8: ByteArray): Int

        @JvmStatic
        private external fun nativeLock(handle: Long): Int

        @JvmStatic
        private external fun nativeIsUnlocked(handle: Long): Boolean

        @JvmStatic
        private external fun nativeAddUri(handle: Long, otpauthUriUtf8: ByteArray): ByteArray?

        @JvmStatic
        private external fun nativeRemoveEntry(handle: Long, entryIdHex: String): Int

        @JvmStatic
        private external fun nativeListCodesNow(handle: Long): ByteArray?

        @JvmStatic
        private external fun nativeVerifyCurrentCode(
            handle: Long,
            entryIdHex: String,
            code6: String
        ): Boolean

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
