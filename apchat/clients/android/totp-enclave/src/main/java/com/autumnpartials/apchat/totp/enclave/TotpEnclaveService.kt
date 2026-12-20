package com.autumnpartials.apchat.totp.enclave

import android.app.Application
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Process
import com.autumnpartials.apchat.totp.contract.ITotpEnclave
import com.autumnpartials.apchat.totp.contract.TotpBackoffStatus
import com.autumnpartials.apchat.totp.contract.TotpContractJson
import com.autumnpartials.apchat.totp.contract.TotpEntryCode
import com.autumnpartials.apchat.totp.contract.TotpImportSummary
import com.autumnpartials.apchat.totp.contract.TotpMultiQrExport
import com.autumnpartials.apchat.totp.contract.TotpMultiQrProgress
import org.json.JSONObject
import java.io.File
import java.util.Arrays

/**
 * In-process adapter strictly for `TotpEnclaveActivity` running inside `:totp`.
 * Fails closed (`isVaultReady == false`) if `libapchat_totp_jni.so` or Hardware Keystore fails (C-02).
 */
internal class LocalTotpEnclaveAdapter(context: Context) : TotpEnclavePort {
    private val appContext: Context = context.applicationContext

    override val isVaultReady: Boolean

    init {
        TotpEnclaveService.requireTotpProcess()
        isVaultReady = TotpEnclaveService.ensureDefaultVaultOpened(appContext) == 0
    }

    override fun apiVersion(): Int = TotpEnclaveService.engineApiVersion()

    override fun vaultExists(): Boolean = TotpEnclaveService.engineVaultExists(appContext)

    override fun openVault(vaultPath: String, kdfIterations: Int): Int =
        TotpEnclaveService.engineOpenVault(appContext, vaultPath, kdfIterations)

    override fun resetVault(): Int = TotpEnclaveService.engineResetVault(appContext)

    override fun createPin(pinUtf8: ByteArray): Int =
        TotpEnclaveService.engineCreatePin(appContext, pinUtf8)

    override fun unlockPin(pinUtf8: ByteArray): Int =
        TotpEnclaveService.engineUnlockPinNow(appContext, pinUtf8)

    override fun lock(): Int = TotpEnclaveService.engineLockVault()

    override fun isUnlocked(): Boolean = TotpEnclaveService.engineIsUnlocked()

    override fun addUri(otpauthUriUtf8: ByteArray): String? =
        TotpEnclaveService.engineAddUri(appContext, otpauthUriUtf8)

    override fun removeEntry(entryIdHex: String): Int =
        TotpEnclaveService.engineRemoveEntry(entryIdHex)

    override fun listCodes(): List<TotpEntryCode> =
        TotpEnclaveService.engineListCodesNow()

    override fun verifyEntryCode(entryIdHex: String, code6Utf8: ByteArray): Boolean =
        TotpEnclaveService.engineVerifyEntryCode(appContext, entryIdHex, code6Utf8)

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
    ): TotpImportSummary? =
        TotpEnclaveService.engineImportMultiQr(frames, qrKeyHexUtf8, pin6Utf8)

    override fun multiQrReset(): Int = TotpEnclaveService.engineMultiQrReset()

    override fun multiQrFeed(frame: String): TotpMultiQrProgress? =
        TotpEnclaveService.engineMultiQrFeed(frame)

    override fun multiQrFinalizeImport(
        qrKeyHexUtf8: ByteArray,
        pin6Utf8: ByteArray
    ): TotpImportSummary? =
        TotpEnclaveService.engineMultiQrFinalizeImport(qrKeyHexUtf8, pin6Utf8)

    override fun generatePassphrase(): ByteArray? =
        TotpEnclaveService.engineGeneratePassphrase()

    override fun exportEntryUri(entryIdHex: String): ByteArray? =
        TotpEnclaveService.engineExportEntryUri(entryIdHex)

    override fun backoffStatus(): TotpBackoffStatus =
        TotpEnclaveService.engineBackoffStatus(appContext)

    override fun lastError(): String = TotpEnclaveService.engineLastError()
}

/**
 * Physically isolated TOTP enclave Binder Service running in `android:process=":totp"`.
 * - Enforces `Binder.getCallingUid() == Process.myUid()` and `processName.endsWith(":totp")`.
 * - Loads ONLY `libapchat_totp_jni.so` (zero `libapchat_v2.so`, zero network sockets).
 * - Exposes zero wildcard `verifyCurrentCode` oracle (M-12); provides only entry-scoped
 *   `requestGatewayTotpCode(gatewayHost, accountId)` when unlocked, `wipeVault()`, `lockVault()`,
 *   and `getStatusJson()`.
 */
class TotpEnclaveService : Service() {

    private fun requireSameUid() {
        if (Binder.getCallingUid() != Process.myUid()) {
            throw SecurityException("Caller UID is not permitted to access TOTP enclave")
        }
    }

    private val binder = object : ITotpEnclave.Stub() {
        override fun getStatusJson(): String {
            requireSameUid()
            return engineStatusJson(applicationContext)
        }

        override fun lockVault(): Int {
            requireSameUid()
            cancelAutofillLease()
            return engineLockVault()
        }

        override fun wipeVault(): Int {
            requireSameUid()
            cancelAutofillLease()
            return engineWipeVault(applicationContext)
        }

        override fun requestGatewayTotpCode(gatewayHost: String?, accountId: String?): ByteArray {
            requireSameUid()
            val host = gatewayHost?.trim().orEmpty()
            if (host.isBlank()) return ByteArray(0)
            return engineRequestGatewayTotpCode(
                context = applicationContext,
                gatewayHost = host,
                accountId = accountId?.trim().orEmpty()
            ) ?: ByteArray(0)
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
        private const val VAULT_FILE_NAME = "vault.aptotp"
        private const val AUTOFILL_LEASE_MS = 15_000L

        private val loadLock = Any()
        private val vaultLock = Any()
        private val mainHandler = Handler(Looper.getMainLooper())

        @Volatile
        private var libraryLoaded = false

        @Volatile
        private var libraryLoadError: String = ""

        private var vaultHandle: Long = 0L
        private var multiQrHandle: Long = 0L
        private var keyPortInstance: TotpKeystoreKeyPort? = null
        private var currentVaultFile: File? = null
        private var lastErrorMessage: String = ""

        @Volatile
        private var autofillLeaseUntilMs: Long = 0L
        private var autofillLeaseRunnable: Runnable? = null

        internal fun grantAutofillLease(durationMs: Long = AUTOFILL_LEASE_MS) {
            val until = System.currentTimeMillis() + durationMs
            autofillLeaseUntilMs = until
            autofillLeaseRunnable?.let { mainHandler.removeCallbacks(it) }
            val task = Runnable {
                autofillLeaseUntilMs = 0L
                engineLockVault()
            }
            autofillLeaseRunnable = task
            mainHandler.postDelayed(task, durationMs)
        }

        internal fun hasActiveAutofillLease(): Boolean =
            System.currentTimeMillis() < autofillLeaseUntilMs

        internal fun cancelAutofillLease() {
            autofillLeaseUntilMs = 0L
            autofillLeaseRunnable?.let { mainHandler.removeCallbacks(it) }
            autofillLeaseRunnable = null
        }

        internal fun requireTotpProcess() {
            val procName = Application.getProcessName()
            if (!procName.endsWith(":totp")) {
                throw SecurityException(
                    "TOTP enclave may only run inside ':totp' process (current: $procName)"
                )
            }
            ensureTotpLibraryLoaded()
        }

        private fun ensureTotpLibraryLoaded() {
            if (libraryLoaded) return
            synchronized(loadLock) {
                if (libraryLoaded) return
                try {
                    System.loadLibrary("apchat_totp_jni")
                    libraryLoaded = true
                    libraryLoadError = ""
                } catch (t: Throwable) {
                    libraryLoadError = "Fail-closed: libapchat_totp_jni failed to load"
                    throw SecurityException(libraryLoadError, t)
                }
            }
        }

        internal fun defaultVaultFile(context: Context): File {
            val dir = AtomicSecureFile.ensurePrivateDir(
                File(context.noBackupFilesDir, TotpKeystoreKeyPort.ENCLAVE_DIR_NAME)
            )
            val target = File(dir, VAULT_FILE_NAME)
            // One-time safe migration if a legacy filesDir/totp/vault.aptotp exists
            val legacy = File(File(context.filesDir, "totp"), VAULT_FILE_NAME)
            if (!target.exists() && legacy.exists() && legacy.length() > 0L) {
                runCatching {
                    AtomicSecureFile.writeAtomic0600(target, legacy.readBytes())
                    AtomicSecureFile.shredAndDelete(legacy)
                }
            }
            return target
        }

        private fun validateVaultPath(context: Context, vaultPath: String): File {
            val allowedDir = AtomicSecureFile.ensurePrivateDir(
                File(context.noBackupFilesDir, TotpKeystoreKeyPort.ENCLAVE_DIR_NAME)
            )
            val allowedPrefix = allowedDir.canonicalPath + File.separator
            val candidate = File(vaultPath).canonicalFile
            if (!candidate.path.startsWith(allowedPrefix)) {
                throw SecurityException("TOTP vault path is outside the enclave directory")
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
            return try {
                requireTotpProcess()
                synchronized(vaultLock) {
                    if (vaultHandle != 0L) return 0
                    val file = defaultVaultFile(context)
                    openVaultLocked(context, file.absolutePath, 0)
                }
            } catch (t: Throwable) {
                synchronized(vaultLock) {
                    lastErrorMessage = t.message ?: "Fail-closed: TOTP enclave initialization error"
                }
                -1
            }
        }

        private fun openVaultLocked(context: Context, vaultPath: String, kdfIterations: Int): Int {
            if (kdfIterations in 1 until MIN_KDF_ITERATIONS || kdfIterations < 0) {
                lastErrorMessage = "Invalid KDF iterations"
                return -1
            }
            val safeFile = try {
                validateVaultPath(context, vaultPath)
            } catch (e: SecurityException) {
                lastErrorMessage = e.message ?: "Invalid vault path"
                return -1
            } catch (_: Exception) {
                lastErrorMessage = "Vault path verification failed"
                return -1
            }

            val kp = try {
                keyPortInstance ?: TotpKeystoreKeyPort(context.applicationContext).also {
                    keyPortInstance = it
                }
            } catch (e: SecurityException) {
                lastErrorMessage = e.message ?: "Hardware Keystore unavailable (fail-closed)"
                return -1
            }

            val opened = nativeOpenWithKeyPort(
                safeFile.path.toByteArray(Charsets.UTF_8),
                kdfIterations,
                kp
            )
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

        internal fun engineVaultExists(context: Context): Boolean {
            val file = currentVaultFile ?: defaultVaultFile(context)
            return file.exists() && file.length() > 0L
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
                    return rc
                }
                val kpRc = keyPortInstance?.destroyHardwareKey()
                    ?: TotpKeystoreKeyPort(context.applicationContext).destroyHardwareKey()
                val bioOk = BiometricTotpUnlocker.clearEnrollment(context)
                val fileGone = AtomicSecureFile.shredAndDelete(defaultVaultFile(context))
                runCatching { File(context.filesDir, "totp").deleteRecursively() }
                return if (kpRc == 0 && bioOk && fileGone) {
                    lastErrorMessage = ""
                    0
                } else {
                    lastErrorMessage = "Failed to verify complete TOTP hardware/file shred"
                    -1
                }
            }
        }

        internal fun engineWipeVault(context: Context): Int =
            try {
                engineResetVault(context)
            } catch (t: Throwable) {
                synchronized(vaultLock) {
                    lastErrorMessage = t.message ?: "TOTP vault wipe failed"
                }
                -1
            }

        internal fun engineCreatePin(context: Context, pinUtf8: ByteArray): Int {
            requireTotpProcess()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                    }
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP vault is not open"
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
                        lastErrorMessage = "TOTP vault is not open"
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
                        lastErrorMessage = "TOTP vault is not open"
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
                    lastErrorMessage = "TOTP vault is not open"
                    return -1
                }
                val rc = nativeRemoveEntry(vaultHandle, entryIdHex.toByteArray(Charsets.UTF_8))
                if (rc != 0) captureLastErrorLocked() else lastErrorMessage = ""
                return rc
            }
        }

        internal fun engineListCodesNow(): List<TotpEntryCode> {
            requireTotpProcess()
            val json = synchronized(vaultLock) {
                if (vaultHandle == 0L) {
                    lastErrorMessage = "TOTP vault is not open"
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
            return TotpContractJson.parseCodesJson(json)
        }

        /**
         * Entry-scoped verification strictly inside `:totp` (M-12: rejects empty/wildcard `entryIdHex`).
         */
        internal fun engineVerifyEntryCode(
            context: Context,
            entryIdHex: String,
            code6Utf8: ByteArray
        ): Boolean {
            requireTotpProcess()
            return try {
                val cleanId = entryIdHex.trim().lowercase()
                if (cleanId.length != 32 || cleanId.any { it !in '0'..'9' && it !in 'a'..'f' }) {
                    return false
                }
                if (code6Utf8.size != 6 || code6Utf8.any { it !in '0'.code.toByte()..'9'.code.toByte() }) {
                    return false
                }
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                    }
                    if (vaultHandle == 0L || !nativeIsUnlocked(vaultHandle)) {
                        return false
                    }
                    nativeVerifyEntryCode(
                        vaultHandle,
                        cleanId.toByteArray(Charsets.UTF_8),
                        code6Utf8
                    )
                }
            } finally {
                Arrays.fill(code6Utf8, 0.toByte())
            }
        }

        /**
         * Entry-scoped gateway TOTP autofill for Wizard Step 3 (M-12):
         * Succeeds ONLY when `:totp` vault is currently unlocked AND has an entry scoped to `gatewayHost` / `accountId`.
         */
        internal fun engineRequestGatewayTotpCode(
            context: Context,
            gatewayHost: String,
            accountId: String
        ): ByteArray? {
            if (gatewayHost.isBlank()) return null
            return try {
                requireTotpProcess()
                val codes = synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                    }
                    if (vaultHandle == 0L || !nativeIsUnlocked(vaultHandle)) {
                        return null
                    }
                    val bytes = nativeListCodesNow(vaultHandle) ?: return null
                    val str = String(bytes, Charsets.UTF_8)
                    Arrays.fill(bytes, 0.toByte())
                    TotpContractJson.parseCodesJson(str)
                }
                val matched = TotpContractJson.findMatchingGatewayEntry(codes, gatewayHost, accountId)
                    ?: return null
                val digits = matched.code.filter(Char::isDigit)
                if (digits.length == 6) digits.toByteArray(Charsets.UTF_8) else null
            } catch (_: Throwable) {
                null
            }
        }

        internal fun engineExportAptotp(passphraseUtf8: ByteArray): ByteArray? {
            requireTotpProcess()
            return try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP vault is not open"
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
                        lastErrorMessage = "TOTP vault is not open"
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
            return TotpContractJson.parseImportSummary(raw)
        }

        internal fun engineExportMultiQr(pin6Utf8: ByteArray): TotpMultiQrExport? {
            requireTotpProcess()
            val raw = try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP vault is not open"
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
            return TotpContractJson.parseMultiQrExport(raw)
        }

        internal fun engineImportMultiQr(
            frames: List<String>,
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): TotpImportSummary? {
            requireTotpProcess()
            val raw = try {
                val frameByteArrays = Array(frames.size) { idx ->
                    frames[idx].toByteArray(Charsets.UTF_8)
                }
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP vault is not open"
                        return null
                    }
                    val bytes = nativeImportMultiQr(
                        vaultHandle,
                        frameByteArrays,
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
            return TotpContractJson.parseImportSummary(raw)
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
                val bytes = nativeMultiQrFeed(multiQrHandle, frame.toByteArray(Charsets.UTF_8))
                if (bytes == null) {
                    captureLastErrorLocked()
                    return null
                }
                lastErrorMessage = ""
                String(bytes, Charsets.UTF_8)
            }
            return TotpContractJson.parseMultiQrProgress(raw)
        }

        internal fun engineMultiQrFinalizeImport(
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): TotpImportSummary? {
            requireTotpProcess()
            val raw = try {
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        lastErrorMessage = "TOTP vault is not open"
                        return null
                    }
                    if (multiQrHandle == 0L) {
                        lastErrorMessage = "No Multi-QR frames scanned"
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
            return TotpContractJson.parseImportSummary(raw)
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
                    lastErrorMessage = "TOTP vault must be unlocked"
                    return null
                }
                val bytes = nativeExportEntryUri(
                    vaultHandle,
                    entryIdHex.toByteArray(Charsets.UTF_8)
                )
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
            return TotpContractJson.parseBackoffStatus(raw)
        }

        internal fun engineStatusJson(context: Context): String {
            return try {
                requireTotpProcess()
                synchronized(vaultLock) {
                    if (vaultHandle == 0L) {
                        openVaultLocked(context, defaultVaultFile(context).absolutePath, 0)
                    }
                    val file = currentVaultFile ?: defaultVaultFile(context)
                    val unlocked = vaultHandle != 0L && nativeIsUnlocked(vaultHandle)
                    val entryCount = if (unlocked) {
                        nativeListCodesNow(vaultHandle)?.let { bytes ->
                            val s = String(bytes, Charsets.UTF_8)
                            Arrays.fill(bytes, 0.toByte())
                            TotpContractJson.parseCodesJson(s).size
                        } ?: 0
                    } else {
                        0
                    }
                    val backoff = if (vaultHandle != 0L) {
                        nativeBackoffStatus(vaultHandle)?.let {
                            TotpContractJson.parseBackoffStatus(String(it, Charsets.UTF_8))
                        } ?: TotpBackoffStatus()
                    } else {
                        TotpBackoffStatus()
                    }
                    JSONObject().apply {
                        put("api_version", nativeApiVersion())
                        put("vault_open", vaultHandle != 0L)
                        put("vault_exists", file.exists() && file.length() > 0L)
                        put("unlocked", unlocked)
                        put("entry_count", entryCount)
                        put("failed_attempts", backoff.failedAttempts)
                        put("lockout_until_ms", backoff.lockoutUntilMs)
                        put("last_error", lastErrorMessage)
                    }.toString()
                }
            } catch (t: Throwable) {
                JSONObject().apply {
                    put("api_version", 0)
                    put("vault_open", false)
                    put("vault_exists", false)
                    put("unlocked", false)
                    put("entry_count", 0)
                    put("last_error", t.message ?: "TOTP enclave unavailable")
                }.toString()
            }
        }

        internal fun engineLastError(): String {
            synchronized(vaultLock) {
                return lastErrorMessage.ifBlank { libraryLoadError }
            }
        }

        @JvmStatic
        private external fun nativeApiVersion(): Int

        @JvmStatic
        private external fun nativeOpenWithKeyPort(
            vaultPathUtf8: ByteArray,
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
        private external fun nativeRemoveEntry(handle: Long, entryIdHexUtf8: ByteArray): Int

        @JvmStatic
        private external fun nativeListCodesNow(handle: Long): ByteArray?

        @JvmStatic
        private external fun nativeVerifyEntryCode(
            handle: Long,
            entryIdHexUtf8: ByteArray,
            code6Utf8: ByteArray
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
            framesUtf8Array: Array<ByteArray>,
            qrKeyHexUtf8: ByteArray,
            pin6Utf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeMultiQrCreate(): Long

        @JvmStatic
        private external fun nativeMultiQrDestroy(assemblerHandle: Long)

        @JvmStatic
        private external fun nativeMultiQrFeed(assemblerHandle: Long, frameUtf8: ByteArray): ByteArray?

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
        private external fun nativeExportEntryUri(handle: Long, entryIdHexUtf8: ByteArray): ByteArray?

        @JvmStatic
        private external fun nativeBackoffStatus(handle: Long): ByteArray?

        @JvmStatic
        private external fun nativeFree(handle: Long)

        @JvmStatic
        private external fun nativeLastError(): ByteArray?
    }
}
