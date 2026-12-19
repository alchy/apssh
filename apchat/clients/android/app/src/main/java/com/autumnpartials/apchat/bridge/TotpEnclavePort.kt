package com.autumnpartials.apchat.bridge

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.RemoteException
import com.autumnpartials.apchat.totp.ITotpEnclave
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class TotpEntryCode(
    val id: String,
    val issuer: String,
    val account: String,
    val algorithm: String = "sha1",
    val digits: Int = 6,
    val period: Int = 30,
    val code: String,
    val remainingSec: Int
)

data class TotpImportSummary(
    val added: Int,
    val skippedDuplicates: Int
)

data class TotpMultiQrExport(
    val transferId: String,
    val qrKeyHex: String,
    val frames: List<String>
)

data class TotpMultiQrProgress(
    val received: Int,
    val total: Int,
    val complete: Boolean
)

data class TotpBackoffStatus(
    val failedAttempts: Int = 0,
    val lockoutUntilMs: Long = 0L
) {
    fun remainingLockoutSec(nowMs: Long = System.currentTimeMillis()): Int {
        val diff = lockoutUntilMs - nowMs
        return if (diff > 0L) ((diff + 999L) / 1000L).toInt() else 0
    }
}

/**
 * Kontrakt izolovane TOTP enklavy.
 * Hlavni proces komunikuje s enklavou VYHRADNE pres uzke AIDL IPC (`IpcTotpEnclaveClient`)
 * do samostatneho procesu `:totp` (`TotpEnclaveService`).
 */
interface TotpEnclavePort {
    fun apiVersion(): Int
    fun openVault(vaultPath: String, kdfIterations: Int = 0): Int
    fun createPin(pinUtf8: ByteArray): Int
    fun unlockPin(pinUtf8: ByteArray, nowMs: Long = System.currentTimeMillis()): Int
    fun lock(): Int
    fun isUnlocked(): Boolean
    fun addUri(otpauthUriUtf8: ByteArray): String?
    fun removeEntry(entryIdHex: String): Int
    fun listCodes(nowSec: Long = System.currentTimeMillis() / 1000L): List<TotpEntryCode>
    fun exportAptotp(passphraseUtf8: ByteArray): ByteArray? = null
    fun importAptotp(data: ByteArray, passphraseUtf8: ByteArray): TotpImportSummary? = null
    fun exportMultiQr(pin6Utf8: ByteArray): TotpMultiQrExport? = null
    fun importMultiQr(
        frames: List<String>,
        qrKeyHexUtf8: ByteArray,
        pin6Utf8: ByteArray
    ): TotpImportSummary? = null
    fun multiQrReset(): Int = -1
    fun multiQrFeed(frame: String): TotpMultiQrProgress? = null
    fun multiQrFinalizeImport(qrKeyHexUtf8: ByteArray, pin6Utf8: ByteArray): TotpImportSummary? = null
    fun generatePassphrase(): ByteArray? = null
    fun exportEntryUri(entryIdHex: String): ByteArray? = null
    fun backoffStatus(): TotpBackoffStatus = TotpBackoffStatus()
    fun lastError(): String
}

/**
 * Deterministicky ridic automatickeho zamykani TOTP enklavy:
 * - 90 s idle timeout (`DEFAULT_IDLE_TIMEOUT_MS = 90_000L`)
 * - okamzite zamknuti pri odchodu ze zalozky TOTP (`onLeaveTotpTab`)
 * - okamzite zamknuti pri prechodu aplikace na pozadi (`onAppBackground` / `ON_STOP`)
 * - H4: Exponuje `isUnlockedFlow: StateFlow<Boolean>`, aby UI pri ON_STOP okamzite vratilo PIN obrazovku.
 */
class TotpAutoLockController(
    private val idleTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS,
    private val onLockRequired: () -> Unit
) {
    private val unlocked = AtomicBoolean(false)
    private val lastInteractionMs = AtomicLong(0L)

    private val _isUnlockedFlow = MutableStateFlow(false)
    val isUnlockedFlow: StateFlow<Boolean> = _isUnlockedFlow.asStateFlow()

    fun isUnlocked(): Boolean = unlocked.get()

    fun onUnlocked(nowMs: Long) {
        unlocked.set(true)
        lastInteractionMs.set(nowMs)
        _isUnlockedFlow.value = true
    }

    fun recordUserActivity(nowMs: Long) {
        if (unlocked.get()) {
            lastInteractionMs.set(nowMs)
        }
    }

    /** Volano pravidelne pri otevrenem trezoru; vraci true, pokud doslo k zamknuti. */
    fun checkIdleTimeout(nowMs: Long): Boolean {
        if (!unlocked.get()) return false
        val elapsed = nowMs - lastInteractionMs.get()
        if (elapsed >= idleTimeoutMs) {
            lockNow()
            return true
        }
        return false
    }

    fun onLeaveTotpTab() {
        lockNow()
    }

    fun onAppBackground() {
        lockNow()
    }

    fun lockNow() {
        val wasUnlocked = unlocked.getAndSet(false)
        lastInteractionMs.set(0L)
        _isUnlockedFlow.value = false
        if (wasUnlocked) {
            onLockRequired()
        }
    }

    companion object {
        const val DEFAULT_IDLE_TIMEOUT_MS: Long = 90_000L // 90 sekund
    }
}

/**
 * IPC klient v hlavnim procesu: propojuje se s `TotpEnclaveService` v procesu `:totp`
 * pres `ITotpEnclave.aidl`. Hlavni proces NIKDY nenacita `libapchat_totp.so`!
 * M6: Vsechna AIDL volani jsou chranena proti `RemoteException` a po pripojeni spousti `onConnected`.
 */
class IpcTotpEnclaveClient(
    private val context: Context,
    private val onConnected: ((IpcTotpEnclaveClient) -> Unit)? = null
) : TotpEnclavePort {

    @Volatile
    private var binder: ITotpEnclave? = null

    @Volatile
    private var lastIpcError: String = "TOTP enkláva není připojena"

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            binder = ITotpEnclave.Stub.asInterface(service)
            lastIpcError = ""
            onConnected?.invoke(this@IpcTotpEnclaveClient)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            binder = null
            lastIpcError = "Spojení s :totp enklávou bylo přerušeno"
        }
    }

    fun bind() {
        val intent = Intent(context, TotpEnclaveService::class.java)
        context.bindService(intent, connection, Context.BIND_AUTO_CREATE)
    }

    fun unbind() {
        try {
            binder?.lockVault()
        } catch (_: RemoteException) {
        } catch (_: SecurityException) {
        }
        try {
            context.unbindService(connection)
        } catch (_: IllegalArgumentException) {
        }
        binder = null
    }

    override fun apiVersion(): Int = try {
        binder?.apiVersion() ?: 0
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba: ${e.message}"
        0
    }

    override fun openVault(vaultPath: String, kdfIterations: Int): Int = try {
        binder?.openVault(vaultPath, kdfIterations) ?: -1
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba při otevírání trezoru: ${e.message}"
        -1
    }

    override fun createPin(pinUtf8: ByteArray): Int {
        return try {
            binder?.createPin(pinUtf8) ?: -1
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při vytváření PINu: ${e.message}"
            -1
        } finally {
            Arrays.fill(pinUtf8, 0.toByte())
        }
    }

    override fun unlockPin(pinUtf8: ByteArray, nowMs: Long): Int {
        return try {
            binder?.unlockPin(pinUtf8, nowMs) ?: -1
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při odemykání: ${e.message}"
            -1
        } finally {
            Arrays.fill(pinUtf8, 0.toByte())
        }
    }

    override fun lock(): Int = try {
        binder?.lockVault() ?: 0
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba při zamykání: ${e.message}"
        -1
    }

    override fun isUnlocked(): Boolean = try {
        binder?.isUnlocked() ?: false
    } catch (_: RemoteException) {
        false
    }

    override fun addUri(otpauthUriUtf8: ByteArray): String? {
        return try {
            binder?.addUri(otpauthUriUtf8)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při přidání TOTP: ${e.message}"
            null
        } finally {
            Arrays.fill(otpauthUriUtf8, 0.toByte())
        }
    }

    override fun removeEntry(entryIdHex: String): Int = try {
        binder?.removeEntry(entryIdHex) ?: -1
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba při mazání TOTP: ${e.message}"
        -1
    }

    override fun listCodes(nowSec: Long): List<TotpEntryCode> {
        val raw = try {
            binder?.listCodes(nowSec)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při čtení TOTP kódů: ${e.message}"
            null
        } ?: return emptyList()
        return parseCodesJson(raw)
    }

    override fun exportAptotp(passphraseUtf8: ByteArray): ByteArray? {
        return try {
            binder?.exportAptotp(passphraseUtf8)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při exportu .aptotp: ${e.message}"
            null
        } finally {
            Arrays.fill(passphraseUtf8, 0.toByte())
        }
    }

    override fun importAptotp(data: ByteArray, passphraseUtf8: ByteArray): TotpImportSummary? {
        val raw = try {
            binder?.importAptotp(data, passphraseUtf8)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při importu .aptotp: ${e.message}"
            null
        } finally {
            Arrays.fill(passphraseUtf8, 0.toByte())
        } ?: return null
        return parseImportSummary(raw)
    }

    override fun exportMultiQr(pin6Utf8: ByteArray): TotpMultiQrExport? {
        val raw = try {
            binder?.exportMultiQr(pin6Utf8)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při exportu multi-QR: ${e.message}"
            null
        } finally {
            Arrays.fill(pin6Utf8, 0.toByte())
        } ?: return null
        return parseMultiQrExport(raw)
    }

    override fun importMultiQr(
        frames: List<String>,
        qrKeyHexUtf8: ByteArray,
        pin6Utf8: ByteArray
    ): TotpImportSummary? {
        val raw = try {
            binder?.importMultiQr(frames.toTypedArray(), qrKeyHexUtf8, pin6Utf8)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při importu multi-QR: ${e.message}"
            null
        } finally {
            Arrays.fill(qrKeyHexUtf8, 0.toByte())
            Arrays.fill(pin6Utf8, 0.toByte())
        } ?: return null
        return parseImportSummary(raw)
    }

    override fun multiQrReset(): Int = try {
        binder?.multiQrReset() ?: -1
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba při resetu multi-QR: ${e.message}"
        -1
    }

    override fun multiQrFeed(frame: String): TotpMultiQrProgress? {
        val raw = try {
            binder?.multiQrFeed(frame)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při načítání multi-QR rámce: ${e.message}"
            null
        } ?: return null
        return parseMultiQrProgress(raw)
    }

    override fun multiQrFinalizeImport(
        qrKeyHexUtf8: ByteArray,
        pin6Utf8: ByteArray
    ): TotpImportSummary? {
        val raw = try {
            binder?.multiQrFinalizeImport(qrKeyHexUtf8, pin6Utf8)
        } catch (e: RemoteException) {
            lastIpcError = "IPC chyba při dokončení multi-QR importu: ${e.message}"
            null
        } finally {
            Arrays.fill(qrKeyHexUtf8, 0.toByte())
            Arrays.fill(pin6Utf8, 0.toByte())
        } ?: return null
        return parseImportSummary(raw)
    }

    override fun generatePassphrase(): ByteArray? = try {
        binder?.generatePassphrase()
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba při generování fráze: ${e.message}"
        null
    }

    override fun exportEntryUri(entryIdHex: String): ByteArray? = try {
        binder?.exportEntryUri(entryIdHex)
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba při exportu položky: ${e.message}"
        null
    }

    override fun backoffStatus(): TotpBackoffStatus {
        val raw = try {
            binder?.backoffStatus()
        } catch (_: RemoteException) {
            null
        } ?: return TotpBackoffStatus()
        return parseBackoffStatus(raw)
    }

    override fun lastError(): String = try {
        binder?.lastError()?.takeIf { it.isNotBlank() } ?: lastIpcError
    } catch (_: RemoteException) {
        lastIpcError
    }

    companion object {
        fun parseImportSummary(json: String): TotpImportSummary? = try {
            val obj = JSONObject(json)
            TotpImportSummary(
                added = obj.optInt("added", 0),
                skippedDuplicates = obj.optInt("skipped_duplicates", 0)
            )
        } catch (_: Exception) {
            null
        }

        fun parseMultiQrExport(json: String): TotpMultiQrExport? = try {
            val obj = JSONObject(json)
            val arr = obj.optJSONArray("frames") ?: JSONArray()
            val frames = ArrayList<String>(arr.length())
            for (i in 0 until arr.length()) {
                frames.add(arr.optString(i))
            }
            TotpMultiQrExport(
                transferId = obj.optString("transfer_id"),
                qrKeyHex = obj.optString("qr_key_hex"),
                frames = frames
            )
        } catch (_: Exception) {
            null
        }

        fun parseMultiQrProgress(json: String): TotpMultiQrProgress? = try {
            val obj = JSONObject(json)
            TotpMultiQrProgress(
                received = obj.optInt("received", 0),
                total = obj.optInt("total", 0),
                complete = obj.optBoolean("complete", false)
            )
        } catch (_: Exception) {
            null
        }

        fun parseBackoffStatus(json: String): TotpBackoffStatus = try {
            val obj = JSONObject(json)
            TotpBackoffStatus(
                failedAttempts = obj.optInt("failed_attempts", 0),
                lockoutUntilMs = obj.optLong("lockout_until_ms", 0L)
            )
        } catch (_: Exception) {
            TotpBackoffStatus()
        }

        fun parseCodesJson(json: String): List<TotpEntryCode> {
            if (json.isBlank()) return emptyList()
            val arr = JSONArray(json)
            val result = ArrayList<TotpEntryCode>(arr.length())
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                result.add(
                    TotpEntryCode(
                        id = obj.optString("id"),
                        issuer = obj.optString("issuer"),
                        account = obj.optString("account"),
                        algorithm = obj.optString("algorithm", "sha1"),
                        digits = obj.optInt("digits", 6),
                        period = obj.optInt("period", 30),
                        code = obj.optString("code"),
                        remainingSec = obj.optInt("remaining_sec", 30)
                    )
                )
            }
            return result
        }
    }
}
