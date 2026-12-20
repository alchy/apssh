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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class TotpEntryCode(
    val id: String,
    val issuer: String,
    val account: String,
    val algorithm: String = "SHA1",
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
 * Bez-tajemstvi snimek stavu TOTP enklavy cteny hlavnim procesem pres ITotpEnclave.getStatusJson().
 */
data class TotpEnclaveStatusSnapshot(
    val apiVersion: Int = 0,
    val vaultOpen: Boolean = false,
    val vaultExists: Boolean = false,
    val unlocked: Boolean = false,
    val failedAttempts: Int = 0,
    val lockoutUntilMs: Long = 0L,
    val lastError: String = ""
) {
    fun remainingLockoutSec(nowMs: Long = System.currentTimeMillis()): Int {
        val diff = lockoutUntilMs - nowMs
        return if (diff > 0L) ((diff + 999L) / 1000L).toInt() else 0
    }

    companion object {
        fun parseJson(json: String): TotpEnclaveStatusSnapshot {
            if (json.isBlank()) return TotpEnclaveStatusSnapshot()
            return try {
                val obj = JSONObject(json)
                TotpEnclaveStatusSnapshot(
                    apiVersion = obj.optInt("api_version", 0),
                    vaultOpen = obj.optBoolean("vault_open", false),
                    vaultExists = obj.optBoolean("vault_exists", false),
                    unlocked = obj.optBoolean("unlocked", false),
                    failedAttempts = obj.optInt("failed_attempts", 0),
                    lockoutUntilMs = obj.optLong("lockout_until_ms", 0L),
                    lastError = obj.optString("last_error", "")
                )
            } catch (_: Exception) {
                TotpEnclaveStatusSnapshot()
            }
        }
    }
}

/**
 * Uzky bez-tajemstvi kontrakt TOTP enklavy pro hlavni proces APChat.
 * Hlavni proces smi pouze cist stav, zamknout trezor nebo overit 6mistny TOTP kod
 * v konstantnim case uvnitr procesu `:totp` bez uniku jakehokoli seedu.
 */
interface TotpEnclaveStatusPort {
    fun getStatusJson(): String
    fun getStatus(): TotpEnclaveStatusSnapshot = TotpEnclaveStatusSnapshot.parseJson(getStatusJson())
    fun lockVault(): Int
    fun verifyCurrentCode(entryIdHex: String = "", code6: String): Boolean
}

/**
 * In-process kontrakt TOTP enklavy POUZE pro `TotpEnclaveActivity` bezici primo v procesu `:totp`.
 * Zadna metoda neprijima `nowMs` ani `nowSec` z vnejsku — cas cte primo C++ enklava ze `system_clock`.
 */
interface TotpEnclavePort {
    fun apiVersion(): Int
    fun openVault(vaultPath: String, kdfIterations: Int = 0): Int
    fun resetVault(): Int = -1
    fun createPin(pinUtf8: ByteArray): Int
    fun unlockPin(pinUtf8: ByteArray): Int
    fun lock(): Int
    fun isUnlocked(): Boolean
    fun addUri(otpauthUriUtf8: ByteArray): String?
    fun removeEntry(entryIdHex: String): Int
    fun listCodes(): List<TotpEntryCode>
    fun verifyCurrentCode(entryIdHex: String = "", code6: String): Boolean = false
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
 * - okamzite zamknuti pri zavreni / odchodu z TOTP obrazovky (`onLeaveTotpTab`)
 * - okamzite zamknuti pri prechodu na pozadi (`onAppBackground` / `ON_STOP`)
 * - Exponuje `isUnlockedFlow: StateFlow<Boolean>`, aby UI pri ON_STOP okamzite vratilo PIN obrazovku.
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
 * pres bez-tajemstvi `ITotpEnclave.aidl`. Hlavni proces NIKDY nenacita `libapchat_totp.so`
 * a nema zadnou IPC metodu pro PIN, seed, `otpauth://` ani seznam TOTP kodu!
 */
class IpcTotpEnclaveClient(
    private val context: Context,
    private val onConnected: ((IpcTotpEnclaveClient) -> Unit)? = null
) : TotpEnclaveStatusPort {

    @Volatile
    private var binder: ITotpEnclave? = null

    @Volatile
    private var lastIpcError: String = "TOTP enklava neni pripojena"

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            binder = ITotpEnclave.Stub.asInterface(service)
            lastIpcError = ""
            onConnected?.invoke(this@IpcTotpEnclaveClient)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            binder = null
            lastIpcError = "Spojeni s :totp enklavou bylo preruseno"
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

    override fun getStatusJson(): String = try {
        binder?.statusJson ?: JSONObject().apply {
            put("vault_open", false)
            put("unlocked", false)
            put("last_error", lastIpcError)
        }.toString()
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba: ${e.message}"
        JSONObject().apply {
            put("vault_open", false)
            put("unlocked", false)
            put("last_error", lastIpcError)
        }.toString()
    }

    override fun lockVault(): Int = try {
        binder?.lockVault() ?: 0
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba pri zamykani: ${e.message}"
        -1
    }

    override fun verifyCurrentCode(entryIdHex: String, code6: String): Boolean = try {
        binder?.verifyCurrentCode(entryIdHex, code6) ?: false
    } catch (e: RemoteException) {
        lastIpcError = "IPC chyba pri overovani kodu: ${e.message}"
        false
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
                        algorithm = obj.optString("algorithm", "SHA1"),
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
