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

    override fun lastError(): String = try {
        binder?.lastError()?.takeIf { it.isNotBlank() } ?: lastIpcError
    } catch (_: RemoteException) {
        lastIpcError
    }

    companion object {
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
