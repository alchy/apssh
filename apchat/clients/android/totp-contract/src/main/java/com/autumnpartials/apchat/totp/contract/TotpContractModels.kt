package com.autumnpartials.apchat.totp.contract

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
 * Secret-free snapshot of the `:totp` enclave read by the main process over `ITotpEnclave.getStatusJson()`.
 */
data class TotpEnclaveStatusSnapshot(
    val apiVersion: Int = 0,
    val vaultOpen: Boolean = false,
    val vaultExists: Boolean = false,
    val unlocked: Boolean = false,
    val entryCount: Int = 0,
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
                    entryCount = obj.optInt("entry_count", 0),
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
 * Narrow secret-free contract of the `:totp` enclave exposed to the main `:app` process.
 * No wildcard `verifyCurrentCode` oracle is exposed over IPC (M-12).
 */
interface TotpEnclaveStatusPort {
    fun getStatusJson(): String
    fun getStatus(): TotpEnclaveStatusSnapshot = TotpEnclaveStatusSnapshot.parseJson(getStatusJson())
    fun lockVault(): Int
    fun wipeVault(): Int
    fun requestGatewayTotpCode(gatewayHost: String, accountId: String): ByteArray?
}

/**
 * Deterministic auto-lock controller for the `:totp` enclave:
 * - 90 s idle timeout (`DEFAULT_IDLE_TIMEOUT_MS = 90_000L`)
 * - immediate lock on leaving TOTP screen (`onLeaveTotpTab`)
 * - immediate lock on app backgrounding (`onAppBackground` / `ON_STOP`)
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
        const val DEFAULT_IDLE_TIMEOUT_MS: Long = 90_000L
    }
}

object TotpContractJson {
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
        return try {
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
            result
        } catch (_: Exception) {
            emptyList()
        }
    }

    /**
     * Entry-scoped matching for gateway TOTP autofill (M-12):
     * Never matches wildcard (`gatewayHost` must be non-blank).
     */
    fun findMatchingGatewayEntry(
        entries: List<TotpEntryCode>,
        gatewayHost: String,
        accountId: String
    ): TotpEntryCode? {
        val cleanHost = gatewayHost.trim()
            .removePrefix("https://")
            .removePrefix("wss://")
            .substringBefore('/')
            .substringBefore(':')
            .lowercase()
        if (cleanHost.isBlank()) return null

        val cleanAccount = accountId.trim().lowercase()

        // 1. Exact/substring match on BOTH host and account
        if (cleanAccount.isNotBlank()) {
            entries.firstOrNull { entry ->
                val iss = entry.issuer.lowercase()
                val acc = entry.account.lowercase()
                val hostMatches = iss.contains(cleanHost) || acc.contains(cleanHost) ||
                    iss.contains("ap relay") || iss.contains("apchat") || iss.contains("gateway")
                val accountMatches = acc == cleanAccount || acc.contains(cleanAccount)
                hostMatches && accountMatches
            }?.let { return it }
        }

        // 2. Scoped match on gateway host
        entries.firstOrNull { entry ->
            val iss = entry.issuer.lowercase()
            val acc = entry.account.lowercase()
            iss.contains(cleanHost) || acc.contains(cleanHost)
        }?.let { return it }

        // 3. Scoped match on explicit account + AP gateway issuer
        if (cleanAccount.isNotBlank()) {
            entries.firstOrNull { entry ->
                val iss = entry.issuer.lowercase()
                val acc = entry.account.lowercase()
                (iss.contains("ap relay") || iss.contains("apchat") || iss.contains("gateway") || iss.contains("brána")) &&
                    acc.contains(cleanAccount)
            }?.let { return it }
        }

        return null
    }
}
