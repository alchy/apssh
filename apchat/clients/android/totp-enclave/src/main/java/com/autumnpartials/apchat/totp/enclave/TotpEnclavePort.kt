package com.autumnpartials.apchat.totp.enclave

import com.autumnpartials.apchat.totp.contract.TotpBackoffStatus
import com.autumnpartials.apchat.totp.contract.TotpEntryCode
import com.autumnpartials.apchat.totp.contract.TotpImportSummary
import com.autumnpartials.apchat.totp.contract.TotpMultiQrExport
import com.autumnpartials.apchat.totp.contract.TotpMultiQrProgress

/**
 * In-process contract of the `:totp` enclave strictly internal to `:totp-enclave`.
 * Never exposed on `:app`'s classpath.
 */
internal interface TotpEnclavePort {
    val isVaultReady: Boolean
    fun apiVersion(): Int
    fun vaultExists(): Boolean
    fun openVault(vaultPath: String, kdfIterations: Int = 0): Int
    fun resetVault(): Int
    fun createPin(pinUtf8: ByteArray): Int
    fun unlockPin(pinUtf8: ByteArray): Int
    fun lock(): Int
    fun isUnlocked(): Boolean
    fun addUri(otpauthUriUtf8: ByteArray): String?
    fun removeEntry(entryIdHex: String): Int
    fun listCodes(): List<TotpEntryCode>
    fun verifyEntryCode(entryIdHex: String, code6Utf8: ByteArray): Boolean
    fun exportAptotp(passphraseUtf8: ByteArray): ByteArray?
    fun importAptotp(data: ByteArray, passphraseUtf8: ByteArray): TotpImportSummary?
    fun exportMultiQr(pin6Utf8: ByteArray): TotpMultiQrExport?
    fun importMultiQr(
        frames: List<String>,
        qrKeyHexUtf8: ByteArray,
        pin6Utf8: ByteArray
    ): TotpImportSummary?
    fun multiQrReset(): Int
    fun multiQrFeed(frame: String): TotpMultiQrProgress?
    fun multiQrFinalizeImport(qrKeyHexUtf8: ByteArray, pin6Utf8: ByteArray): TotpImportSummary?
    fun generatePassphrase(): ByteArray?
    fun exportEntryUri(entryIdHex: String): ByteArray?
    fun backoffStatus(): TotpBackoffStatus
    fun lastError(): String
}
