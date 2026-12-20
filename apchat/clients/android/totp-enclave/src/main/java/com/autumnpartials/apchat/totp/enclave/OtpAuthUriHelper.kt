package com.autumnpartials.apchat.totp.enclave

import java.net.URLEncoder

/**
 * Pure Kotlin helper inside `:totp-enclave` for building/validating `otpauth://totp/...` UTF-8 bytes
 * and classifying scanned QR payloads (single `otpauth://` vs `AQ1` Multi-QR migration frame).
 */
internal object OtpAuthUriHelper {
    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun isOtpAuthUri(raw: String): Boolean {
        val trimmed = raw.trim()
        return trimmed.startsWith("otpauth://totp/", ignoreCase = true)
    }

    fun isMultiQrFrame(raw: String): Boolean {
        val trimmed = raw.trim()
        return trimmed.startsWith("AQ1") && trimmed.length >= 16
    }

    fun buildOtpAuthUriUtf8(
        issuer: String,
        account: String,
        base32Secret: String
    ): ByteArray? {
        val cleanSecret = base32Secret.trim()
            .uppercase()
            .replace(" ", "")
            .replace("-", "")
            .replace("=", "")
        if (cleanSecret.length < 16 || cleanSecret.any { it !in BASE32_ALPHABET }) {
            return null
        }
        val cleanIssuer = issuer.trim().ifBlank { "AP Relay Gateway" }
        val cleanAccount = account.trim().ifBlank { "account" }
        val encIssuer = urlEncodePathOrQuery(cleanIssuer)
        val encAccount = urlEncodePathOrQuery(cleanAccount)
        val uri = "otpauth://totp/$encIssuer:$encAccount?secret=$cleanSecret&issuer=$encIssuer&algorithm=SHA1&digits=6&period=30"
        return uri.toByteArray(Charsets.UTF_8)
    }

    private fun urlEncodePathOrQuery(value: String): String =
        URLEncoder.encode(value, Charsets.UTF_8.name()).replace("+", "%20")
}
