package com.autumnpartials.apchat.totp.enclave

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import com.autumnpartials.apchat.totp.contract.TotpBackoffStatus
import com.autumnpartials.apchat.totp.contract.TotpEntryCode
import com.autumnpartials.apchat.totp.contract.TotpImportSummary
import com.autumnpartials.apchat.totp.contract.TotpMultiQrExport
import com.autumnpartials.apchat.totp.contract.TotpMultiQrProgress
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TotpEnclaveUnitTest {

    private class TestTotpEnclaveAdapter(
        override val isVaultReady: Boolean = true
    ) : TotpEnclavePort {
        private var unlocked = false
        private var pinHash = ""
        private val items = ArrayList<TotpEntryCode>()

        override fun apiVersion(): Int = 20000
        override fun vaultExists(): Boolean = pinHash.isNotEmpty()
        override fun openVault(vaultPath: String, kdfIterations: Int): Int = if (isVaultReady) 0 else -1
        override fun resetVault(): Int {
            unlocked = false
            pinHash = ""
            items.clear()
            return 0
        }
        override fun createPin(pinUtf8: ByteArray): Int {
            val s = String(pinUtf8, Charsets.UTF_8)
            pinUtf8.fill(0)
            if (s.length < 6) return -1
            pinHash = s
            return 0
        }
        override fun unlockPin(pinUtf8: ByteArray): Int {
            val s = String(pinUtf8, Charsets.UTF_8)
            pinUtf8.fill(0)
            if (pinHash.isEmpty() || s != pinHash) return -1
            unlocked = true
            return 0
        }
        override fun lock(): Int {
            unlocked = false
            return 0
        }
        override fun isUnlocked(): Boolean = unlocked
        override fun addUri(otpauthUriUtf8: ByteArray): String? {
            val s = String(otpauthUriUtf8, Charsets.UTF_8)
            otpauthUriUtf8.fill(0)
            if (!unlocked || !OtpAuthUriHelper.isOtpAuthUri(s)) return null
            val id = "%032x".format(items.size + 1)
            items.add(
                TotpEntryCode(
                    id = id,
                    issuer = "AP Relay Gateway",
                    account = "alice@example.test",
                    code = "482910",
                    remainingSec = 25
                )
            )
            return """{"id":"$id"}"""
        }
        override fun removeEntry(entryIdHex: String): Int {
            items.removeAll { it.id == entryIdHex }
            return 0
        }
        override fun listCodes(): List<TotpEntryCode> = if (unlocked) items.toList() else emptyList()
        override fun verifyEntryCode(entryIdHex: String, code6Utf8: ByteArray): Boolean {
            val code = String(code6Utf8, Charsets.UTF_8)
            code6Utf8.fill(0)
            if (entryIdHex.length != 32 || !unlocked) return false
            return items.any { it.id == entryIdHex && it.code == code }
        }
        override fun exportAptotp(passphraseUtf8: ByteArray): ByteArray? {
            passphraseUtf8.fill(0)
            return if (unlocked) byteArrayOf(1, 2, 3, 4) else null
        }
        override fun importAptotp(data: ByteArray, passphraseUtf8: ByteArray): TotpImportSummary? {
            passphraseUtf8.fill(0)
            return if (unlocked && data.isNotEmpty()) TotpImportSummary(1, 0) else null
        }
        override fun exportMultiQr(pin6Utf8: ByteArray): TotpMultiQrExport? {
            pin6Utf8.fill(0)
            return if (unlocked) TotpMultiQrExport("0011223344556677", "a".repeat(64), listOf("AQ1FRAME1", "AQ1FRAME2")) else null
        }
        override fun importMultiQr(frames: List<String>, qrKeyHexUtf8: ByteArray, pin6Utf8: ByteArray): TotpImportSummary? {
            qrKeyHexUtf8.fill(0)
            pin6Utf8.fill(0)
            return TotpImportSummary(frames.size, 0)
        }
        override fun multiQrReset(): Int = 0
        override fun multiQrFeed(frame: String): TotpMultiQrProgress? =
            if (frame.startsWith("AQ1")) TotpMultiQrProgress(1, 2, false) else null
        override fun multiQrFinalizeImport(qrKeyHexUtf8: ByteArray, pin6Utf8: ByteArray): TotpImportSummary? {
            qrKeyHexUtf8.fill(0)
            pin6Utf8.fill(0)
            return TotpImportSummary(2, 0)
        }
        override fun generatePassphrase(): ByteArray = "ABCD-EFGH-JKLM-NPQR-STVW-XYZ2".toByteArray(Charsets.UTF_8)
        override fun exportEntryUri(entryIdHex: String): ByteArray? = null
        override fun backoffStatus(): TotpBackoffStatus = TotpBackoffStatus()
        override fun lastError(): String = if (isVaultReady) "" else "Fail-closed hardware keystore error"
    }

    @Test
    fun patternLockEncodesValidNodesAndDetectsSkippedMidpoints() {
        val six = encodePatternCredential(listOf(0, 1, 4, 7, 8, 5))
        assertNotNull(six)
        assertArrayEquals("9014785".toByteArray(Charsets.US_ASCII), six)

        val nine = encodePatternCredential(listOf(0, 1, 2, 5, 8, 7, 6, 3, 4))
        assertNotNull(nine)
        assertArrayEquals("9012587634".toByteArray(Charsets.US_ASCII), nine)

        assertNull(encodePatternCredential(listOf(0, 1, 2, 3, 4)))
        assertNull(encodePatternCredential(listOf(0, 1, 4, 7, 8, 4)))
        assertEquals(1, intermediatePatternNode(0, 2))
        assertEquals(4, intermediatePatternNode(0, 8))
        assertNull(intermediatePatternNode(0, 5))
    }

    @Test
    fun otpAuthUriBuilderValidatesBase32AndClassifiesMultiQrFrames() {
        assertNull(OtpAuthUriHelper.buildOtpAuthUriUtf8("AP", "a@b.test", "invalid!secret"))
        assertNull(OtpAuthUriHelper.buildOtpAuthUriUtf8("AP", "a@b.test", "SHORT"))

        val uriBytes = OtpAuthUriHelper.buildOtpAuthUriUtf8(
            issuer = "AP Relay Gateway",
            account = "alice@example.test",
            base32Secret = "JBSW Y3DP EHPK 3PXP"
        )
        assertNotNull(uriBytes)
        val uri = String(uriBytes!!, Charsets.UTF_8)
        assertTrue(OtpAuthUriHelper.isOtpAuthUri(uri))
        assertTrue(uri.contains("secret=JBSWY3DPEHPK3PXP"))

        assertTrue(OtpAuthUriHelper.isMultiQrFrame("AQ10102ABCDEF1234567890"))
        assertFalse(OtpAuthUriHelper.isMultiQrFrame(uri))
    }

    @Test
    fun multiQrContinuousScanSessionDeduplicatesFramesAcross1ToN() {
        val session = MultiQrScanSessionState()
        assertTrue(session.shouldFeedFrame("AQ1_FRAME_1_OF_3"))
        // Camera sees frame 1 repeatedly while user switches Phone A to frame 2 -> deduplicated!
        assertFalse(session.shouldFeedFrame("AQ1_FRAME_1_OF_3"))
        assertFalse(session.shouldFeedFrame("  AQ1_FRAME_1_OF_3  "))
        assertTrue(session.shouldFeedFrame("AQ1_FRAME_2_OF_3"))
        assertTrue(session.shouldFeedFrame("AQ1_FRAME_3_OF_3"))
        assertEquals(3, session.seenCount())

        session.reset()
        assertEquals(0, session.seenCount())
    }

    @Test
    fun enclaveLightPalettesRespectEEEEEEHardCeiling() {
        fun checkColor(paletteId: String, c: Color) {
            val argb = c.toArgb()
            val r = (argb ushr 16) and 0xFF
            val g = (argb ushr 8) and 0xFF
            val b = argb and 0xFF
            assertFalse("Pure white forbidden in $paletteId", r == 0xFF && g == 0xFF && b == 0xFF)
            assertTrue("Channel exceeds 0xEE in $paletteId: $c", r <= 0xEE && g <= 0xEE && b <= 0xEE)
        }

        EnclavePalette.entries.forEach { pal ->
            val t = EnclaveThemeTokens.resolve(pal, isLight = true)
            listOf(
                t.bgCanvas, t.bgSurface, t.bgSubtle, t.bgHover, t.bgActive, t.bgCode,
                t.borderSubtle, t.borderStrong, t.textPrimary, t.textSecondary, t.textMuted,
                t.onAccent, t.accent, t.accentSoft, t.accentBorder,
                t.statusOnline, t.statusOnlineBg, t.statusSleep, t.statusSleepBg,
                t.statusDanger, t.statusDangerBg
            ).forEach { checkColor(pal.id, it) }
        }
    }

    @Test
    fun testEnclaveAdapterRejectsWildcardVerifyAndZeroizesSecrets() {
        val adapter = TestTotpEnclaveAdapter()
        val pin = "123456".toByteArray(Charsets.UTF_8)
        assertEquals(0, adapter.createPin(pin))
        assertTrue(pin.all { it == 0.toByte() })

        val unlockPin = "123456".toByteArray(Charsets.UTF_8)
        assertEquals(0, adapter.unlockPin(unlockPin))
        assertTrue(unlockPin.all { it == 0.toByte() })
        assertTrue(adapter.isUnlocked())

        val uri = OtpAuthUriHelper.buildOtpAuthUriUtf8("AP", "alice@example.test", "JBSWY3DPEHPK3PXP")!!
        assertNotNull(adapter.addUri(uri))
        assertTrue(uri.all { it == 0.toByte() })

        val entries = adapter.listCodes()
        assertEquals(1, entries.size)
        // Wildcard "" entryId is rejected (M-12)
        assertFalse(adapter.verifyEntryCode("", "482910".toByteArray(Charsets.UTF_8)))
        assertTrue(adapter.verifyEntryCode(entries.first().id, "482910".toByteArray(Charsets.UTF_8)))
    }
}
