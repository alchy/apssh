package com.autumnpartials.apchat.totp.contract

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TotpContractTest {

    @Test
    fun autoLockLocksAfter90SecondsAndImmediatelyOnBackgroundOrTabLeave() {
        var lockCalls = 0
        val controller = TotpAutoLockController(
            idleTimeoutMs = 90_000L,
            onLockRequired = { lockCalls++ }
        )

        val t0 = 1_000_000L
        controller.onUnlocked(t0)
        assertTrue(controller.isUnlocked())

        assertFalse(controller.checkIdleTimeout(t0 + 89_000L))
        controller.recordUserActivity(t0 + 80_000L)
        assertFalse(controller.checkIdleTimeout(t0 + 169_000L))

        assertTrue(controller.checkIdleTimeout(t0 + 170_000L))
        assertFalse(controller.isUnlocked())
        assertEquals(1, lockCalls)

        controller.onUnlocked(20_000L)
        controller.onLeaveTotpTab()
        assertFalse(controller.isUnlocked())
        assertEquals(2, lockCalls)

        controller.onUnlocked(30_000L)
        controller.onAppBackground()
        assertFalse(controller.isUnlocked())
        assertEquals(3, lockCalls)
    }

    @Test
    fun gatewayEntryMatcherRejectsWildcardAndMatchesScopedGatewayEntry() {
        val entries = listOf(
            TotpEntryCode(
                id = "11".repeat(16),
                issuer = "GitHub",
                account = "alice@example.test",
                code = "111111",
                remainingSec = 20
            ),
            TotpEntryCode(
                id = "22".repeat(16),
                issuer = "AP Relay Gateway (relay.example.test)",
                account = "alice@example.test",
                code = "654321",
                remainingSec = 20
            )
        )

        // Blank / wildcard gatewayHost MUST return null (M-12)
        assertNull(TotpContractJson.findMatchingGatewayEntry(entries, "", "alice@example.test"))
        assertNull(TotpContractJson.findMatchingGatewayEntry(entries, "   ", ""))

        // Scoped match picks the exact gateway entry and never GitHub
        val matched = TotpContractJson.findMatchingGatewayEntry(
            entries,
            "relay.example.test:443",
            "alice@example.test"
        )
        assertNotNull(matched)
        assertEquals("654321", matched!!.code)
    }

    @Test
    fun statusSnapshotParsesEntryCountAndLockout() {
        val now = 2_000_000L
        val snap = TotpEnclaveStatusSnapshot.parseJson(
            """{"api_version":20000,"vault_open":true,"vault_exists":true,"unlocked":true,"entry_count":3,"failed_attempts":1,"lockout_until_ms":${now + 4200}}"""
        )
        assertEquals(20000, snap.apiVersion)
        assertTrue(snap.vaultOpen)
        assertTrue(snap.vaultExists)
        assertTrue(snap.unlocked)
        assertEquals(3, snap.entryCount)
        assertEquals(5, snap.remainingLockoutSec(now))
    }
}
