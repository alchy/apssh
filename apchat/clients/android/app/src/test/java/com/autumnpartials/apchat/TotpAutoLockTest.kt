package com.autumnpartials.apchat

import com.autumnpartials.apchat.bridge.TotpAutoLockController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TotpAutoLockTest {

    @Test
    fun autoLocksAfter90SecondsOfInactivityAndExtendsOnActivity() {
        var lockCalls = 0
        val controller = TotpAutoLockController(
            idleTimeoutMs = 90_000L,
            onLockRequired = { lockCalls++ }
        )

        val t0 = 1_000_000L
        controller.onUnlocked(t0)
        assertTrue(controller.isUnlocked())

        // Po 89 s jeste zustava odemcen
        assertFalse(controller.checkIdleTimeout(t0 + 89_000L))
        assertTrue(controller.isUnlocked())
        assertEquals(0, lockCalls)

        // Aktivita uzivatele v t0 + 80 s resetuje 90s okno
        controller.recordUserActivity(t0 + 80_000L)
        assertFalse(controller.checkIdleTimeout(t0 + 169_000L))
        assertTrue(controller.isUnlocked())

        // Po 90 s od posledni aktivity (t0 + 170 s) se zamkne
        assertTrue(controller.checkIdleTimeout(t0 + 170_000L))
        assertFalse(controller.isUnlocked())
        assertEquals(1, lockCalls)
    }

    @Test
    fun locksImmediatelyWhenLeavingTotpTabOrOnAppBackground() {
        var lockCalls = 0
        val controller = TotpAutoLockController(onLockRequired = { lockCalls++ })

        controller.onUnlocked(10_000L)
        controller.onLeaveTotpTab()
        assertFalse(controller.isUnlocked())
        assertEquals(1, lockCalls)

        controller.onUnlocked(20_000L)
        controller.onAppBackground()
        assertFalse(controller.isUnlocked())
        assertEquals(2, lockCalls)
    }
}
