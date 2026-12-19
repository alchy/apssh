package com.autumnpartials.apchat

import com.autumnpartials.apchat.bridge.APChatCorePort
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.APStructuredError
import com.autumnpartials.apchat.bridge.TotpBackoffStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class Wave3ProductionReadinessTest {

    private class RecordingCorePort : APChatCorePort {
        val opened = AtomicBoolean(false)
        val started = AtomicBoolean(false)
        val wiped = AtomicBoolean(false)
        val dispatchedActions = CopyOnWriteArrayList<String>()
        var nextErrorJson: String = ""
        val drainCount = AtomicInteger(0)

        override fun apiVersion(): Int = 20000
        override fun open(configJsonUtf8: ByteArray): Boolean {
            opened.set(true)
            return true
        }
        override fun start(): Int {
            started.set(true)
            return 0
        }
        override fun setWakeCallback(callback: Runnable?): Int = 0
        override fun drainEvents(): ByteArray? {
            drainCount.incrementAndGet()
            return "[]".toByteArray(Charsets.UTF_8)
        }
        override fun snapshot(kind: String, paramsJsonUtf8: ByteArray?): ByteArray? = null
        override fun dispatchIntent(action: String, paramsJsonUtf8: ByteArray): ByteArray? {
            dispatchedActions.add(action)
            return "{}".toByteArray(Charsets.UTF_8)
        }
        override fun onForeground(): Int = 0
        override fun onBackground(): Int = 0
        override fun onNetworkChanged(): Int = 0
        override fun onPushWake(budgetMs: Int): Int = 0
        override fun blobImportFd(
            fd: Int,
            convIdHex: String,
            mimeHint: String,
            filename: String,
            caption: String
        ): ByteArray? = null
        override fun close(): Int = 0
        override fun wipeDevice(): Int {
            wiped.set(true)
            return 0
        }
        override fun free() {}
        override fun lastError(): String = ""
        override fun lastErrorJson(): String = nextErrorJson
    }

    @Test
    fun initializeCoreOpensStartsAndWipesMasterKeyBytes() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val core = RecordingCorePort()
        val vm = APChatViewModel(corePort = core, ioDispatcher = dispatcher)

        val keyBytes = "a".repeat(64).toByteArray(Charsets.UTF_8)
        vm.initializeCore("/tmp/apchat_test", keyBytes)
        // Vstupni pole musi byt okamzite vynulovano
        assertTrue(keyBytes.all { it == 0.toByte() })

        advanceUntilIdle()
        assertTrue(core.opened.get())
        assertTrue(core.started.get())
        assertTrue(vm.state.value.isCoreReady)
        assertFalse(vm.state.value.isCoreStarting)
        vm.close()
    }

    @Test
    fun structuredErrorsMapToAllDiagnosticStates() {
        val vm = APChatViewModel()

        // 1. Network / DNS
        vm.applyStructuredError(APStructuredError("dns_fail", "network", "NXDOMAIN", 0))
        assertTrue(vm.state.value.diagnostics.isOffline)

        // 2. MITM X25519 pin mismatch
        vm.applyStructuredError(APStructuredError("pin_mismatch", "mitm", "relay1:443", 0))
        assertNotNull(vm.state.value.diagnostics.mitmMismatchMessage)

        // 3. TOTP lockout
        vm.applyStructuredError(APStructuredError("locked", "totp_lockout", "", 45))
        assertTrue(vm.state.value.diagnostics.totpLockoutUntilMs > System.currentTimeMillis())

        // 5. Keystore failure
        vm.applyStructuredError(APStructuredError("no_tee", "keystore", "No StrongBox/TEE", 0))
        assertEquals("No StrongBox/TEE", vm.state.value.diagnostics.keystoreFailureReason)

        // 6. Storage / DB corrupt
        vm.applyStructuredError(APStructuredError("disk_full", "storage", "ENOSPC", 0))
        assertEquals("ENOSPC", vm.state.value.diagnostics.storageErrorReason)

        vm.close()
    }

    @Test
    fun personalInviteFlowSupportsCrockfordBase32AndReject() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val core = RecordingCorePort()
        val vm = APChatViewModel(corePort = core, ioDispatcher = dispatcher)

        // Normalizace Crockford Base32 (O->0, I/L->1, pomlcky a prefix pryc)
        val raw41 = "apchat://invite/v2/01234-56789-ABCDE-FGHJK-MNPQR-STVWX-YZ012-34567-8"
        val normalized = APChatViewModel.normalizeCrockfordBase32Token(raw41)
        assertEquals(41, normalized.length)

        vm.submitScannedOrManualInvite(raw41)
        advanceUntilIdle()
        assertTrue(core.dispatchedActions.contains("invite_fetch"))
        assertNotNull(vm.state.value.activeInvite)
        assertEquals(64, vm.state.value.activeInvite!!.safetyCode64Hex.length)

        // Tlacitko "Kod nesouhlasi" vola invite_reject
        vm.rejectInviteSafetyCode()
        advanceUntilIdle()
        assertTrue(core.dispatchedActions.contains("invite_reject"))
        assertNull(vm.state.value.activeInvite)

        vm.close()
    }

    @Test
    fun wipeDeviceInvokesCoreWipeAndResetsRegistration() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val core = RecordingCorePort()
        val vm = APChatViewModel(corePort = core, usePreviewData = true, ioDispatcher = dispatcher)
        assertTrue(vm.state.value.isRegistered)

        val hwDeleted = AtomicBoolean(false)
        vm.wipeDevice { hwDeleted.set(true) }
        advanceUntilIdle()

        assertTrue(core.wiped.get())
        assertTrue(hwDeleted.get())
        assertFalse(vm.state.value.isRegistered)
        vm.close()
    }

    @Test
    fun totpBackoffComputesRemainingSeconds() {
        val now = 1_000_000L
        val active = TotpBackoffStatus(failedAttempts = 4, lockoutUntilMs = now + 12_500L)
        assertEquals(13, active.remainingLockoutSec(now))
        val expired = TotpBackoffStatus(failedAttempts = 4, lockoutUntilMs = now - 100L)
        assertEquals(0, expired.remainingLockoutSec(now))
    }
}
