package com.autumnpartials.apchat

import com.autumnpartials.apchat.bridge.APChatCorePort
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.APContact
import com.autumnpartials.apchat.bridge.APStructuredError
import com.autumnpartials.apchat.bridge.TotpBackoffStatus
import com.autumnpartials.apchat.bridge.TotpEnclaveStatusSnapshot
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.ConcurrentHashMap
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
        val dispatchedPayloads = ConcurrentHashMap<String, String>()
        val snapshots = ConcurrentHashMap<String, String>()
        var nextEventsJson: String = "[]"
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
            return nextEventsJson.toByteArray(Charsets.UTF_8)
        }
        override fun snapshot(kind: String, paramsJsonUtf8: ByteArray?): ByteArray? =
            snapshots[kind]?.toByteArray(Charsets.UTF_8)

        override fun dispatchIntent(action: String, paramsJsonUtf8: ByteArray): ByteArray? {
            dispatchedActions.add(action)
            dispatchedPayloads[action] = String(paramsJsonUtf8, Charsets.UTF_8)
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
    fun structuredErrorsAndEventsMapToAllSixDiagnosticStatesIncludingPinMismatchMitm() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val core = RecordingCorePort()
        val vm = APChatViewModel(corePort = core, ioDispatcher = dispatcher)

        // 1. Network / DNS
        vm.applyStructuredError(APStructuredError("dns_fail", "network", "NXDOMAIN", 0))
        assertTrue(vm.state.value.diagnostics.isOffline)

        // 2. Nezaviratelny MITM X25519 pin_mismatch_mitm
        vm.applyStructuredError(APStructuredError("pin_mismatch_mitm", "mitm", "relay.example.test:443", 0))
        assertTrue(vm.state.value.diagnostics.isPinMismatchMitmActive)
        assertNotNull(vm.state.value.diagnostics.mitmMismatchMessage)

        // 3. TOTP lockout
        vm.applyStructuredError(APStructuredError("locked", "totp_lockout", "", 45))
        assertTrue(vm.state.value.diagnostics.totpLockoutUntilMs > System.currentTimeMillis())

        // 4. Secondary failover event z drainEvents
        core.nextEventsJson = """[{"event":"relay_failover","active":true,"relay":"relay2.example.test:443"}]"""
        vm.onCoreWake()
        advanceUntilIdle()
        assertTrue(vm.state.value.diagnostics.secondaryFailoverActive)
        assertEquals("relay2.example.test:443", vm.state.value.diagnostics.secondaryFailoverHost)

        // 5. Keystore failure
        vm.applyStructuredError(APStructuredError("no_tee", "keystore", "No StrongBox/TEE", 0))
        assertEquals("No StrongBox/TEE", vm.state.value.diagnostics.keystoreFailureReason)

        // 6. Storage / DB corrupt
        vm.applyStructuredError(APStructuredError("disk_full", "storage", "ENOSPC", 0))
        assertEquals("ENOSPC", vm.state.value.diagnostics.storageErrorReason)

        vm.close()
    }

    @Test
    fun snapshotsAndIntentsMatchCanonicalApchatCV2JsonKeys() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val core = RecordingCorePort()
        val selfDevId = "11".repeat(32)
        val selfUserFp = "22".repeat(32)
        val selfConvId = "33".repeat(16)
        val peerUserFp = "44".repeat(32)
        val convId = "55".repeat(16)
        val reminderId = "66".repeat(16)

        core.snapshots["self"] = """{"device_id":"$selfDevId","user_fp":"$selfUserFp","self_conversation_id":"$selfConvId","store_open":true,"presence":{"state":"online","note":""}}"""
        core.snapshots["contacts"] = """[{"user_fp":"$peerUserFp","display_name":"Alice","key_verified":true,"visibility":"visible","blocked":false,"custom_attrs":{"Team":"Sec"}}]"""
        core.snapshots["conversations"] = """[{"conversation_id":"$convId","kind":"direct","title":"Alice","unread_count":2,"muted_until_ms":0,"peer_user_fp":"$peerUserFp"}]"""
        core.snapshots["reminders"] = """{"reminders":[{"reminder_id":"$reminderId","fire_at_ms":1900000000000,"text":"Audit","state":"accepted","repeat_weekdays_mask":0}],"next_active_reminder":null}"""

        val vm = APChatViewModel(corePort = core, ioDispatcher = dispatcher)
        vm.initializeCore("/tmp/apchat_test_v2", "b".repeat(64).toByteArray(Charsets.UTF_8))
        advanceUntilIdle()

        assertEquals(selfDevId, vm.state.value.selfDeviceIdHex)
        assertEquals(selfUserFp, vm.state.value.selfUserFpHex)
        assertEquals(1, vm.state.value.contacts.size)
        assertEquals(peerUserFp, vm.state.value.contacts.first().userFpHex)
        assertEquals(1, vm.state.value.conversations.size)
        assertEquals(convId, vm.state.value.conversations.first().id)
        assertEquals(1, vm.state.value.alarms.size)
        assertEquals(reminderId, vm.state.value.alarms.first().id)

        // Overeni JSON kontraktu intentu vuci apchat_c_v2.cpp
        vm.toggleInvisible()
        advanceUntilIdle()
        val presJson = JSONObject(core.dispatchedPayloads["set_presence"]!!)
        assertEquals("invisible", presJson.getString("state"))

        vm.setConversationMute(convId, "8 h")
        advanceUntilIdle()
        val muteJson = JSONObject(core.dispatchedPayloads["set_conversation_muted"]!!)
        assertEquals(convId, muteJson.getString("conversation_id"))
        assertTrue(muteJson.getLong("muted_until_ms") > 0L)

        vm.upsertContact(APContact(id = peerUserFp, displayName = "Alice Cooper", visibleToContact = false))
        advanceUntilIdle()
        val contactJson = JSONObject(core.dispatchedPayloads["upsert_contact"]!!)
        assertEquals(peerUserFp, contactJson.getString("user_fp"))
        assertEquals("hidden", contactJson.getString("visibility"))

        vm.close()
    }

    @Test
    fun personalInviteFlowSupportsCrockfordBase32AndCanonicalCodeAndHandleHex() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val core = RecordingCorePort()
        val vm = APChatViewModel(corePort = core, ioDispatcher = dispatcher)

        val raw41 = "apchat://invite/v2/01234-56789-ABCDE-FGHJK-MNPQR-STVWX-YZ012-34567-8"
        val normalized = APChatViewModel.normalizeCrockfordBase32Token(raw41)
        assertEquals(41, normalized.length)

        vm.submitScannedOrManualInvite(raw41)
        advanceUntilIdle()
        assertTrue(core.dispatchedActions.contains("invite_fetch"))
        val fetchPayload = JSONObject(core.dispatchedPayloads["invite_fetch"]!!)
        assertEquals(normalized, fetchPayload.getString("code"))
        assertNotNull(vm.state.value.activeInvite)
        assertEquals(64, vm.state.value.activeInvite!!.safetyCode64Hex.length)

        vm.rejectInviteSafetyCode()
        advanceUntilIdle()
        assertTrue(core.dispatchedActions.contains("invite_reject"))
        val rejectPayload = JSONObject(core.dispatchedPayloads["invite_reject"]!!)
        assertEquals(16, rejectPayload.getString("handle_hex").length)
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
    fun totpBackoffAndSecretFreeStatusSnapshotParseCorrectly() {
        val now = 1_000_000L
        val active = TotpBackoffStatus(failedAttempts = 4, lockoutUntilMs = now + 12_500L)
        assertEquals(13, active.remainingLockoutSec(now))
        val expired = TotpBackoffStatus(failedAttempts = 4, lockoutUntilMs = now - 100L)
        assertEquals(0, expired.remainingLockoutSec(now))

        val status = TotpEnclaveStatusSnapshot.parseJson(
            """{"api_version":20000,"vault_open":true,"vault_exists":true,"unlocked":false,"failed_attempts":2,"lockout_until_ms":${now + 5000}}"""
        )
        assertEquals(20000, status.apiVersion)
        assertTrue(status.vaultOpen)
        assertTrue(status.vaultExists)
        assertFalse(status.unlocked)
        assertEquals(5, status.remainingLockoutSec(now))
    }
}
