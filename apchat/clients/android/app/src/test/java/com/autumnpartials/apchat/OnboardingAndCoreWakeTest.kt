package com.autumnpartials.apchat

import com.autumnpartials.apchat.bridge.APChatCorePort
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.APMainTab
import com.autumnpartials.apchat.bridge.APRegisteredDevice
import com.autumnpartials.apchat.bridge.APRelayEndpoint
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class OnboardingAndCoreWakeTest {

    private class FakeCorePort : APChatCorePort {
        val drainCalls = AtomicInteger(0)
        val lastMaxEvents = AtomicInteger(-1)
        val networkChanges = AtomicInteger(0)

        override fun apiVersion(): Int = 2
        override fun open(configJsonUtf8: ByteArray): Boolean = true
        override fun start(): Int = 0
        override fun setWakeCallback(callback: Runnable?): Int = 0
        override fun drainEvents(): ByteArray? {
            drainCalls.incrementAndGet()
            return "[]".toByteArray()
        }
        override fun drainEvents(maxEvents: Int): ByteArray? {
            lastMaxEvents.set(maxEvents)
            return drainEvents()
        }
        override fun snapshot(kind: String, paramsJsonUtf8: ByteArray?): ByteArray? = null
        override fun dispatchIntent(action: String, paramsJsonUtf8: ByteArray): ByteArray? = null
        override fun onForeground(): Int = 0
        override fun onBackground(): Int = 0
        override fun onNetworkChanged(): Int {
            networkChanges.incrementAndGet()
            return 0
        }
        override fun onPushWake(budgetMs: Int): Int = 0
        override fun blobImportFd(
            fd: Int,
            convIdHex: String,
            mimeHint: String,
            filename: String,
            caption: String
        ): ByteArray? = null
        override fun close(): Int = 0
        override fun free() {}
        override fun lastError(): String = ""
    }

    @Test
    fun productionStartDefaultsToUnregisteredWithNoDemoData() {
        val vm = APChatViewModel()
        val s = vm.state.value
        assertFalse(s.isRegistered)
        assertTrue(s.contacts.isEmpty())
        assertTrue(s.conversations.isEmpty())
        assertTrue(s.messages.isEmpty())
        assertTrue(s.devices.isEmpty())
        vm.close()
    }

    @Test
    fun previewFlagEnablesRegisteredDemoData() {
        val vm = APChatViewModel(usePreviewData = true)
        val s = vm.state.value
        assertTrue(s.isRegistered)
        assertTrue(s.contacts.isNotEmpty())
        assertTrue(s.conversations.isNotEmpty())
        vm.close()
    }

    @Test
    fun completingDeviceRegistrationUnlocksChats() {
        val vm = APChatViewModel()
        vm.selectTab(APMainTab.Settings)
        assertFalse(vm.state.value.isRegistered)

        val device = APRegisteredDevice(
            deviceIdHex = "a".repeat(64),
            name = "Pixel 9",
            platform = "Android StrongBox (ECDSA P-256)",
            isCurrentDevice = true,
            lastActiveLabel = "aktivní právě teď"
        )
        val primary = APRelayEndpoint(
            roleLabel = "Primární",
            hostPort = "relay1.example.invalid:443",
            pinnedServiceKeyX25519Hex = "1".repeat(64)
        )
        vm.registerDevice(device, primary, null)

        val updated = vm.state.value
        assertTrue(updated.isRegistered)
        assertEquals(APMainTab.Chats, updated.activeTab)
        assertEquals(1, updated.devices.size)
        assertEquals("relay1.example.invalid:443", updated.primaryRelay.hostPort)
        vm.close()
    }

    @Test
    fun coreWakeCoalescesAndDrainsEventsWithBatch64() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val fakeCore = FakeCorePort()
        val vm = APChatViewModel(corePort = fakeCore, ioDispatcher = dispatcher)

        // Multiple wakes before dispatcher runs coalesce into a single drainEvents(64) call
        vm.onCoreWake()
        vm.onCoreWake()
        vm.onCoreWake()

        advanceUntilIdle()
        assertEquals(1, fakeCore.drainCalls.get())
        assertEquals(64, fakeCore.lastMaxEvents.get())

        // Subsequent wake after drain completes triggers another drain
        vm.onCoreWake()
        advanceUntilIdle()
        assertEquals(2, fakeCore.drainCalls.get())

        vm.onNetworkChanged()
        assertEquals(1, fakeCore.networkChanges.get())

        vm.close()
    }
}
