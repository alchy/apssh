package com.autumnpartials.apssh

import androidx.compose.ui.graphics.Color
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

@OptIn(ExperimentalCoroutinesApi::class)
class ApsshClientTest {

    @Test
    fun allLightPalettesRespectEEEEEEHardCeilingAndContainZeroPureWhite() {
        val darkDefault = ApsshThemeSpec.tokens(ApsshPalette.Terracotta, darkMode = true)
        assertEquals(Color(0xFF121316), darkDefault.bgCanvas)
        assertEquals(Color(0xFFB8643B), darkDefault.accent)

        ApsshPalette.entries.forEach { palette ->
            val light = ApsshThemeSpec.tokens(palette, darkMode = false)
            assertFalse(light.isDark)
            light.allColors().forEach { color ->
                assertFalse(
                    "Paleta ${palette.id} obsahuje cistou bilou #FFFFFF!",
                    ApsshThemeSpec.isPureWhite(color)
                )
                assertFalse(
                    "Paleta ${palette.id} prekracuje strop #EEEEEE: $color",
                    ApsshThemeSpec.exceedsLightCeiling(color)
                )
            }
        }
    }

    @Test
    fun pinMismatchMitmRaisesNonDismissibleBannerAndBlocksConnection() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val fallback = FallbackApsshCoreAdapter()
        // Simulace serveru, ktery se prokaze odlisnym X25519 service_key
        fallback.simulateServerServiceKeyForTests("2".repeat(64))

        val controller = ApsshController(
            corePort = fallback,
            profileDirPath = "/tmp/apssh_test_mitm",
            ioDispatcher = dispatcher
        )
        controller.initializeProfile()
        advanceUntilIdle()

        controller.configureAndConnect(
            deviceName = "Pixel 9 (apssh)",
            primaryRelay = "relay.example.test:443",
            primaryPinHex = "1".repeat(64),
            secondaryRelay = "relay2.example.test:443",
            secondaryPinHex = "3".repeat(64)
        )
        advanceUntilIdle()

        assertFalse(controller.state.value.isConnected)
        assertNotNull(controller.state.value.pinMismatchMitmMessage)
        assertTrue(controller.state.value.pinMismatchMitmMessage!!.contains("pin_mismatch_mitm"))
        controller.close()
    }

    @Test
    fun r1RegistrationApproveForeignDeviceRevokeAndRemoteExecWipesPassword() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val fallback = FallbackApsshCoreAdapter()
        val controller = ApsshController(
            corePort = fallback,
            profileDirPath = "/tmp/apssh_test_flow",
            ioDispatcher = dispatcher
        )
        controller.initializeProfile()
        advanceUntilIdle()
        assertTrue(controller.state.value.devices.isEmpty())

        // 1. Pripojeni k relay s pripnutym 64hex X25519 pinem
        controller.configureAndConnect(
            deviceName = "Pixel 9 (apssh)",
            primaryRelay = "relay.example.test:443",
            primaryPinHex = "a".repeat(64),
            secondaryRelay = "",
            secondaryPinHex = ""
        )
        advanceUntilIdle()
        assertTrue(controller.state.value.isConnected)
        assertNull(controller.state.value.pinMismatchMitmMessage)

        // 2. R1 registrace uctu
        controller.startRegistration("ops@example.test")
        advanceUntilIdle()
        val totpBytes = "123456".toByteArray(Charsets.UTF_8)
        controller.completeRegistration(totpBytes)
        assertTrue(totpBytes.all { it == 0.toByte() })
        advanceUntilIdle()
        assertEquals("registered", controller.state.value.registrationState)

        // 3. Schvaleni ciziho pocitace (R2 approver)
        val workstationId = "bb".repeat(32)
        val pairingId = "cc".repeat(16)
        fallback.enqueuePendingApprovalForTests(
            ApsshPendingApproval(
                pairingIdHex = pairingId,
                deviceName = "PC-pracovna",
                deviceClass = "computer",
                newDeviceIdHex = workstationId,
                clientAddress = "198.51.100.10:54120",
                pairingCodeHex = "dd".repeat(32),
                pairingCodeDisplay = ""
            )
        )
        controller.refreshNow()
        advanceUntilIdle()
        assertEquals(1, controller.state.value.pendingApprovals.size)

        controller.approvePendingDevice(pairingId)
        advanceUntilIdle()
        assertTrue(controller.state.value.pendingApprovals.isEmpty())
        assertEquals(2, controller.state.value.devices.size)
        assertEquals(1, controller.state.value.routes.size)

        // 4. Vzdaleny SSH prikaz (apssh_device_exec) s okamzitym nulovanim hesla
        val pwChars = "TajneHesloOS123!".toCharArray()
        val pwBytes = encodeAndWipePasswordChars(pwChars)
        assertTrue(pwChars.all { it == '\u0000' })

        controller.runRemoteCommand(workstationId, "uname -a", pwBytes)
        assertTrue(pwBytes.all { it == 0.toByte() })
        advanceUntilIdle()

        val execRes = controller.state.value.lastExecOutcome
        assertNotNull(execRes)
        assertTrue(execRes!!.ok)
        assertEquals(0, execRes.exitStatus)

        // 5. Okamzite odvolani zarizeni (ap_device_revoke)
        controller.revokeDevice(workstationId)
        advanceUntilIdle()
        assertEquals(1, controller.state.value.devices.size)

        controller.close()
    }
}
