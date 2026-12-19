import APSSHCoreBridge
import APSSHDesignSystem
import APSSHLayouts
import SwiftUI
import Testing

@Suite("APSSH Apple Client Tests")
struct APSSHViewModelTests {

    @Test("Default theme is Deep Graphite Dark (#121316) with Terracotta (#B8643B)")
    @MainActor
    func defaultThemeIsDark() {
        let vm = APSSHAppViewModel()
        #expect(vm.colorScheme == .dark)
        #expect(vm.colorPalette == .terracotta)
        #expect(vm.theme.isDark == true)
        #expect(APSSHTheme.dark.hexPalette.bgCanvas == 0x121316)
        #expect(APSSHTheme.dark.hexPalette.bgSurface == 0x17181C)
        #expect(APSSHTheme.dark.hexPalette.borderSubtle == 0x262830)
        #expect(APSSHTheme.dark.hexPalette.textPrimary == 0xF4F4F5)
        #expect(APSSHTheme.dark.hexPalette.accent == 0xB8643B)
        #expect(APSSHTheme.dark.hexPalette.statusOnline == 0x5BB982)
    }

    @Test("All 4 Light palettes never use pure #FFFFFF and cap surfaces at #EEEEEE, plus surfaceAlpha clamping")
    @MainActor
    func lightThemeHasZeroPureWhite() {
        let vm = APSSHAppViewModel()
        vm.setColorScheme(.light)
        #expect(vm.colorScheme == .light)
        #expect(vm.theme.isDark == false)

        let lightHex = APSSHTheme.light.hexPalette
        #expect(lightHex.bgCanvas == 0xE3E2DE)
        #expect(lightHex.bgSurface == 0xEEEEEE)
        #expect(lightHex.bgSubtle == 0xE8E7E3)
        #expect(lightHex.borderSubtle == 0xCECBC3)
        #expect(lightHex.accent == 0x9E512D)

        for palette in APSSHColorPalette.allCases {
            vm.setColorPalette(palette)
            let palHex = vm.theme.hexPalette
            for value in palHex.allHexValues {
                #expect(value != 0xFFFFFF, "Light palette \(palette.rawValue) must never contain pure #FFFFFF")
                let r = (value >> 16) & 0xFF
                let g = (value >> 8) & 0xFF
                let b = value & 0xFF
                #expect(r <= 0xEE && g <= 0xEE && b <= 0xEE, "Light palette \(palette.rawValue) channel must not exceed 0xEE")
            }
        }

        // surfaceAlpha clamping: Dark 0.72...1.0, Light 0.80...1.0
        #expect(APSSHTheme(palette: .nocturno, isDark: true, surfaceAlpha: 0.4).surfaceAlpha == 0.72)
        #expect(APSSHTheme(palette: .niceday, isDark: false, surfaceAlpha: 0.4).surfaceAlpha == 0.80)
        #expect(APSSHTheme(palette: .slate, isDark: true).hexPalette.accent == 0x5C8A8E)
    }

    @Test("Device selection distinguishes Direct P2P vs Relay and inspects hops")
    @MainActor
    func deviceSelectionAndRouteInspection() async {
        let vm = APSSHAppViewModel()
        await vm.loadInitialState()

        #expect(vm.devices.count == 5)
        #expect(vm.directP2PCount == 3)
        #expect(vm.relayCount == 2)

        vm.selectDevice("prod-eu-west-01")
        #expect(vm.selectedDevice?.routeMode == .directP2P)
        #expect(vm.selectedRoute?.directAvailable == true)
        #expect((vm.selectedRoute?.directHops.count ?? 0) == 2)
        #expect((vm.selectedRoute?.relayHops.count ?? 0) == 3)

        vm.selectDevice("rpi5-home-gw")
        #expect(vm.selectedDevice?.routeMode == .relay)
        #expect(vm.selectedRoute?.directAvailable == false)
        #expect((vm.selectedRoute?.relayHops.count ?? 0) == 3)

        // Enforcing Relay-only policy switches all devices to Relay
        await vm.setDirectPolicy(false)
        #expect(vm.directP2PCount == 0)
        #expect(vm.relayCount == 5)

        // Re-enabling Direct P2P restores direct-capable peers
        await vm.setDirectPolicy(true)
        #expect(vm.directP2PCount == 3)
    }

    @Test("Interactive terminal runCommand and one-shot runExec work as expected")
    @MainActor
    func runCommandAndExec() async {
        let vm = APSSHAppViewModel()
        await vm.loadInitialState()
        vm.selectDevice("prod-eu-west-01")

        let initialCount = vm.terminalLines.count
        await vm.runCommand("status")
        #expect(vm.terminalLines.count == initialCount + 2)
        #expect(vm.terminalLines[initialCount].kind == .input)
        #expect(vm.terminalLines[initialCount].text == "$ status")
        #expect(vm.terminalLines[initialCount + 1].text.contains("prod-eu-west-01"))

        await vm.runExec("df -h /")
        #expect(vm.lastExecResult?.command == "df -h /")
        #expect(vm.lastExecResult?.exitCode == 0)
        #expect(vm.lastExecResult?.stdout.contains("/dev/nvme0n1p2") == true)
    }

    @Test("Revoking authorized device marks it revoked and protects current device")
    @MainActor
    func revokeAuthorizedDevice() async {
        let vm = APSSHAppViewModel()
        await vm.loadInitialState()

        // Current device cannot be revoked
        let revokedCurrent = await vm.revokeDevice("dev-macbook-pro")
        #expect(revokedCurrent == false)
        #expect(vm.authorizedDevices.first(where: { $0.id == "dev-macbook-pro" })?.isRevoked == false)

        // Secondary device can be revoked
        let revokedSecondary = await vm.revokeDevice("dev-workstation-win11")
        #expect(revokedSecondary == true)
        #expect(vm.authorizedDevices.first(where: { $0.id == "dev-workstation-win11" })?.isRevoked == true)
    }

    @Test("APSSHGatewayWizardModel: strict 32B X25519 validation, zero dummy defaults, fail-closed TOTP & SE key")
    @MainActor
    func gatewayWizardSecurityInvariants() {
        let wizard = APSSHGatewayWizardModel(realm: "apssh")

        // No prefilled dummy addresses, device name, service_key or TOTP code
        #expect(wizard.primaryRelayAddress.isEmpty)
        #expect(wizard.deviceName.isEmpty)
        #expect(wizard.primaryServiceKeyX25519.isEmpty)
        #expect(wizard.totpCode.isEmpty)

        let keyA = Data((1...32).map { UInt8($0) })
        let keyB = Data((33...64).map { UInt8($0) })
        let keyAHex = keyA.map { String(format: "%02x", $0) }.joined()
        let keyAB64 = keyA.base64EncodedString()
        let keyBH = "x25519:" + keyB.map { String(format: "%02x", $0) }.joined()
        let zeroHex = String(repeating: "00", count: 32)

        // Rejects invalid host:port (missing port, port 0, port 65536)
        wizard.primaryServiceKeyX25519 = keyAHex
        wizard.primaryRelayAddress = "eu-central.ap.local"
        #expect(!wizard.advanceFromStep1())
        wizard.primaryRelayAddress = "eu-central.ap.local:0"
        #expect(!wizard.advanceFromStep1())
        wizard.primaryRelayAddress = "eu-central.ap.local:65536"
        #expect(!wizard.advanceFromStep1())

        // Rejects missing, short, and all-zero keys
        wizard.primaryRelayAddress = "eu-central.ap.local:443"
        wizard.primaryServiceKeyX25519 = ""
        #expect(!wizard.advanceFromStep1())
        wizard.primaryServiceKeyX25519 = "x25519:8f9c22a14d0e77b319c0aa41" // too short (< 32 bytes)
        #expect(!wizard.advanceFromStep1())
        wizard.primaryServiceKeyX25519 = zeroHex
        #expect(!wizard.advanceFromStep1())

        // Rejects secondary key equal to primary across hex vs Base64 encoding
        wizard.primaryServiceKeyX25519 = keyAHex
        wizard.secondaryRelayAddress = "eu-backup.ap.local:443"
        wizard.secondaryServiceKeyX25519 = keyAB64
        #expect(!wizard.advanceFromStep1())

        // Accepts valid independent 32B secondary key
        wizard.secondaryServiceKeyX25519 = keyBH
        #expect(wizard.advanceFromStep1())
        #expect(wizard.currentStep == 2)

        // Rejects mismatched issuer (apchat != apssh) and wipes sensitive input even on error
        wizard.accountIdentifier = "ops@apssh.local"
        wizard.totpUriOrSeed = "otpauth://totp/APChat:ops@apssh.local?secret=JBSWY3DPEHPK3PXP&issuer=APChat"
        #expect(!wizard.provisionTotpInEnclave { _, _, _ in true })
        #expect(!wizard.totpProvisionedInEnclave)
        #expect(wizard.totpUriOrSeed.isEmpty)

        // Fail-closed TOTP enclave handoff when callback is nil: must NOT pretend success and MUST wipe seed
        let seedUri = "otpauth://totp/APSSH:ops@apssh.local?secret=JBSWY3DPEHPK3PXP&issuer=APSSH"
        wizard.totpUriOrSeed = seedUri
        #expect(!wizard.provisionTotpInEnclave(using: nil))
        #expect(!wizard.totpProvisionedInEnclave)
        #expect(wizard.totpUriOrSeed.isEmpty) // Wiped even on error
        #expect(wizard.stepError != nil)

        // Confirmed handoff succeeds and wipes seed input
        wizard.totpUriOrSeed = seedUri
        var capturedIssuer = ""
        let ok = wizard.provisionTotpInEnclave { issuer, _, _ in
            capturedIssuer = issuer
            return true
        }
        #expect(ok)
        #expect(capturedIssuer == "apssh")
        #expect(wizard.totpProvisionedInEnclave)
        #expect(wizard.totpUriOrSeed.isEmpty)

        // Step 3: Realm-isolated Keychain tag + canonical device_id + fail-closed default Secure Enclave policy
        #expect(APSSHDeviceKeyStore.keychainTag(forRealm: "apssh") == "com.ithaca.apssh.realm.apssh.device.p256")
        wizard.deviceName = "MacBook Pro 16\""
        wizard.currentStep = 3
        let strictOk = wizard.generateDeviceKeyAndFinish()
        if strictOk {
            #expect(wizard.isHardwareBackedKey)
            #expect(wizard.currentStep == 4)
            #expect(wizard.deviceIdSha256.count == 64)
        } else {
            #expect(wizard.currentStep == 3)
            #expect(wizard.stepError != nil)
            #expect(wizard.generateDeviceKeyAndFinish(storagePolicy: .allowSoftwareFallback))
            #expect(wizard.currentStep == 4)
            #expect(wizard.deviceIdSha256.count == 64)
        }
    }

    @Test("APSSH 6-state R1/R2 diagnostics: MITM pin mismatch cannot be dismissed, TOTP lockout countdown works")
    @MainActor
    func apsshSixStateDiagnostics() {
        let vm = APSSHAppViewModel()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        vm.applyDiagnosticState(.mitmPinMismatch(relayAddress: "eu-central.ap.local:443", detail: "pin mismatch"), now: t0)
        #expect(vm.diagnosticState?.canDismissOrIgnore == false)
        #expect(vm.dismissDiagnosticBanner() == false)
        #expect(vm.diagnosticState != nil)

        vm.applyDiagnosticState(.totpLockout(retryAfterSeconds: 30, detail: "backoff"), now: t0)
        #expect(vm.diagnosticLockoutRemainingSeconds(at: t0.addingTimeInterval(12)) == 18)
        #expect(vm.dismissDiagnosticBanner() == true)
        #expect(vm.diagnosticState == nil)

        vm.applyDiagnosticState(.secondaryRelayFailover(primaryRelay: "r1:443", secondaryRelay: "r2:443"), now: t0)
        #expect(vm.diagnosticState?.canDismissOrIgnore == true)
        #expect(vm.dismissDiagnosticBanner() == true)
    }
}
