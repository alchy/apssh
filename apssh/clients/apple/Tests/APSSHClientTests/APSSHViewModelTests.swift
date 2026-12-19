import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI
import Testing

@Suite("APSSH Apple Client Tests")
struct APSSHViewModelTests {

    @Test("Default theme is Deep Graphite Dark (#121316)")
    @MainActor
    func defaultThemeIsDark() {
        let vm = APSSHAppViewModel()
        #expect(vm.colorScheme == .dark)
        #expect(vm.theme.isDark == true)
        #expect(APSSHTheme.dark.hexPalette.bgCanvas == 0x121316)
        #expect(APSSHTheme.dark.hexPalette.bgSurface == 0x1B1D22)
        #expect(APSSHTheme.dark.hexPalette.borderSubtle == 0x2A2D34)
        #expect(APSSHTheme.dark.hexPalette.textPrimary == 0xF4F4F5)
        #expect(APSSHTheme.dark.hexPalette.accent == 0xEA580C)
        #expect(APSSHTheme.dark.hexPalette.statusOnline == 0x22C55E)
    }

    @Test("Light theme never uses pure #FFFFFF and caps surfaces at #EEEEEE")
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

        for value in lightHex.allHexValues {
            #expect(value != 0xFFFFFF, "Light palette must never contain pure #FFFFFF")
            let r = (value >> 16) & 0xFF
            let g = (value >> 8) & 0xFF
            let b = value & 0xFF
            #expect(r <= 0xEE && g <= 0xEE && b <= 0xEE, "Light palette channel must not exceed 0xEE")
        }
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
}
