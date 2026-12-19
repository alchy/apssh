import APSSHDesignSystem
import Foundation
import Observation
import SwiftUI

// MARK: - Layer 1: MainActor Observable ViewModel
// Holds UI state for APSSH and delegates all core operations to `APSSHCorePort`.

@MainActor
@Observable
public final class APSSHAppViewModel {
    private let core: any APSSHCorePort
    private var eventTask: Task<Void, Never>?

    // Core-backed state
    public var devices: [APSSHDevice] = []
    public var selectedDeviceId: String?
    public var terminalLines: [TerminalLine] = []
    public var lastExecResult: ExecResult?
    public var routes: [String: RouteInfo] = [:]
    public var gwState: GatewayConnectionState
    public var authorizedDevices: [AuthorizedDevice] = []
    public var directPolicy: DirectP2PPolicy = DirectP2PPolicy()

    // Navigation & Appearance (Dark + Terracotta is the primary default!)
    public var selectedSection: APSSHSection = .devices
    public var colorScheme: ColorScheme = .dark
    public var colorPalette: APSSHColorPalette = .terracotta
    public var surfaceAlpha: Double = 0.90
    public var wallpaperKind: APSSHWallpaperKind = .outline
    public var isBusy: Bool = false
    public var statusBanner: String?
    public var diagnosticState: APSSHDiagnosticState?
    public private(set) var diagnosticLockoutUntil: Date?

    public init(core: any APSSHCorePort = PreviewAPSSHAdapter()) {
        self.core = core
        self.gwState = GatewayConnectionState(
            address: "eu-central.ap.local:443",
            serverFingerprint: "SHA256:8f9c:22a1:4d0e:77b3:19c0:aa41",
            isConnected: true,
            tlsVersion: "TLS 1.3",
            cipherSuite: "Noise_IK_25519_ChaChaPoly_BLAKE2s",
            natType: "Port-Restricted Cone",
            stunPassed: true
        )
        self.terminalLines = [
            TerminalLine(
                kind: .system,
                text: "apssh v2.1 · Noise IK handshake OK · cesta: Direct P2P (11 ms)"
            ),
            TerminalLine(
                kind: .system,
                text: "Připojeno k prod-eu-west-01 (fp e4:8a:19:c2:0f). Zadej \"help\" pro dostupné příkazy."
            )
        ]
        self.lastExecResult = ExecResult(
            deviceId: "prod-eu-west-01",
            command: "systemctl is-active ap-relay",
            exitCode: 0,
            stdout: "active\n# Uptime: 42d 11h · active sockets: 18 · memory: 34.2 MiB",
            durationMs: 16
        )
    }

    // MARK: - Derived State

    public var theme: APSSHTheme {
        APSSHTheme.forScheme(colorScheme, palette: colorPalette, surfaceAlpha: surfaceAlpha)
    }

    public var selectedDevice: APSSHDevice? {
        if let id = selectedDeviceId, let found = devices.first(where: { $0.id == id }) {
            return found
        }
        return devices.first
    }

    public var selectedRoute: RouteInfo? {
        guard let device = selectedDevice else { return nil }
        return routes[device.id]
    }

    public var directP2PCount: Int {
        devices.filter { $0.routeMode == .directP2P }.count
    }

    public var relayCount: Int {
        devices.filter { $0.routeMode == .relay }.count
    }

    public var medianRttMs: Int {
        let sorted = devices.map(\.rttMs).sorted()
        guard !sorted.isEmpty else { return 0 }
        return sorted[sorted.count / 2]
    }

    // MARK: - Lifecycle

    public func loadInitialState() async {
        isBusy = true
        defer { isBusy = false }

        async let fetchedDevices = core.fetchDevices()
        async let fetchedRoutes = core.fetchRoutes()
        async let fetchedGw = core.fetchGatewayState()
        async let fetchedAuth = core.fetchAuthorizedDevices()
        async let fetchedPolicy = core.fetchDirectPolicy()

        self.devices = await fetchedDevices
        let routeList = await fetchedRoutes
        self.routes = Dictionary(uniqueKeysWithValues: routeList.map { ($0.deviceId, $0) })
        self.gwState = await fetchedGw
        self.authorizedDevices = await fetchedAuth
        self.directPolicy = await fetchedPolicy

        if selectedDeviceId == nil {
            selectedDeviceId = devices.first?.id
        }

        startEventStreamIfNeeded()
    }

    private func startEventStreamIfNeeded() {
        guard eventTask == nil else { return }
        let port = core
        eventTask = Task { [weak self] in
            let stream = await port.events()
            for await event in stream {
                guard let self else { break }
                self.apply(event)
            }
        }
    }

    private func apply(_ event: APSSHCoreEvent) {
        switch event {
        case .devicesUpdated(let updated):
            self.devices = updated
        case .routeMeasured(let info):
            self.routes[info.deviceId] = info
        case .terminalOutput:
            // Direct command responses are appended synchronously in runCommand to preserve order.
            break
        case .gatewayStateChanged(let state):
            self.gwState = state
        case .authorizedDevicesUpdated(let list):
            self.authorizedDevices = list
        case .policyChanged(let policy):
            self.directPolicy = policy
        }
    }

    // MARK: - Navigation & Selection

    public func selectDevice(_ deviceId: String) {
        selectedDeviceId = deviceId
    }

    public func openTerminal(for deviceId: String) {
        selectedDeviceId = deviceId
        if let dev = devices.first(where: { $0.id == deviceId }) {
            let modeLabel = "\(dev.routeMode.label) · \(dev.rttMs) ms"
            terminalLines.append(
                TerminalLine(kind: .system, text: "--- Přepnuto na \(dev.name) (\(modeLabel)) ---")
            )
        }
        selectedSection = .terminal
    }

    public func openRouteMap(for deviceId: String) {
        selectedDeviceId = deviceId
        selectedSection = .routeMap
    }

    // MARK: - Theme

    public func setColorScheme(_ scheme: ColorScheme) {
        colorScheme = scheme
    }

    public func setColorPalette(_ palette: APSSHColorPalette) {
        colorPalette = palette
    }

    public func toggleColorScheme() {
        colorScheme = (colorScheme == .dark) ? .light : .dark
    }

    // MARK: - Actions

    public func runCommand(_ rawCommand: String) async {
        let trimmed = rawCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        if trimmed == "clear" {
            clearTerminal()
            return
        }

        let targetId = selectedDevice?.id ?? "prod-eu-west-01"
        terminalLines.append(TerminalLine(kind: .input, text: "$ \(trimmed)"))
        let output = await core.runShellCommand(trimmed, on: targetId)
        terminalLines.append(contentsOf: output)
    }

    public func clearTerminal() {
        terminalLines = [TerminalLine(kind: .system, text: "Terminál vyčištěn.")]
    }

    public func runExec(_ rawCommand: String) async {
        let trimmed = rawCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let targetId = selectedDevice?.id ?? "prod-eu-west-01"
        let result = await core.runExec(trimmed, on: targetId)
        lastExecResult = result
        statusBanner = "exec dokončen (exit \(result.exitCode)) · \(result.durationMs) ms"
    }

    public func measureRoute(for deviceId: String) async {
        selectedDeviceId = deviceId
        if let measured = await core.measureRoute(for: deviceId) {
            routes[deviceId] = measured
            devices = await core.fetchDevices()
            let rtt = measured.activeMode == .directP2P
                ? (measured.directRttMs ?? measured.relayRttMs)
                : measured.relayRttMs
            statusBanner = "\(deviceId): změřena cesta \(measured.activeMode.label) (\(rtt) ms)"
        }
    }

    public func toggleRouteMode(for deviceId: String) async {
        selectedDeviceId = deviceId
        if let updated = await core.toggleRouteMode(for: deviceId) {
            routes[deviceId] = updated
            devices = await core.fetchDevices()
            let rtt = updated.activeMode == .directP2P
                ? (updated.directRttMs ?? updated.relayRttMs)
                : updated.relayRttMs
            statusBanner = "\(deviceId): přepnuto na \(updated.activeMode.label) (\(rtt) ms)"
        }
    }

    @discardableResult
    public func revokeDevice(_ authorizedDeviceId: String) async -> Bool {
        let ok = await core.revokeDevice(authorizedDeviceId)
        if ok {
            authorizedDevices = await core.fetchAuthorizedDevices()
            statusBanner = "Zařízení bylo odvoláno z device_list."
        }
        return ok
    }

    public func setDirectPolicy(_ allowDirect: Bool) async {
        var next = directPolicy
        next.allowDirectP2P = allowDirect
        directPolicy = await core.setDirectPolicy(next)
        devices = await core.fetchDevices()
        let updatedRoutes = await core.fetchRoutes()
        routes = Dictionary(uniqueKeysWithValues: updatedRoutes.map { ($0.deviceId, $0) })
        statusBanner = allowDirect ? "Direct P2P povoleno." : "Vynucen režim Relay-only."
    }

    public func configureGateway(address: String, totpCode: String) async {
        gwState = await core.configureGateway(address: address, totpCode: totpCode)
        statusBanner = "Gateway \(gwState.address) ověřena."
    }

    public func runStunNatTest() async {
        gwState = await core.runStunNatTest()
        statusBanner = "STUN/NAT test úspěšný ✓"
    }

    // MARK: - 6-State R1/R2 Diagnostics

    public func applyDiagnosticState(_ state: APSSHDiagnosticState?, now: Date = Date()) {
        diagnosticState = state
        if case .totpLockout(let seconds, _) = state {
            diagnosticLockoutUntil = now.addingTimeInterval(TimeInterval(max(1, seconds)))
        } else {
            diagnosticLockoutUntil = nil
        }
    }

    @discardableResult
    public func dismissDiagnosticBanner() -> Bool {
        guard let current = diagnosticState, current.canDismissOrIgnore else {
            return false
        }
        diagnosticState = nil
        diagnosticLockoutUntil = nil
        return true
    }

    public func diagnosticLockoutRemainingSeconds(at date: Date = Date()) -> Int {
        guard let until = diagnosticLockoutUntil else {
            if case .totpLockout(let seconds, _) = diagnosticState {
                return max(0, seconds)
            }
            return 0
        }
        return max(0, Int(ceil(until.timeIntervalSince(date))))
    }
}
