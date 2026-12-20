import APSSHDesignSystem
import Foundation
import Observation
import SwiftUI

// MARK: - Vrstva 1: MainActor Observable ViewModel
// Drzi stav uzivatelskeho rozhrani APSSH a deleguje vsechny operace do `APSSHCorePort`.

@MainActor
@Observable
public final class APSSHAppViewModel {
    private let core: any APSSHCorePort
    private var eventTask: Task<Void, Never>?

    // Stav z jadra
    public var devices: [APSSHDevice] = []
    public var selectedDeviceId: String?
    public var terminalLines: [TerminalLine] = []
    public var lastExecResult: ExecResult?
    public var routes: [String: RouteInfo] = [:]
    public var gwState: GatewayConnectionState
    public var authorizedDevices: [AuthorizedDevice] = []
    public var pendingDeviceAddRequests: [PendingDeviceAddRequest] = []
    public var directPolicy: DirectP2PPolicy = DirectP2PPolicy()
    public var requiresPasswordPrompt: Bool = false

    // Navigace a vzhled (Tmavy Grafit + Terakota je vychozi rezim)
    public var selectedSection: APSSHSection = .devices
    public var colorScheme: ColorScheme = .dark
    public var colorPalette: APSSHColorPalette = .terracotta
    public var surfaceAlpha: Double = 0.90
    public var wallpaperKind: APSSHWallpaperKind = .outline
    public var isBusy: Bool = false
    public var statusBanner: String?
    public var errorBanner: String?
    public var diagnosticState: APSSHDiagnosticState?
    public private(set) var diagnosticLockoutUntil: Date?

    public init(core: any APSSHCorePort = PreviewAPSSHAdapter()) {
        self.core = core
        if core.isPreviewSimulation {
            self.gwState = GatewayConnectionState(
                address: "relay.example.test:443",
                serverFingerprint: "SHA256:8f9c:22a1:4d0e:77b3:19c0:aa41",
                isConnected: true,
                gatewayStatus: .connectedPrimary,
                tlsVersion: "TLS 1.3",
                cipherSuite: "Noise_NK_25519_ChaChaPoly_SHA256",
                natType: "Port-Restricted Cone",
                stunPassed: true
            )
            self.terminalLines = [
                TerminalLine(
                    kind: .system,
                    text: "apssh preview · Noise handshake OK · cesta: Direct P2P (11 ms)"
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
        } else {
            // Produkcni zivy start: ZADNA falesna demo zarizeni ani falesny vystup terminalu.
            self.gwState = GatewayConnectionState(
                address: "",
                serverFingerprint: "",
                isConnected: false,
                gatewayStatus: .unconfigured,
                tlsVersion: "TLS 1.3",
                cipherSuite: "Noise_NK_25519_ChaChaPoly_SHA256",
                natType: "Nezjištěno",
                stunPassed: false
            )
            self.terminalLines = [
                TerminalLine(
                    kind: .system,
                    text: "APSSH živý klient připraven (realm apssh). Vyberte spárované zařízení pro vzdálený SSH příkaz."
                )
            ]
            self.lastExecResult = nil
        }
    }

    // MARK: - Odvozeny stav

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

    // MARK: - Zivotni cyklus

    public func loadInitialState() async {
        isBusy = true
        defer { isBusy = false }

        async let fetchedDevices = core.fetchDevices()
        async let fetchedRoutes = core.fetchRoutes()
        async let fetchedGw = core.fetchGatewayState()
        async let fetchedAuth = core.fetchAuthorizedDevices()
        async let fetchedPending = core.fetchPendingRequests()
        async let fetchedPolicy = core.fetchDirectPolicy()

        self.devices = await fetchedDevices
        let routeList = await fetchedRoutes
        self.routes = Dictionary(uniqueKeysWithValues: routeList.map { ($0.deviceId, $0) })
        let loadedGw = await fetchedGw
        self.gwState = loadedGw
        self.authorizedDevices = await fetchedAuth
        self.pendingDeviceAddRequests = await fetchedPending
        self.directPolicy = await fetchedPolicy

        syncGatewayDiagnostic(from: loadedGw)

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
            if selectedDeviceId == nil || !updated.contains(where: { $0.id == selectedDeviceId }) {
                selectedDeviceId = updated.first?.id
            }
        case .routeMeasured(let info):
            self.routes[info.deviceId] = info
        case .terminalOutput:
            // Prime odpovedi prikazu jsou pripojovany synchronne v runCommand kvuli zachovani poradi.
            break
        case .gatewayStateChanged(let state):
            self.gwState = state
            syncGatewayDiagnostic(from: state)
        case .authorizedDevicesUpdated(let list):
            self.authorizedDevices = list
        case .pendingRequestsUpdated(let requests):
            self.pendingDeviceAddRequests = requests
        case .diagnosticChanged(let diag):
            applyDiagnosticState(diag)
        case .policyChanged(let policy):
            self.directPolicy = policy
        }
    }

    private func syncGatewayDiagnostic(from state: GatewayConnectionState) {
        if state.gatewayStatus == .pinMismatchMitm {
            applyDiagnosticState(
                .mitmPinMismatch(
                    relayAddress: state.address.isEmpty ? "relay.example.test:443" : state.address,
                    detail: "X25519 service_key nesouhlasí s připnutým pinem"
                )
            )
        } else if state.gatewayStatus == .connectedSecondary {
            applyDiagnosticState(
                .secondaryRelayFailover(
                    primaryRelay: state.address.isEmpty ? "primární" : state.address,
                    secondaryRelay: state.secondaryRelayAddress.isEmpty ? "sekundární" : state.secondaryRelayAddress
                )
            )
        }
    }

    // MARK: - Navigace a vyber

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

    // MARK: - Motiv

    public func setColorScheme(_ scheme: ColorScheme) {
        colorScheme = scheme
    }

    public func setColorPalette(_ palette: APSSHColorPalette) {
        colorPalette = palette
    }

    public func toggleColorScheme() {
        colorScheme = (colorScheme == .dark) ? .light : .dark
    }

    // MARK: - Akce terminalu a vzdaleneho SSH exec (`apssh_device_exec`, `apssh_device_end_access`)

    public func runCommand(_ rawCommand: String, password: String? = nil) async {
        var pwCopy: [UInt8] = password.map { Array($0.utf8) } ?? []
        let hasPassword = !pwCopy.isEmpty
        defer { apsshSecureZeroBytes(&pwCopy) }

        let trimmed = rawCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        if trimmed == "clear" {
            clearTerminal()
            return
        }

        guard let targetId = selectedDevice?.id else {
            terminalLines.append(
                TerminalLine(kind: .error, text: "Není vybráno žádné spárované zařízení pro spuštění příkazu.")
            )
            return
        }

        terminalLines.append(TerminalLine(kind: .input, text: "$ \(trimmed)"))
        let pwString: String? = hasPassword ? String(decoding: pwCopy, as: UTF8.self) : nil
        let output = await core.runShellCommand(trimmed, on: targetId, password: pwString)
        terminalLines.append(contentsOf: output)
    }

    public func clearTerminal() {
        terminalLines = [TerminalLine(kind: .system, text: "Terminál vyčištěn.")]
    }

    public func runExec(_ rawCommand: String, password: String? = nil) async {
        var pwCopy: [UInt8] = password.map { Array($0.utf8) } ?? []
        let hasPassword = !pwCopy.isEmpty
        defer { apsshSecureZeroBytes(&pwCopy) }

        let trimmed = rawCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        guard let targetId = selectedDevice?.id else {
            errorBanner = "Není vybráno žádné spárované zařízení pro apssh exec."
            return
        }

        let pwString: String? = hasPassword ? String(decoding: pwCopy, as: UTF8.self) : nil
        let result = await core.runExec(trimmed, on: targetId, password: pwString)
        lastExecResult = result
        requiresPasswordPrompt = result.requiresPassword

        if result.requiresPassword {
            errorBanner = "Cíl vyžaduje jednorázové zadání hesla účtu OS."
        } else if result.exitCode == 0 {
            errorBanner = nil
            statusBanner = "exec dokončen (exit \(result.exitCode)) · \(result.durationMs) ms"
        } else {
            errorBanner = result.stderr.isEmpty ? "exec skončil s kódem \(result.exitCode)." : result.stderr
        }
    }

    @discardableResult
    public func endRemoteAccess(for deviceId: String? = nil) async -> Bool {
        guard let targetId = deviceId ?? selectedDevice?.id else {
            errorBanner = "Není vybráno žádné zařízení pro ukončení přístupu."
            return false
        }
        do {
            try await core.endRemoteAccess(on: targetId)
            requiresPasswordPrompt = false
            statusBanner = "Vzdálené oprávnění na zařízení bylo ukončeno (příští příkaz vyžádá heslo)."
            return true
        } catch {
            errorBanner = "Ukončení vzdáleného přístupu selhalo: \(error.localizedDescription)"
            return false
        }
    }

    // MARK: - Cesty, Politika a Odvolani zarizeni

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
            devices = await core.fetchDevices()
            statusBanner = "Zařízení bylo okamžitě odvoláno z device_list."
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
        var codeBytes = Array(totpCode.utf8)
        defer { apsshSecureZeroBytes(&codeBytes) }
        gwState = await core.configureGateway(address: address, totpCode: totpCode)
        syncGatewayDiagnostic(from: gwState)
        statusBanner = "Gateway \(gwState.address) nastavena."
    }

    public func runStunNatTest() async {
        gwState = await core.runStunNatTest()
        statusBanner = "Kontrola cesty dokončena ✓"
    }

    // MARK: - Relay Piny, R1 Registrace, R2 Parovani a R2 Schvalovani

    @discardableResult
    public func configureRelayPinsAndConnect(
        primaryRelay: String,
        primaryKey: Data,
        secondaryRelay: String? = nil,
        secondaryKey: Data? = nil
    ) async -> Bool {
        do {
            _ = await core.disconnectGateway()
            clearStickyMitmDiagnosticForPinReset()
            _ = try await core.setPrimaryRelayPin(relayAddress: primaryRelay, serviceKeyPin: primaryKey)
            if let secondaryRelay, !secondaryRelay.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                _ = try await core.setSecondaryRelay(relayAddress: secondaryRelay, serviceKeyPin: secondaryKey)
            } else {
                _ = try await core.setSecondaryRelay(relayAddress: nil, serviceKeyPin: nil)
            }
            gwState = try await core.connectGateway()
            syncGatewayDiagnostic(from: gwState)
            errorBanner = nil
            statusBanner = "Připojování k \(primaryRelay) s ověřeným X25519 pinem zahájeno."
            return true
        } catch {
            gwState = await core.fetchGatewayState()
            syncGatewayDiagnostic(from: gwState)
            errorBanner = "Spojení s relay selhalo: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func forgetRelayServicePin() async -> Bool {
        do {
            _ = await core.disconnectGateway()
            clearStickyMitmDiagnosticForPinReset()
            gwState = try await core.forgetServiceKeyPin()
            statusBanner = "Připnutý X25519 klíč relay byl vymazán."
            return true
        } catch {
            errorBanner = "Vymazání pinu selhalo: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func startAccountRegistration(email: String) async -> Bool {
        do {
            gwState = try await core.registerAccount(email: email)
            errorBanner = nil
            statusBanner = "Registrace účtu (R1) zahájena — potvrďte e-mail a zadejte TOTP kód."
            return true
        } catch {
            errorBanner = "Zahájení registrace selhalo: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func completeAccountRegistration(totpCode: String) async -> Bool {
        var bytes = Array(totpCode.utf8)
        defer { apsshSecureZeroBytes(&bytes) }
        do {
            gwState = try await core.completeRegistration(totpCode: totpCode)
            devices = await core.fetchDevices()
            authorizedDevices = await core.fetchAuthorizedDevices()
            errorBanner = nil
            statusBanner = "Registrace účtu (R1) potvrzena."
            return true
        } catch {
            errorBanner = "Potvrzení registrace TOTP kódem selhalo: \(error.localizedDescription)"
            return false
        }
    }

    public func cancelAccountRegistration() async {
        if let updated = try? await core.cancelRegistration() {
            gwState = updated
            statusBanner = "Rozpracovaná registrace byla zrušena."
        }
    }

    @discardableResult
    public func startDeviceAddPairing(email: String) async -> Bool {
        do {
            gwState = try await core.requestDeviceAdd(email: email)
            errorBanner = nil
            statusBanner = "Žádost o přidání zařízení (R2) odeslána — zadejte TOTP kód účtu."
            return true
        } catch {
            errorBanner = "Žádost o přidání zařízení selhala: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func confirmDeviceAddTotp(totpCode: String) async -> Bool {
        var bytes = Array(totpCode.utf8)
        defer { apsshSecureZeroBytes(&bytes) }
        do {
            gwState = try await core.confirmDeviceAdd(totpCode: totpCode)
            errorBanner = nil
            statusBanner = "TOTP přijato — porovnejte 64-hex párovací kód se schvalujícím zařízením."
            return true
        } catch {
            errorBanner = "Ověření TOTP při přidání zařízení selhalo: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func confirmDeviceAddPairingCode() async -> Bool {
        do {
            gwState = try await core.confirmPairingCode()
            errorBanner = nil
            statusBanner = "Párovací kód potvrzen — čeká se na schválení na existujícím zařízení."
            return true
        } catch {
            errorBanner = "Potvrzení párovacího kódu selhalo: \(error.localizedDescription)"
            return false
        }
    }

    public func discardDeviceAddPairing() async {
        if let updated = try? await core.discardDeviceAdd() {
            gwState = updated
            statusBanner = "Párování nového zařízení bylo zrušeno."
        }
    }

    @discardableResult
    public func approveDeviceAdd(_ pairingIdHex: String) async -> Bool {
        do {
            let ok = try await core.approveDeviceAdd(pairingIdHex: pairingIdHex)
            pendingDeviceAddRequests = await core.fetchPendingRequests()
            authorizedDevices = await core.fetchAuthorizedDevices()
            devices = await core.fetchDevices()
            if ok {
                errorBanner = nil
                statusBanner = "Nové zařízení bylo schváleno a přidáno do device_list."
            }
            return ok
        } catch {
            errorBanner = "Schválení zařízení selhalo: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func rejectDeviceAdd(_ pairingIdHex: String) async -> Bool {
        do {
            let ok = try await core.rejectDeviceAdd(pairingIdHex: pairingIdHex)
            pendingDeviceAddRequests = await core.fetchPendingRequests()
            if ok {
                errorBanner = nil
                statusBanner = "Žádost o přidání zařízení byla zamítnuta."
            }
            return ok
        } catch {
            errorBanner = "Zamítnutí žádosti selhalo: \(error.localizedDescription)"
            return false
        }
    }

    // MARK: - 6stavova R1/R2 Diagnostika a Sticky MITM ochrana

    public func applyDiagnosticState(_ state: APSSHDiagnosticState?, now: Date = Date()) {
        // Sticky MITM stav nelze prepsat nil ani mene zavaznou diagnostikou bez explicitniho resetu pinu!
        if case .mitmPinMismatch = diagnosticState {
            if case .mitmPinMismatch = state {
                diagnosticState = state
            }
            return
        }

        diagnosticState = state
        if case .mitmPinMismatch = state {
            gwState.gatewayStatus = .pinMismatchMitm
            gwState.isConnected = false
            diagnosticLockoutUntil = nil
        } else if case .totpLockout(let seconds, _) = state {
            diagnosticLockoutUntil = now.addingTimeInterval(TimeInterval(max(1, seconds)))
        } else {
            diagnosticLockoutUntil = nil
        }
    }

    public func clearStickyMitmDiagnosticForPinReset() {
        if case .mitmPinMismatch = diagnosticState {
            diagnosticState = nil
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
