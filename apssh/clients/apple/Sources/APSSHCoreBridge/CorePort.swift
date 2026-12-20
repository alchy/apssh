import Foundation

// MARK: - Vrstva 1: Kontrakt jadra a domenove modely
// Cista hranice Swiftu napojena na C ABI sdilene knihovny libapssh.dylib (`ap_c.h` + `apssh_access_c.h`).

public enum APSSHSection: String, CaseIterable, Identifiable, Sendable {
    case devices
    case terminal
    case routeMap
    case gatewayWizard
    case security

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .devices: return "Zařízení"
        case .terminal: return "Terminál & Exec"
        case .routeMap: return "Mapa cest"
        case .gatewayWizard: return "Průvodce GW"
        case .security: return "Zabezpečení"
        }
    }

    public var systemImage: String {
        switch self {
        case .devices: return "desktopcomputer"
        case .terminal: return "terminal"
        case .routeMap: return "point.3.connected.trianglepath.dotted"
        case .gatewayWizard: return "server.rack"
        case .security: return "lock.shield"
        }
    }
}

public enum RouteMode: String, Sendable, Equatable {
    case directP2P
    case relay

    public var label: String {
        switch self {
        case .directP2P: return "Direct P2P"
        case .relay: return "Relay"
        }
    }
}

public enum DeviceStatus: String, Sendable, Equatable {
    case online
    case degraded
    case offline
}

/// 6stavova brana dle C++ fasady `ithaca::ap::device::GatewayState`.
public enum APSSHGatewayStatus: String, CaseIterable, Sendable, Equatable {
    case unconfigured = "unconfigured"
    case connecting = "connecting"
    case connectedPrimary = "connected_primary"
    case connectedSecondary = "connected_secondary"
    case offlineRetrying = "offline_retrying"
    case pinMismatchMitm = "pin_mismatch_mitm"

    public var isConnected: Bool {
        switch self {
        case .connectedPrimary, .connectedSecondary:
            return true
        case .unconfigured, .connecting, .offlineRetrying, .pinMismatchMitm:
            return false
        }
    }

    public var isStickyMitm: Bool {
        self == .pinMismatchMitm
    }

    public var label: String {
        switch self {
        case .unconfigured:
            return "Nenastaveno"
        case .connecting:
            return "Připojování…"
        case .connectedPrimary:
            return "Připojeno (primární relay)"
        case .connectedSecondary:
            return "Připojeno (sekundární failover)"
        case .offlineRetrying:
            return "Offline · opakování spojení"
        case .pinMismatchMitm:
            return "Zablokováno · neshoda X25519 pinu (MITM)"
        }
    }
}

/// 6stavova R1/R2 diagnostika pro APSSH (shodny kontrakt s APChat).
public enum APSSHDiagnosticState: Sendable, Equatable {
    case dnsOffline(detail: String)
    /// Nezaviratelny cerveny MITM banner pri X25519 pin mismatch — NIKDY nema tlacitko Ignorovat ani zavreni.
    case mitmPinMismatch(relayAddress: String, detail: String)
    case totpLockout(retryAfterSeconds: Int, detail: String)
    case secondaryRelayFailover(primaryRelay: String, secondaryRelay: String)
    case secureEnclaveError(detail: String)
    case storageCorruptOrFull(detail: String)

    public var canDismissOrIgnore: Bool {
        switch self {
        case .mitmPinMismatch:
            return false
        case .dnsOffline, .totpLockout, .secondaryRelayFailover, .secureEnclaveError, .storageCorruptOrFull:
            return true
        }
    }
}

public struct APSSHDevice: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let os: String
    public let endpoint: String
    public var routeMode: RouteMode
    public var rttMs: Int
    public let relayRttMs: Int
    public let directCapable: Bool
    public let natDescription: String
    public let fingerprint: String
    public var status: DeviceStatus

    public init(
        id: String,
        name: String,
        os: String,
        endpoint: String,
        routeMode: RouteMode,
        rttMs: Int,
        relayRttMs: Int,
        directCapable: Bool,
        natDescription: String,
        fingerprint: String,
        status: DeviceStatus
    ) {
        self.id = id
        self.name = name
        self.os = os
        self.endpoint = endpoint
        self.routeMode = routeMode
        self.rttMs = rttMs
        self.relayRttMs = relayRttMs
        self.directCapable = directCapable
        self.natDescription = natDescription
        self.fingerprint = fingerprint
        self.status = status
    }
}

public struct RouteHop: Identifiable, Sendable, Equatable {
    public let id: String
    public let label: String
    public let role: String
    public let address: String
    public let rttMs: Int
    public let encrypted: Bool

    public init(
        id: String,
        label: String,
        role: String,
        address: String,
        rttMs: Int,
        encrypted: Bool = true
    ) {
        self.id = id
        self.label = label
        self.role = role
        self.address = address
        self.rttMs = rttMs
        self.encrypted = encrypted
    }
}

public struct RouteInfo: Identifiable, Sendable, Equatable {
    public var id: String { deviceId }
    public let deviceId: String
    public let activeMode: RouteMode
    public let directAvailable: Bool
    public let directRttMs: Int?
    public let relayRttMs: Int
    public let natDescription: String
    public let protocolSummary: String
    public let relayHops: [RouteHop]
    public let directHops: [RouteHop]
    public let measuredAt: Date

    public init(
        deviceId: String,
        activeMode: RouteMode,
        directAvailable: Bool,
        directRttMs: Int?,
        relayRttMs: Int,
        natDescription: String,
        protocolSummary: String,
        relayHops: [RouteHop],
        directHops: [RouteHop],
        measuredAt: Date = Date()
    ) {
        self.deviceId = deviceId
        self.activeMode = activeMode
        self.directAvailable = directAvailable
        self.directRttMs = directRttMs
        self.relayRttMs = relayRttMs
        self.natDescription = natDescription
        self.protocolSummary = protocolSummary
        self.relayHops = relayHops
        self.directHops = directHops
        self.measuredAt = measuredAt
    }
}

public enum TerminalLineKind: Sendable, Equatable {
    case system
    case input
    case output
    case error
}

public struct TerminalLine: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let timestamp: Date
    public let kind: TerminalLineKind
    public let text: String

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        kind: TerminalLineKind,
        text: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.text = text
    }
}

public struct ExecResult: Sendable, Equatable {
    public let deviceId: String
    public let command: String
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String
    public let durationMs: Int
    public let usedPassword: Bool
    public let hostKeyFingerprint: String
    public let requiresPassword: Bool
    public let errorDetail: String?

    public init(
        deviceId: String,
        command: String,
        exitCode: Int32,
        stdout: String,
        stderr: String = "",
        durationMs: Int,
        usedPassword: Bool = false,
        hostKeyFingerprint: String = "",
        requiresPassword: Bool = false,
        errorDetail: String? = nil
    ) {
        self.deviceId = deviceId
        self.command = command
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
        self.durationMs = durationMs
        self.usedPassword = usedPassword
        self.hostKeyFingerprint = hostKeyFingerprint
        self.requiresPassword = requiresPassword
        self.errorDetail = errorDetail
    }
}

public struct GatewayConnectionState: Sendable, Equatable {
    public var address: String
    public var serverFingerprint: String
    public var isConnected: Bool
    public var gatewayStatus: APSSHGatewayStatus
    public var secondaryRelayAddress: String
    public var tlsVersion: String
    public var cipherSuite: String
    public var natType: String
    public var stunPassed: Bool
    public var realm: String
    public var enclaveReady: Bool
    public var gatewayRttMs: Int
    public var registrationState: String
    public var pendingOperation: String
    public var deviceIdHex: String
    public var userId: String
    public var safetyCodeHex: String
    public var safetyCodeDisplay: String
    public var pairingCodeHex: String
    public var pairingCodeDisplay: String
    public var registrationCode: String
    public var keyStoreName: String

    public init(
        address: String,
        serverFingerprint: String,
        isConnected: Bool,
        gatewayStatus: APSSHGatewayStatus? = nil,
        secondaryRelayAddress: String = "",
        tlsVersion: String,
        cipherSuite: String,
        natType: String,
        stunPassed: Bool,
        realm: String = "apssh",
        enclaveReady: Bool = true,
        gatewayRttMs: Int = 18,
        registrationState: String = "unregistered",
        pendingOperation: String = "none",
        deviceIdHex: String = "",
        userId: String = "",
        safetyCodeHex: String = "",
        safetyCodeDisplay: String = "",
        pairingCodeHex: String = "",
        pairingCodeDisplay: String = "",
        registrationCode: String = "",
        keyStoreName: String = "secure_enclave"
    ) {
        self.address = address
        self.serverFingerprint = serverFingerprint
        self.isConnected = isConnected
        self.gatewayStatus = gatewayStatus ?? (isConnected ? .connectedPrimary : (address.isEmpty ? .unconfigured : .offlineRetrying))
        self.secondaryRelayAddress = secondaryRelayAddress
        self.tlsVersion = tlsVersion
        self.cipherSuite = cipherSuite
        self.natType = natType
        self.stunPassed = stunPassed
        self.realm = realm
        self.enclaveReady = enclaveReady
        self.gatewayRttMs = gatewayRttMs
        self.registrationState = registrationState
        self.pendingOperation = pendingOperation
        self.deviceIdHex = deviceIdHex
        self.userId = userId
        self.safetyCodeHex = safetyCodeHex
        self.safetyCodeDisplay = safetyCodeDisplay
        self.pairingCodeHex = pairingCodeHex
        self.pairingCodeDisplay = pairingCodeDisplay
        self.registrationCode = registrationCode
        self.keyStoreName = keyStoreName
    }
}

public struct AuthorizedDevice: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let keyStorage: String
    public let fingerprint: String
    public let isCurrent: Bool
    public var isRevoked: Bool
    public let lastSeen: String

    public init(
        id: String,
        name: String,
        keyStorage: String,
        fingerprint: String,
        isCurrent: Bool,
        isRevoked: Bool = false,
        lastSeen: String
    ) {
        self.id = id
        self.name = name
        self.keyStorage = keyStorage
        self.fingerprint = fingerprint
        self.isCurrent = isCurrent
        self.isRevoked = isRevoked
        self.lastSeen = lastSeen
    }
}

/// Cekajici R2 zadost o pridani noveho zarizeni ke schvaleni nebo zamitnuti schvalovatelem.
public struct PendingDeviceAddRequest: Identifiable, Sendable, Equatable {
    public var id: String { pairingIdHex }
    /// 16B identifikator zadosti (32 hex znaku).
    public let pairingIdHex: String
    public let deviceName: String
    public let deviceClass: String
    /// 32B device_id noveho zarizeni (64 hex znaku).
    public let newDeviceIdHex: String
    public let clientAddress: String
    public let expiresAt: Int64
    /// Plny 32B parovaci kod jako 64 malych hex znaku.
    public let pairingCodeHex: String
    /// Formatovany parovaci kod ve skupinach pro prime vizualni srovnani uzivatelem.
    public let pairingCodeDisplay: String
    public let replacesDeviceIdHex: String?

    public init(
        pairingIdHex: String,
        deviceName: String,
        deviceClass: String,
        newDeviceIdHex: String,
        clientAddress: String,
        expiresAt: Int64,
        pairingCodeHex: String,
        pairingCodeDisplay: String,
        replacesDeviceIdHex: String? = nil
    ) {
        self.pairingIdHex = pairingIdHex
        self.deviceName = deviceName
        self.deviceClass = deviceClass
        self.newDeviceIdHex = newDeviceIdHex
        self.clientAddress = clientAddress
        self.expiresAt = expiresAt
        self.pairingCodeHex = pairingCodeHex
        self.pairingCodeDisplay = pairingCodeDisplay
        self.replacesDeviceIdHex = replacesDeviceIdHex
    }
}

public struct DirectP2PPolicy: Sendable, Equatable {
    public var allowDirectP2P: Bool
    public var preferDirectOverRelay: Bool
    public var allowLanDirect: Bool

    public init(
        allowDirectP2P: Bool = true,
        preferDirectOverRelay: Bool = true,
        allowLanDirect: Bool = true
    ) {
        self.allowDirectP2P = allowDirectP2P
        self.preferDirectOverRelay = preferDirectOverRelay
        self.allowLanDirect = allowLanDirect
    }
}

public enum APSSHCoreEvent: Sendable, Equatable {
    case devicesUpdated([APSSHDevice])
    case routeMeasured(RouteInfo)
    case terminalOutput(TerminalLine)
    case gatewayStateChanged(GatewayConnectionState)
    case authorizedDevicesUpdated([AuthorizedDevice])
    case pendingRequestsUpdated([PendingDeviceAddRequest])
    case diagnosticChanged(APSSHDiagnosticState?)
    case policyChanged(DirectP2PPolicy)
}

// MARK: - Core Port Protokol

public protocol APSSHCorePort: Sendable {
    var isPreviewSimulation: Bool { get }

    func events() async -> AsyncStream<APSSHCoreEvent>
    func fetchDevices() async -> [APSSHDevice]
    func fetchRoutes() async -> [RouteInfo]
    func fetchGatewayState() async -> GatewayConnectionState
    func fetchAuthorizedDevices() async -> [AuthorizedDevice]
    func fetchPendingRequests() async -> [PendingDeviceAddRequest]
    func fetchDirectPolicy() async -> DirectP2PPolicy

    func runShellCommand(_ command: String, on deviceId: String, password: String?) async -> [TerminalLine]
    func runExec(_ command: String, on deviceId: String, password: String?) async -> ExecResult
    func endRemoteAccess(on deviceId: String) async throws

    func measureRoute(for deviceId: String) async -> RouteInfo?
    func toggleRouteMode(for deviceId: String) async -> RouteInfo?
    func revokeDevice(_ authorizedDeviceId: String) async -> Bool
    func setDirectPolicy(_ policy: DirectP2PPolicy) async -> DirectP2PPolicy
    func configureGateway(address: String, totpCode: String) async -> GatewayConnectionState
    func runStunNatTest() async -> GatewayConnectionState

    // Zero-TOFU primarni a sekundarni relay piny a rizeni spojeni
    func setPrimaryRelayPin(relayAddress: String, serviceKeyPin: Data?) async throws -> GatewayConnectionState
    func setSecondaryRelay(relayAddress: String?, serviceKeyPin: Data?) async throws -> GatewayConnectionState
    func connectGateway() async throws -> GatewayConnectionState
    func disconnectGateway() async -> GatewayConnectionState
    func forgetServiceKeyPin() async throws -> GatewayConnectionState

    // R1 registrace noveho uctu
    func registerAccount(email: String) async throws -> GatewayConnectionState
    func completeRegistration(totpCode: String) async throws -> GatewayConnectionState
    func cancelRegistration() async throws -> GatewayConnectionState

    // R2 pridani tohoto zarizeni
    func requestDeviceAdd(email: String) async throws -> GatewayConnectionState
    func confirmDeviceAdd(totpCode: String) async throws -> GatewayConnectionState
    func confirmPairingCode() async throws -> GatewayConnectionState
    func discardDeviceAdd() async throws -> GatewayConnectionState

    // R2 schvaleni / zamitnuti ciziho zarizeni jako schvalovatel
    func approveDeviceAdd(pairingIdHex: String) async throws -> Bool
    func rejectDeviceAdd(pairingIdHex: String) async throws -> Bool
}

public extension APSSHCorePort {
    var isPreviewSimulation: Bool { false }

    func runShellCommand(_ command: String, on deviceId: String) async -> [TerminalLine] {
        await runShellCommand(command, on: deviceId, password: nil)
    }

    func runExec(_ command: String, on deviceId: String) async -> ExecResult {
        await runExec(command, on: deviceId, password: nil)
    }
}

// MARK: - Preview / Lokalni simulacni adapter (vyhradne pro #Preview a unit testy UI)

public actor PreviewAPSSHAdapter: APSSHCorePort {
    public nonisolated var isPreviewSimulation: Bool { true }

    private var devices: [APSSHDevice]
    private var routes: [String: RouteInfo]
    private var gatewayState: GatewayConnectionState
    private var authorizedDevices: [AuthorizedDevice]
    private var pendingRequests: [PendingDeviceAddRequest]
    private var policy: DirectP2PPolicy
    private var continuations: [UUID: AsyncStream<APSSHCoreEvent>.Continuation] = [:]

    public init() {
        let initialDevices: [APSSHDevice] = [
            APSSHDevice(
                id: "prod-eu-west-01",
                name: "prod-eu-west-01",
                os: "Linux 6.8 · x86_64",
                endpoint: "198.51.100.104:41641",
                routeMode: .directP2P,
                rttMs: 11,
                relayRttMs: 46,
                directCapable: true,
                natDescription: "Cone → Cone (UDP Hole Punch)",
                fingerprint: "e4:8a:19:c2:0f",
                status: .online
            ),
            APSSHDevice(
                id: "mac-studio-lab",
                name: "mac-studio-lab",
                os: "macOS 15 · arm64",
                endpoint: "192.0.2.48:41641",
                routeMode: .directP2P,
                rttMs: 4,
                relayRttMs: 22,
                directCapable: true,
                natDescription: "LAN Direct (STUN)",
                fingerprint: "91:04:bb:71:3a",
                status: .online
            ),
            APSSHDevice(
                id: "rpi5-home-gw",
                name: "rpi5-home-gw",
                os: "Debian 12 · arm64",
                endpoint: "relay://relay.example.test/rpi5",
                routeMode: .relay,
                rttMs: 48,
                relayRttMs: 48,
                directCapable: false,
                natDescription: "Symmetric NAT (CGNAT)",
                fingerprint: "4c:12:9e:55:80",
                status: .online
            ),
            APSSHDevice(
                id: "build-linux-arm64",
                name: "build-linux-arm64",
                os: "Ubuntu 24.04 · arm64",
                endpoint: "203.0.113.77:41641",
                routeMode: .directP2P,
                rttMs: 19,
                relayRttMs: 54,
                directCapable: true,
                natDescription: "Port-Restricted (UDP OK)",
                fingerprint: "7a:d3:01:44:2e",
                status: .online
            ),
            APSSHDevice(
                id: "nas-backup-02",
                name: "nas-backup-02",
                os: "FreeBSD 14 · x86_64",
                endpoint: "relay://relay.example.test/nas02",
                routeMode: .relay,
                rttMs: 61,
                relayRttMs: 61,
                directCapable: false,
                natDescription: "Firewall UDP blocked",
                fingerprint: "11:f0:88:3b:9c",
                status: .online
            )
        ]

        self.devices = initialDevices
        self.gatewayState = GatewayConnectionState(
            address: "relay.example.test:443",
            serverFingerprint: "SHA256:8f9c:22a1:4d0e:77b3:19c0:aa41",
            isConnected: true,
            gatewayStatus: .connectedPrimary,
            tlsVersion: "TLS 1.3",
            cipherSuite: "Noise_NK_25519_ChaChaPoly_SHA256",
            natType: "Port-Restricted Cone",
            stunPassed: true,
            realm: "apssh",
            enclaveReady: true,
            gatewayRttMs: 18,
            registrationState: "registered"
        )
        self.authorizedDevices = [
            AuthorizedDevice(
                id: "dev-macbook-pro",
                name: "MacBook Pro 16\" (toto zařízení)",
                keyStorage: "Secure Enclave · P-256",
                fingerprint: "a8:11:f4:02:9e",
                isCurrent: true,
                isRevoked: false,
                lastSeen: "Právě teď"
            ),
            AuthorizedDevice(
                id: "dev-workstation-win11",
                name: "Workstation Win11",
                keyStorage: "Windows TPM 2.0",
                fingerprint: "3b:90:1c:77:41",
                isCurrent: false,
                isRevoked: false,
                lastSeen: "Před 14 min"
            ),
            AuthorizedDevice(
                id: "dev-ci-runner",
                name: "CI Build Runner (ephemeral)",
                keyStorage: "Ed25519 Hardware Token",
                fingerprint: "d2:4f:88:1a:0c",
                isCurrent: false,
                isRevoked: false,
                lastSeen: "Dnes 11:20"
            )
        ]
        self.pendingRequests = []
        self.policy = DirectP2PPolicy()

        var builtRoutes: [String: RouteInfo] = [:]
        for dev in initialDevices {
            builtRoutes[dev.id] = Self.buildRouteInfo(for: dev, gatewayAddress: "relay.example.test:443")
        }
        self.routes = builtRoutes
    }

    public func events() async -> AsyncStream<APSSHCoreEvent> {
        let token = UUID()
        return AsyncStream { continuation in
            continuations[token] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeContinuation(token) }
            }
        }
    }

    private func removeContinuation(_ token: UUID) {
        continuations.removeValue(forKey: token)
    }

    private func broadcast(_ event: APSSHCoreEvent) {
        for continuation in continuations.values {
            continuation.yield(event)
        }
    }

    public func fetchDevices() async -> [APSSHDevice] {
        devices
    }

    public func fetchRoutes() async -> [RouteInfo] {
        devices.compactMap { routes[$0.id] }
    }

    public func fetchGatewayState() async -> GatewayConnectionState {
        gatewayState
    }

    public func fetchAuthorizedDevices() async -> [AuthorizedDevice] {
        authorizedDevices
    }

    public func fetchPendingRequests() async -> [PendingDeviceAddRequest] {
        pendingRequests
    }

    public func fetchDirectPolicy() async -> DirectP2PPolicy {
        policy
    }

    public func runShellCommand(_ command: String, on deviceId: String, password: String?) async -> [TerminalLine] {
        if let password {
            var pwBytes = Array(password.utf8)
            apsshSecureZeroBytes(&pwBytes)
        }
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        guard let host = devices.first(where: { $0.id == deviceId }) ?? devices.first else {
            return [TerminalLine(kind: .error, text: "Žádné cílové zařízení není dostupné.")]
        }

        let outputText: String
        let kind: TerminalLineKind

        switch trimmed {
        case "help":
            kind = .output
            outputText = "Dostupné příkazy: help, status, route, uname -a, uptime, ls, whoami, clear"
        case "status":
            kind = .output
            let modeDesc = host.routeMode == .directP2P
                ? "Direct P2P (UDP Hole Punch)"
                : "Relay (\(gatewayState.address))"
            outputText = """
            Host: \(host.id) (\(host.endpoint))
            Route: \(modeDesc)
            RTT: \(host.rttMs) ms | Cipher: \(gatewayState.cipherSuite)
            """
        case "route":
            kind = .output
            let directLine = host.routeMode == .directP2P
                ? "Direct P2P: ACTIVE (\(host.rttMs) ms)"
                : "Direct P2P: UNAVAILABLE (\(host.natDescription))"
            outputText = """
            \(directLine)
            Relay backup: STANDBY (\(host.relayRttMs) ms via \(gatewayState.address))
            """
        case "uname -a":
            kind = .output
            outputText = "\(host.os) #1 SMP PREEMPT_DYNAMIC"
        case "uptime":
            kind = .output
            outputText = "14:35:12 up 42 days, 11:08, 1 user, load average: 0.14, 0.18, 0.15"
        case "ls":
            kind = .output
            outputText = "ap-relay.conf   build-apssh/   dist/   logs/   scripts/"
        case "whoami":
            kind = .output
            outputText = "j (uid=1000, realm=apssh, verified by device_list)"
        default:
            kind = .output
            outputText = "[exec OK] \(trimmed) — dokončeno na \(host.id) (\(host.rttMs) ms)"
        }

        let line = TerminalLine(kind: kind, text: outputText)
        broadcast(.terminalOutput(line))
        return [line]
    }

    public func runExec(_ command: String, on deviceId: String, password: String?) async -> ExecResult {
        if let password {
            var pwBytes = Array(password.utf8)
            apsshSecureZeroBytes(&pwBytes)
        }
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let host = devices.first(where: { $0.id == deviceId }) ?? devices.first else {
            return ExecResult(
                deviceId: deviceId,
                command: trimmed,
                exitCode: -1,
                stdout: "",
                stderr: "Zařízení není dostupné.",
                durationMs: 0,
                errorDetail: "not_found"
            )
        }

        switch trimmed {
        case "df -h /":
            return ExecResult(
                deviceId: host.id,
                command: trimmed,
                exitCode: 0,
                stdout: "Filesystem      Size  Used Avail Use%\n/dev/nvme0n1p2  468G  112G  332G  26%",
                durationMs: host.rttMs + 6
            )
        case "apssh-route --inspect":
            return ExecResult(
                deviceId: host.id,
                command: trimmed,
                exitCode: 0,
                stdout: "peer=\(host.id)\nmode=\(host.routeMode.rawValue)\nrtt_ms=\(host.rttMs)\nrelay_rtt_ms=\(host.relayRttMs)\nnat=\"\(host.natDescription)\"",
                durationMs: host.rttMs + 4
            )
        case "systemctl is-active ap-relay":
            return ExecResult(
                deviceId: host.id,
                command: trimmed,
                exitCode: 0,
                stdout: "active\n# Uptime: 42d 11h · active sockets: 18 · memory: 34.2 MiB",
                durationMs: host.rttMs + 5
            )
        default:
            return ExecResult(
                deviceId: host.id,
                command: trimmed,
                exitCode: 0,
                stdout: "ok (\(host.id)): \(trimmed)",
                durationMs: host.rttMs + 7
            )
        }
    }

    public func endRemoteAccess(on deviceId: String) async throws {}

    public func measureRoute(for deviceId: String) async -> RouteInfo? {
        guard let idx = devices.firstIndex(where: { $0.id == deviceId }) else { return nil }
        var dev = devices[idx]
        if policy.allowDirectP2P && dev.directCapable {
            dev.routeMode = .directP2P
            dev.rttMs = max(3, min(dev.rttMs, dev.relayRttMs / 3))
        } else {
            dev.routeMode = .relay
            dev.rttMs = dev.relayRttMs
        }
        devices[idx] = dev
        let info = Self.buildRouteInfo(for: dev, gatewayAddress: gatewayState.address)
        routes[dev.id] = info
        broadcast(.devicesUpdated(devices))
        broadcast(.routeMeasured(info))
        return info
    }

    public func toggleRouteMode(for deviceId: String) async -> RouteInfo? {
        guard let idx = devices.firstIndex(where: { $0.id == deviceId }) else { return nil }
        var dev = devices[idx]
        if dev.routeMode == .directP2P {
            dev.routeMode = .relay
            dev.rttMs = dev.relayRttMs
        } else if policy.allowDirectP2P {
            dev.routeMode = .directP2P
            dev.rttMs = max(6, Int(Double(dev.relayRttMs) * 0.28))
        }
        devices[idx] = dev
        let info = Self.buildRouteInfo(for: dev, gatewayAddress: gatewayState.address)
        routes[dev.id] = info
        broadcast(.devicesUpdated(devices))
        broadcast(.routeMeasured(info))
        return info
    }

    public func revokeDevice(_ authorizedDeviceId: String) async -> Bool {
        guard let idx = authorizedDevices.firstIndex(where: { $0.id == authorizedDeviceId }) else {
            return false
        }
        guard !authorizedDevices[idx].isCurrent else {
            return false
        }
        authorizedDevices[idx].isRevoked = true
        broadcast(.authorizedDevicesUpdated(authorizedDevices))
        return true
    }

    public func setDirectPolicy(_ newPolicy: DirectP2PPolicy) async -> DirectP2PPolicy {
        policy = newPolicy
        for idx in devices.indices {
            if !newPolicy.allowDirectP2P {
                devices[idx].routeMode = .relay
                devices[idx].rttMs = devices[idx].relayRttMs
            } else if devices[idx].directCapable && newPolicy.preferDirectOverRelay {
                devices[idx].routeMode = .directP2P
                devices[idx].rttMs = max(4, Int(Double(devices[idx].relayRttMs) * 0.28))
            }
            routes[devices[idx].id] = Self.buildRouteInfo(
                for: devices[idx],
                gatewayAddress: gatewayState.address
            )
        }
        broadcast(.policyChanged(policy))
        broadcast(.devicesUpdated(devices))
        return policy
    }

    public func configureGateway(address: String, totpCode: String) async -> GatewayConnectionState {
        var codeBytes = Array(totpCode.utf8)
        defer { apsshSecureZeroBytes(&codeBytes) }
        let sanitizedAddress = address.trimmingCharacters(in: .whitespacesAndNewlines)
        if !sanitizedAddress.isEmpty {
            gatewayState.address = sanitizedAddress
        }
        let connected = !totpCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        gatewayState.isConnected = connected
        gatewayState.gatewayStatus = connected ? .connectedPrimary : .offlineRetrying
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func runStunNatTest() async -> GatewayConnectionState {
        gatewayState.stunPassed = true
        gatewayState.natType = "Port-Restricted Cone (Direct P2P OK)"
        gatewayState.gatewayRttMs = 16
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func setPrimaryRelayPin(relayAddress: String, serviceKeyPin: Data?) async throws -> GatewayConnectionState {
        gatewayState.address = relayAddress
        if let serviceKeyPin {
            gatewayState.serverFingerprint = APSSHCABIHelpers.encodeHex(serviceKeyPin)
        }
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func setSecondaryRelay(relayAddress: String?, serviceKeyPin: Data?) async throws -> GatewayConnectionState {
        gatewayState.secondaryRelayAddress = relayAddress ?? ""
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func connectGateway() async throws -> GatewayConnectionState {
        gatewayState.isConnected = true
        gatewayState.gatewayStatus = .connectedPrimary
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func disconnectGateway() async -> GatewayConnectionState {
        gatewayState.isConnected = false
        gatewayState.gatewayStatus = gatewayState.address.isEmpty ? .unconfigured : .offlineRetrying
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func forgetServiceKeyPin() async throws -> GatewayConnectionState {
        gatewayState.serverFingerprint = ""
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func registerAccount(email: String) async throws -> GatewayConnectionState {
        gatewayState.pendingOperation = "registration_waiting_email"
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func completeRegistration(totpCode: String) async throws -> GatewayConnectionState {
        var bytes = Array(totpCode.utf8)
        defer { apsshSecureZeroBytes(&bytes) }
        gatewayState.pendingOperation = "none"
        gatewayState.registrationState = "registered"
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func cancelRegistration() async throws -> GatewayConnectionState {
        gatewayState.pendingOperation = "none"
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func requestDeviceAdd(email: String) async throws -> GatewayConnectionState {
        gatewayState.pendingOperation = "device_add_waiting_code"
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func confirmDeviceAdd(totpCode: String) async throws -> GatewayConnectionState {
        var bytes = Array(totpCode.utf8)
        defer { apsshSecureZeroBytes(&bytes) }
        gatewayState.pendingOperation = "device_add_waiting_pairing"
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func confirmPairingCode() async throws -> GatewayConnectionState {
        gatewayState.pendingOperation = "device_add_waiting_approval"
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func discardDeviceAdd() async throws -> GatewayConnectionState {
        gatewayState.pendingOperation = "none"
        broadcast(.gatewayStateChanged(gatewayState))
        return gatewayState
    }

    public func approveDeviceAdd(pairingIdHex: String) async throws -> Bool {
        pendingRequests.removeAll { $0.pairingIdHex == pairingIdHex }
        broadcast(.pendingRequestsUpdated(pendingRequests))
        return true
    }

    public func rejectDeviceAdd(pairingIdHex: String) async throws -> Bool {
        pendingRequests.removeAll { $0.pairingIdHex == pairingIdHex }
        broadcast(.pendingRequestsUpdated(pendingRequests))
        return true
    }

    internal static func buildRouteInfo(
        for device: APSSHDevice,
        gatewayAddress: String,
        localNodeLabel: String = "Tento klient"
    ) -> RouteInfo {
        let relayHalf = max(6, device.relayRttMs / 2)
        let relayHops: [RouteHop] = [
            RouteHop(
                id: "\(device.id)-relay-1",
                label: localNodeLabel,
                role: "Local Client",
                address: "Secure Enclave · P-256",
                rttMs: 0
            ),
            RouteHop(
                id: "\(device.id)-relay-2",
                label: "AP Relay (\(gatewayAddress.isEmpty ? "nenastaven" : gatewayAddress))",
                role: "Zero-Knowledge Relay",
                address: "\(gatewayAddress.isEmpty ? "relay.example.test:443" : gatewayAddress) · TLS 1.3",
                rttMs: relayHalf
            ),
            RouteHop(
                id: "\(device.id)-relay-3",
                label: device.name,
                role: "Target Peer",
                address: device.endpoint,
                rttMs: device.relayRttMs
            )
        ]

        let directRtt: Int? = device.routeMode == .directP2P
            ? device.rttMs
            : (device.directCapable ? max(4, Int(Double(device.relayRttMs) * 0.28)) : nil)

        let directHops: [RouteHop]
        if let directRtt {
            directHops = [
                RouteHop(
                    id: "\(device.id)-p2p-1",
                    label: localNodeLabel,
                    role: "Local Client",
                    address: "Direct UDP · Noise",
                    rttMs: 0
                ),
                RouteHop(
                    id: "\(device.id)-p2p-2",
                    label: device.name,
                    role: "Direct P2P Peer",
                    address: device.endpoint,
                    rttMs: directRtt
                )
            ]
        } else {
            directHops = []
        }

        return RouteInfo(
            deviceId: device.id,
            activeMode: device.routeMode,
            directAvailable: directRtt != nil,
            directRttMs: directRtt,
            relayRttMs: device.relayRttMs,
            natDescription: device.natDescription,
            protocolSummary: "Noise · E2E · SSH over AP",
            relayHops: relayHops,
            directHops: directHops
        )
    }
}
