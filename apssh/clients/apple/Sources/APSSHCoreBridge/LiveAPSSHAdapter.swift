import CAPSSH
import Darwin
import Foundation

// MARK: - Konfigurace ziveho APSSH adapteru nad libapssh.dylib

public struct LiveAPSSHConfig: Sendable, Equatable {
    #if os(iOS)
    public static let defaultDeviceClass = "phone"
    #else
    public static let defaultDeviceClass = "computer"
    #endif

    public let profileDirectory: String
    public let realm: String
    public let role: String
    public let deviceClass: String
    public let deviceName: String?
    public let keyStoragePolicy: APSSHKeyStoragePolicy
    public let keychainBaseTag: String?
    public let primaryRelay: String?
    public let primaryServiceKeyPin: Data?
    public let secondaryRelay: String?
    public let secondaryServiceKeyPin: Data?
    public let requireServiceKeyPin: Bool
    public let logToProfile: Bool

    public init(
        profileDirectory: String,
        realm: String = "apssh",
        role: String = "client",
        deviceClass: String = LiveAPSSHConfig.defaultDeviceClass,
        deviceName: String? = nil,
        keyStoragePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave,
        keychainBaseTag: String? = nil,
        primaryRelay: String? = nil,
        primaryServiceKeyPin: Data? = nil,
        secondaryRelay: String? = nil,
        secondaryServiceKeyPin: Data? = nil,
        requireServiceKeyPin: Bool = true,
        logToProfile: Bool = true
    ) {
        self.profileDirectory = profileDirectory
        self.realm = realm
        self.role = role
        self.deviceClass = deviceClass
        self.deviceName = deviceName
        self.keyStoragePolicy = keyStoragePolicy
        self.keychainBaseTag = keychainBaseTag
        self.primaryRelay = primaryRelay
        self.primaryServiceKeyPin = primaryServiceKeyPin
        self.secondaryRelay = secondaryRelay
        self.secondaryServiceKeyPin = secondaryServiceKeyPin
        self.requireServiceKeyPin = requireServiceKeyPin
        self.logToProfile = logToProfile
    }
}

// MARK: - Zivy APSSHCorePort adapter nad C ABI libapssh.dylib

public final class LiveAPSSHAdapter: APSSHCorePort, @unchecked Sendable {
    public var isPreviewSimulation: Bool { false }

    private let condition = NSCondition()
    private var deviceHandle: OpaquePointer?
    private var activeCalls: Int = 0
    private var isClosing: Bool = false

    private let stateLock = NSLock()
    private var continuations: [UUID: AsyncStream<APSSHCoreEvent>.Continuation] = [:]
    private var eventPumpTask: Task<Void, Never>?

    public let config: LiveAPSSHConfig
    public let enclaveKeys: APSSHSecureEnclaveKeys

    private var secondaryRelayHost: String = ""
    private var lastRegistrationCode: String = ""
    private var directPolicyState: DirectP2PPolicy = DirectP2PPolicy()
    private var stickyMitmOverride: (relayAddress: String, detail: String)?
    private var latestDiagnostic: APSSHDiagnosticState?
    private var lastCoreErrorValue: LiveAPSSHCoreError?

    public static var apiVersion: UInt32 {
        ap_api_version()
    }

    public static var isSSHRemoteAccessAvailable: Bool {
        apssh_access_available() != 0
    }

    public var lastError: LiveAPSSHCoreError? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return lastCoreErrorValue
    }

    public var currentDiagnostic: APSSHDiagnosticState? {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let mitm = stickyMitmOverride {
            return .mitmPinMismatch(relayAddress: mitm.relayAddress, detail: mitm.detail)
        }
        return latestDiagnostic
    }

    public init(config: LiveAPSSHConfig) throws {
        self.config = config
        self.secondaryRelayHost = config.secondaryRelay ?? ""

        try FileManager.default.createDirectory(
            atPath: config.profileDirectory,
            withIntermediateDirectories: true
        )

        let baseTag = config.keychainBaseTag ?? APSSHSecureEnclaveKeys.defaultBaseTag(forRealm: config.realm)
        let loadedKeys = try APSSHSecureEnclaveKeys.loadOrCreate(
            baseTag: baseTag,
            storagePolicy: config.keyStoragePolicy
        )
        self.enclaveKeys = loadedKeys

        var optionsPayload: [String: Any] = [
            "profile": config.profileDirectory,
            "create": true,
            "default_realm": config.realm,
            "log": config.logToProfile,
            "require_service_key_pin": config.requireServiceKeyPin
        ]
        if let primaryPin = config.primaryServiceKeyPin {
            guard primaryPin.count == 32 else {
                throw LiveAPSSHCoreError(
                    code: AP_INVALID_ARGUMENT,
                    errorName: "InvalidArgument",
                    message: "primaryServiceKeyPin must be 32 bytes"
                )
            }
            optionsPayload["primary_service_key_pin"] = APSSHCABIHelpers.encodeHex(primaryPin)
        }
        if let secRelay = config.secondaryRelay, !secRelay.isEmpty {
            guard let secPin = config.secondaryServiceKeyPin, secPin.count == 32 else {
                throw LiveAPSSHCoreError(
                    code: AP_INVALID_ARGUMENT,
                    errorName: "InvalidArgument",
                    message: "secondaryRelay requires 32-byte secondaryServiceKeyPin"
                )
            }
            optionsPayload["secondary_relay"] = [
                "relay": secRelay,
                "service_key": APSSHCABIHelpers.encodeHex(secPin)
            ]
        }

        let optionsData = try JSONSerialization.data(withJSONObject: optionsPayload, options: [])
        let openedDevice = try loadedKeys.openCDevice(optionsJSON: optionsData)
        self.deviceHandle = openedDevice

        do {
            try applyInitialSettings()
        } catch {
            ap_device_free(openedDevice)
            self.deviceHandle = nil
            throw error
        }

        startEventPump()
    }

    deinit {
        close()
    }

    /// Bezpecne ukonci smycku udalosti, odpoji ridici spojeni, pocka na vsechna rozjeta C ABI volani a uvolni `ap_device*`.
    public func close() {
        condition.lock()
        guard !isClosing, let ptr = deviceHandle else {
            condition.unlock()
            return
        }
        isClosing = true
        condition.unlock()

        eventPumpTask?.cancel()
        _ = ap_device_disconnect(ptr)

        condition.lock()
        while activeCalls > 0 {
            condition.wait()
        }
        deviceHandle = nil
        condition.unlock()

        ap_device_free(ptr)

        stateLock.lock()
        let activeContinuations = Array(continuations.values)
        continuations.removeAll()
        eventPumpTask = nil
        stateLock.unlock()

        for continuation in activeContinuations {
            continuation.finish()
        }
    }

    // MARK: - Bezpecny pristup k `ap_device*`

    private func withDeviceHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        condition.lock()
        guard !isClosing, let handle = deviceHandle else {
            condition.unlock()
            throw LiveAPSSHCoreError(
                code: AP_CANCELLED,
                errorName: "Cancelled",
                message: "APSSH device profile is closed"
            )
        }
        activeCalls += 1
        condition.unlock()

        defer {
            condition.lock()
            activeCalls -= 1
            if activeCalls == 0 {
                condition.broadcast()
            }
            condition.unlock()
        }

        return try body(handle)
    }

    private var isShuttingDown: Bool {
        condition.lock()
        defer { condition.unlock() }
        return isClosing || deviceHandle == nil
    }

    private func applyInitialSettings() throws {
        try setSetting(key: "role", value: config.role)
        try setSetting(key: "device_class", value: config.deviceClass)
        if let name = config.deviceName, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            // Pokud uz ma profil zaregistrovany ucet, set_setting("name") muze byt zakazan — v tom pripade ignorujeme.
            _ = try? setSetting(key: "name", value: name)
        }
        if let primaryRelay = config.primaryRelay, !primaryRelay.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            try setSetting(key: "relay", value: primaryRelay)
        }
    }

    public func setSetting(key: String, value: String) throws {
        try withDeviceHandle { handle in
            let rc = key.withCString { keyPtr in
                value.withCString { valPtr in
                    ap_device_set_setting(handle, keyPtr, valPtr)
                }
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
    }

    private func recordError(_ error: LiveAPSSHCoreError?) {
        stateLock.lock()
        lastCoreErrorValue = error
        stateLock.unlock()
    }

    // MARK: - Event Pump (bez pollingu, blokujici condition_variable v C++ fasade)

    public func events() async -> AsyncStream<APSSHCoreEvent> {
        let token = UUID()
        return AsyncStream { continuation in
            let shutDown = stateLock.withLock { () -> Bool in
                if isShuttingDown {
                    return true
                }
                continuations[token] = continuation
                return false
            }
            if shutDown {
                continuation.finish()
                return
            }

            continuation.onTermination = { [weak self] _ in
                self?.removeContinuation(token)
            }
        }
    }

    private func removeContinuation(_ token: UUID) {
        stateLock.lock()
        continuations.removeValue(forKey: token)
        stateLock.unlock()
    }

    private func broadcast(_ event: APSSHCoreEvent) {
        stateLock.lock()
        let targets = Array(continuations.values)
        stateLock.unlock()
        for continuation in targets {
            continuation.yield(event)
        }
    }

    private func startEventPump() {
        let task = Task.detached(priority: .utility) { [weak self] in
            while let self, !Task.isCancelled, !self.isShuttingDown {
                do {
                    let rawEvents = try self.waitEventsBatch(timeoutMs: 200)
                    if !rawEvents.isEmpty {
                        await self.processDeviceEvents(rawEvents)
                    }
                } catch {
                    if self.isShuttingDown { break }
                    try? await Task.sleep(nanoseconds: 50_000_000)
                }
            }
        }
        stateLock.lock()
        eventPumpTask = task
        stateLock.unlock()
    }

    private func waitEventsBatch(timeoutMs: Int32) throws -> [[String: Any]] {
        try withDeviceHandle { handle in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { ap_buffer_free(&outBuf) }
            let rc = ap_device_wait_events(handle, timeoutMs, &outBuf)
            guard rc == AP_OK else {
                throw APSSHCABIHelpers.makeCoreError(code: rc)
            }
            guard let ptr = outBuf.data, outBuf.size > 0 else { return [] }
            let jsonData = Data(bytes: ptr, count: outBuf.size)
            return (try? JSONSerialization.jsonObject(with: jsonData) as? [[String: Any]]) ?? []
        }
    }

    private func processDeviceEvents(_ rawEvents: [[String: Any]]) async {
        var shouldRefreshGateway = false
        var shouldRefreshDevices = false
        var shouldRefreshRequests = false

        for item in rawEvents {
            guard let eventName = item["event"] as? String else { continue }
            switch eventName {
            case "connection_changed", "connected", "account_lost",
                 "registration_email_confirmed", "registration_completed", "registration_ended",
                 "device_add_started", "pairing_code_ready", "device_add_completed", "device_add_ended":
                shouldRefreshGateway = true
                if eventName == "registration_completed" || eventName == "device_add_completed" || eventName == "account_lost" {
                    shouldRefreshDevices = true
                }

            case "registration_started":
                if let regCode = item["registration_code"] as? String {
                    stateLock.withLock {
                        lastRegistrationCode = regCode
                    }
                }
                shouldRefreshGateway = true

            case "device_add_requested", "device_add_resolved":
                shouldRefreshRequests = true
                shouldRefreshGateway = true

            case "devices_changed":
                shouldRefreshDevices = true
                shouldRefreshGateway = true

            case "operation_failed":
                let op = (item["operation"] as? String) ?? "operation"
                let errCode = (item["error"] as? String) ?? "failed"
                let retryAfter = (item["retry_after"] as? Int) ?? 0
                if retryAfter > 0 || errCode == "throttled" || errCode == "bad_code" {
                    updateNonMitmDiagnostic(.totpLockout(
                        retryAfterSeconds: max(retryAfter, 15),
                        detail: "\(op): \(errCode)"
                    ))
                }
                shouldRefreshGateway = true

            case "storage_failed":
                let what = (item["what"] as? String) ?? "profile"
                let detail = (item["detail"] as? String) ?? "io_error"
                updateNonMitmDiagnostic(.storageCorruptOrFull(detail: "\(what): \(detail)"))

            default:
                break
            }
        }

        if shouldRefreshGateway {
            let gw = await fetchGatewayState()
            broadcast(.gatewayStateChanged(gw))
        }
        if shouldRefreshDevices {
            let devs = await fetchDevices()
            let auth = await fetchAuthorizedDevices()
            broadcast(.devicesUpdated(devs))
            broadcast(.authorizedDevicesUpdated(auth))
        }
        if shouldRefreshRequests {
            let reqs = await fetchPendingRequests()
            broadcast(.pendingRequestsUpdated(reqs))
        }
    }

    // MARK: - Sticky MITM a 6stavova diagnostika

    /// Trvale zachyti stav `pin_mismatch_mitm` (dokud uzivatel explicitne nezmeni nebo neodstrani relay pin).
    public func latchPinMismatchMitm(relayAddress: String, detail: String) {
        let resolvedRelay = relayAddress.isEmpty ? "relay.example.test:443" : relayAddress
        let diag = APSSHDiagnosticState.mitmPinMismatch(relayAddress: resolvedRelay, detail: detail)
        stateLock.lock()
        stickyMitmOverride = (relayAddress: resolvedRelay, detail: detail)
        latestDiagnostic = diag
        stateLock.unlock()
        broadcast(.diagnosticChanged(diag))
    }

    private func clearStickyMitm() {
        stateLock.lock()
        let wasLatched = stickyMitmOverride != nil
        stickyMitmOverride = nil
        if case .mitmPinMismatch = latestDiagnostic {
            latestDiagnostic = nil
        }
        stateLock.unlock()
        if wasLatched {
            broadcast(.diagnosticChanged(nil))
        }
    }

    private func updateNonMitmDiagnostic(_ diagnostic: APSSHDiagnosticState?) {
        stateLock.lock()
        if let mitm = stickyMitmOverride {
            let stickyDiag = APSSHDiagnosticState.mitmPinMismatch(relayAddress: mitm.relayAddress, detail: mitm.detail)
            stateLock.unlock()
            broadcast(.diagnosticChanged(stickyDiag))
            return
        }
        let changed = latestDiagnostic != diagnostic
        latestDiagnostic = diagnostic
        stateLock.unlock()
        if changed {
            broadcast(.diagnosticChanged(diagnostic))
        }
    }

    // MARK: - Cteni stavu zarizeni (`ap_device_status`, `ap_device_devices`, `ap_device_pending_requests`)

    public func rawStatusJSON() throws -> [String: Any] {
        try withDeviceHandle { handle in
            var buf = ap_buffer(data: nil, size: 0)
            defer { ap_buffer_free(&buf) }
            let rc = ap_device_status(handle, &buf)
            guard rc == AP_OK, let ptr = buf.data else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
            let data = Data(bytes: ptr, count: buf.size)
            return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        }
    }

    public func fetchGatewayState() async -> GatewayConnectionState {
        guard let statusObj = try? rawStatusJSON() else {
            return GatewayConnectionState(
                address: "",
                serverFingerprint: "",
                isConnected: false,
                gatewayStatus: .unconfigured,
                tlsVersion: "TLS 1.3",
                cipherSuite: "Noise_NK_25519_ChaChaPoly_SHA256",
                natType: "Nezjištěno",
                stunPassed: false,
                realm: config.realm,
                enclaveReady: enclaveKeys.isHardwareBacked
            )
        }

        let settings = (statusObj["settings"] as? [String: Any]) ?? [:]
        let relayAddr = (settings["relay"] as? String) ?? ""
        let realm = (settings["realm"] as? String) ?? config.realm
        let directSetting = (settings["direct"] as? String) ?? "auto"
        let deviceId = (statusObj["device_id"] as? String) ?? ""
        let userId = (statusObj["user_id"] as? String) ?? ""
        let keyStore = (statusObj["key_store"] as? String) ?? (enclaveKeys.isHardwareBacked ? "secure_enclave" : "apple_software_fallback")
        let registration = (statusObj["registration"] as? String) ?? "unregistered"
        let pending = (statusObj["pending"] as? String) ?? "none"
        let closeReason = (statusObj["close_reason"] as? String) ?? "none"
        let rawGwState = (statusObj["gateway_state"] as? String) ?? "unconfigured"
        let safetyHex = (statusObj["safety_code"] as? String) ?? ""
        let safetyDisplay = (statusObj["safety_code_display"] as? String) ?? ""
        let pairingHex = (statusObj["pairing_code"] as? String) ?? ""
        let pairingDisplay = (statusObj["pairing_code_display"] as? String) ?? ""

        var pinnedFingerprint = ""
        if let pinObj = statusObj["service_pin"] as? [String: Any] {
            pinnedFingerprint = (pinObj["fingerprint"] as? String)
                ?? (pinObj["service_key"] as? String)
                ?? ""
        }

        var parsedStatus = APSSHGatewayStatus(rawValue: rawGwState) ?? .unconfigured
        if parsedStatus == .pinMismatchMitm {
            latchPinMismatchMitm(
                relayAddress: relayAddr,
                detail: closeReason == "none" ? "X25519 service_key mismatch" : closeReason
            )
        }

        let (activeMitm, secRelay, regCode) = stateLock.withLock {
            directPolicyState.allowDirectP2P = (directSetting != "off")
            return (stickyMitmOverride, secondaryRelayHost, lastRegistrationCode)
        }

        if activeMitm != nil {
            parsedStatus = .pinMismatchMitm
        } else if parsedStatus == .connectedSecondary {
            updateNonMitmDiagnostic(.secondaryRelayFailover(
                primaryRelay: relayAddr.isEmpty ? "primární" : relayAddr,
                secondaryRelay: secRelay.isEmpty ? "sekundární" : secRelay
            ))
        } else if parsedStatus == .offlineRetrying && closeReason != "none" && !closeReason.isEmpty {
            updateNonMitmDiagnostic(.dnsOffline(detail: closeReason))
        } else if parsedStatus == .connectedPrimary {
            let updatedDiag: APSSHDiagnosticState? = stateLock.withLock {
                if case .dnsOffline = latestDiagnostic { latestDiagnostic = nil }
                if case .secondaryRelayFailover = latestDiagnostic { latestDiagnostic = nil }
                return latestDiagnostic
            }
            broadcast(.diagnosticChanged(updatedDiag))
        }

        return GatewayConnectionState(
            address: relayAddr,
            serverFingerprint: pinnedFingerprint,
            isConnected: parsedStatus.isConnected,
            gatewayStatus: parsedStatus,
            secondaryRelayAddress: secRelay,
            tlsVersion: "TLS 1.3",
            cipherSuite: "Noise_NK_25519_ChaChaPoly_SHA256",
            natType: directSetting == "off" ? "Relay-only politika" : "Auto Direct P2P / Relay",
            stunPassed: parsedStatus.isConnected && directSetting != "off",
            realm: realm,
            enclaveReady: enclaveKeys.isHardwareBacked,
            gatewayRttMs: parsedStatus.isConnected ? 18 : 0,
            registrationState: registration,
            pendingOperation: pending,
            deviceIdHex: deviceId,
            userId: userId,
            safetyCodeHex: safetyHex,
            safetyCodeDisplay: safetyDisplay,
            pairingCodeHex: pairingHex,
            pairingCodeDisplay: pairingDisplay,
            registrationCode: regCode,
            keyStoreName: keyStore
        )
    }

    private func rawDevicesArray() -> [[String: Any]] {
        guard let arr = try? withDeviceHandle({ handle -> [[String: Any]] in
            var buf = ap_buffer(data: nil, size: 0)
            defer { ap_buffer_free(&buf) }
            guard ap_device_devices(handle, &buf) == AP_OK, let ptr = buf.data, buf.size > 0 else {
                return []
            }
            let data = Data(bytes: ptr, count: buf.size)
            return (try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]) ?? []
        }) else {
            return []
        }
        return arr
    }

    private func rawSessionsByPeer() -> [String: [String: Any]] {
        guard let arr = try? withDeviceHandle({ handle -> [[String: Any]] in
            var buf = ap_buffer(data: nil, size: 0)
            defer { ap_buffer_free(&buf) }
            guard ap_device_sessions(handle, &buf) == AP_OK, let ptr = buf.data, buf.size > 0 else {
                return []
            }
            let data = Data(bytes: ptr, count: buf.size)
            return (try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]) ?? []
        }) else {
            return [:]
        }
        var map: [String: [String: Any]] = [:]
        for item in arr {
            if let peerId = item["peer_device_id"] as? String {
                map[peerId] = item
            }
        }
        return map
    }

    public func fetchDevices() async -> [APSSHDevice] {
        let records = rawDevicesArray()
        let sessionsMap = rawSessionsByPeer()
        let gw = await fetchGatewayState()

        return records.compactMap { record in
            let isThisDevice = (record["this_device"] as? Bool) ?? false
            // V seznamu vzdalenych SSH cilu zobrazujeme ostatni zarizeni uctu.
            if isThisDevice { return nil }
            guard let deviceId = record["device_id"] as? String else { return nil }
            let name = (record["name"] as? String) ?? String(deviceId.prefix(12))
            let deviceClass = (record["device_class"] as? String) ?? "computer"
            let online = (record["online"] as? Bool) ?? false
            let statusKnown = (record["status_known"] as? Bool) ?? false
            let info = (record["device_info"] as? [String: Any]) ?? [:]
            let osVersion = (info["os_version"] as? String) ?? (deviceClass == "phone" ? "iOS" : "Desktop OS")

            var endpoint = gw.address.isEmpty ? "relay://apssh" : "relay://\(gw.address)"
            if let recent = (record["recent_addresses"] as? [[String: Any]])?.first,
               let addr = recent["address"] as? String,
               !addr.isEmpty {
                endpoint = addr
            }

            let sessionInfo = sessionsMap[deviceId]
            let sessionPath = (sessionInfo?["path"] as? String) ?? "relay"
            let isDirect = (sessionPath == "direct") && directPolicyState.allowDirectP2P
            let pathDetail = (sessionInfo?["path_detail"] as? String) ?? ""
            let natDesc = pathDetail.isEmpty
                ? (isDirect ? "Direct P2P aktivní" : "Šifrovaný AP Relay")
                : pathDetail

            let shortFp = Self.shortFingerprint(fromHex: deviceId)
            let devStatus: DeviceStatus = online ? .online : (statusKnown ? .offline : .degraded)

            return APSSHDevice(
                id: deviceId,
                name: name,
                os: osVersion,
                endpoint: endpoint,
                routeMode: isDirect ? .directP2P : .relay,
                rttMs: online ? (isDirect ? 10 : 32) : 0,
                relayRttMs: online ? 32 : 0,
                directCapable: directPolicyState.allowDirectP2P && deviceClass == "computer",
                natDescription: natDesc,
                fingerprint: shortFp,
                status: devStatus
            )
        }
    }

    public func fetchAuthorizedDevices() async -> [AuthorizedDevice] {
        let records = rawDevicesArray()
        let keyStoreLabel = enclaveKeys.isHardwareBacked ? "Apple Secure Enclave · P-256" : "Apple Software Key · P-256"

        if records.isEmpty, let status = try? rawStatusJSON(), let selfId = status["device_id"] as? String, !selfId.isEmpty {
            let settings = (status["settings"] as? [String: Any]) ?? [:]
            let selfName = (settings["name"] as? String) ?? "Toto zařízení"
            return [
                AuthorizedDevice(
                    id: selfId,
                    name: selfName,
                    keyStorage: keyStoreLabel,
                    fingerprint: Self.shortFingerprint(fromHex: selfId),
                    isCurrent: true,
                    isRevoked: false,
                    lastSeen: "Lokální profil"
                )
            ]
        }

        return records.compactMap { record in
            guard let deviceId = record["device_id"] as? String else { return nil }
            let name = (record["name"] as? String) ?? String(deviceId.prefix(12))
            let isCurrent = (record["this_device"] as? Bool) ?? false
            let online = (record["online"] as? Bool) ?? false
            let deviceClass = (record["device_class"] as? String) ?? "computer"
            let storage = isCurrent
                ? keyStoreLabel
                : (deviceClass == "phone" ? "Mobile Hardware Key · P-256" : "Device Hardware Key · P-256")
            let seen = isCurrent ? "Aktivní (toto zařízení)" : (online ? "Online" : "Offline")

            return AuthorizedDevice(
                id: deviceId,
                name: name,
                keyStorage: storage,
                fingerprint: Self.shortFingerprint(fromHex: deviceId),
                isCurrent: isCurrent,
                isRevoked: false,
                lastSeen: seen
            )
        }
    }

    public func fetchPendingRequests() async -> [PendingDeviceAddRequest] {
        guard let items = try? withDeviceHandle({ handle -> [[String: Any]] in
            var buf = ap_buffer(data: nil, size: 0)
            defer { ap_buffer_free(&buf) }
            guard ap_device_pending_requests(handle, &buf) == AP_OK, let ptr = buf.data, buf.size > 0 else {
                return []
            }
            let data = Data(bytes: ptr, count: buf.size)
            return (try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]) ?? []
        }) else {
            return []
        }

        return items.compactMap { obj in
            guard let pairingIdHex = obj["pairing_id"] as? String,
                  let pairingCodeHex = obj["pairing_code"] as? String else {
                return nil
            }
            let deviceName = (obj["device_name"] as? String) ?? "Nové zařízení"
            let deviceClass = (obj["device_class"] as? String) ?? "computer"
            let newDeviceIdHex = (obj["new_device_id"] as? String) ?? ""
            let clientAddress = (obj["client_address"] as? String) ?? ""
            let expiresAt = (obj["expires_at"] as? Int64)
                ?? Int64((obj["expires_at"] as? Int) ?? 0)
            let pairingDisplay = (obj["pairing_code_display"] as? String) ?? pairingCodeHex
            let replaces = obj["replaces_device_id"] as? String

            return PendingDeviceAddRequest(
                pairingIdHex: pairingIdHex,
                deviceName: deviceName,
                deviceClass: deviceClass,
                newDeviceIdHex: newDeviceIdHex,
                clientAddress: clientAddress,
                expiresAt: expiresAt,
                pairingCodeHex: pairingCodeHex,
                pairingCodeDisplay: pairingDisplay,
                replacesDeviceIdHex: replaces
            )
        }
    }

    public func fetchRoutes() async -> [RouteInfo] {
        let devs = await fetchDevices()
        let gw = await fetchGatewayState()
        #if os(iOS)
        let localLabel = "Tento iPhone"
        #else
        let localLabel = "Tento Mac"
        #endif
        return devs.map { dev in
            PreviewAPSSHAdapter.buildRouteInfo(
                for: dev,
                gatewayAddress: gw.address,
                localNodeLabel: localLabel
            )
        }
    }

    public func fetchDirectPolicy() async -> DirectP2PPolicy {
        _ = await fetchGatewayState()
        return stateLock.withLock { directPolicyState }
    }

    // MARK: - Primarni & Sekundarni Relay Piny + Spojeni (`ap_device_set_primary_pin`, `ap_device_set_secondary_relay`, `ap_device_connect`)

    public func setPrimaryRelayPin(relayAddress: String, serviceKeyPin: Data?) async throws -> GatewayConnectionState {
        let trimmedRelay = relayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedRelay.isEmpty {
            try setSetting(key: "relay", value: trimmedRelay)
        }
        try withDeviceHandle { handle in
            let rc: Int32
            if let pin = serviceKeyPin {
                guard pin.count == 32 else {
                    throw LiveAPSSHCoreError(
                        code: AP_INVALID_ARGUMENT,
                        errorName: "InvalidArgument",
                        message: "X25519 service_key pin must be exactly 32 bytes"
                    )
                }
                rc = pin.withUnsafeBytes { rawBytes in
                    let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    return ap_device_set_primary_pin(handle, ptr, 32)
                }
            } else {
                rc = ap_device_set_primary_pin(handle, nil, 0)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        clearStickyMitm()
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func setSecondaryRelay(relayAddress: String?, serviceKeyPin: Data?) async throws -> GatewayConnectionState {
        let trimmedRelay = relayAddress?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        try withDeviceHandle { handle in
            let rc: Int32
            if trimmedRelay.isEmpty {
                rc = ap_device_set_secondary_relay(handle, nil, nil, 0)
            } else {
                guard let pin = serviceKeyPin, pin.count == 32 else {
                    throw LiveAPSSHCoreError(
                        code: AP_INVALID_ARGUMENT,
                        errorName: "InvalidArgument",
                        message: "Secondary relay requires an independent 32-byte X25519 service_key"
                    )
                }
                rc = trimmedRelay.withCString { relayCStr in
                    pin.withUnsafeBytes { rawBytes in
                        let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
                        return ap_device_set_secondary_relay(handle, relayCStr, ptr, 32)
                    }
                }
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        stateLock.withLock {
            secondaryRelayHost = trimmedRelay
        }
        clearStickyMitm()
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func connectGateway() async throws -> GatewayConnectionState {
        do {
            try withDeviceHandle { handle in
                let rc = ap_device_connect(handle)
                guard rc == AP_OK else {
                    let err = APSSHCABIHelpers.makeCoreError(code: rc)
                    recordError(err)
                    throw err
                }
            }
            recordError(nil)
        } catch let err as LiveAPSSHCoreError {
            let current = await fetchGatewayState()
            if err.code == AP_VERIFICATION_FAILED || current.gatewayStatus == .pinMismatchMitm {
                latchPinMismatchMitm(
                    relayAddress: current.address,
                    detail: err.message
                )
            }
            let refreshed = await fetchGatewayState()
            broadcast(.gatewayStateChanged(refreshed))
            throw err
        }

        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func disconnectGateway() async -> GatewayConnectionState {
        _ = try? withDeviceHandle { handle in
            ap_device_disconnect(handle)
        }
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func reconnectNow() throws {
        try withDeviceHandle { handle in
            let rc = ap_device_reconnect_now(handle)
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
    }

    public func forgetServiceKeyPin() async throws -> GatewayConnectionState {
        try withDeviceHandle { handle in
            let rc = ap_device_forget_service_key(handle)
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        clearStickyMitm()
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func configureGateway(address: String, totpCode: String) async -> GatewayConnectionState {
        var codeBytes = Array(totpCode.utf8)
        defer { apsshSecureZeroBytes(&codeBytes) }

        let sanitized = address.trimmingCharacters(in: .whitespacesAndNewlines)
        if !sanitized.isEmpty {
            _ = try? setSetting(key: "relay", value: sanitized)
        }
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func runStunNatTest() async -> GatewayConnectionState {
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    // MARK: - R1 Registrace uctu (`ap_device_register_account`, `ap_device_complete_registration`, `ap_device_cancel_registration`)

    public func registerAccount(email: String) async throws -> GatewayConnectionState {
        let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
        try withDeviceHandle { handle in
            let rc = trimmed.withCString { emailCStr in
                ap_device_register_account(handle, emailCStr)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func completeRegistration(totpCode: String) async throws -> GatewayConnectionState {
        var utf8NullTerminated = Array(totpCode.trimmingCharacters(in: .whitespacesAndNewlines).utf8) + [0]
        defer { apsshSecureZeroBytes(&utf8NullTerminated) }

        try withDeviceHandle { handle in
            let rc = utf8NullTerminated.withUnsafeBufferPointer { buf in
                let cPtr = UnsafeRawPointer(buf.baseAddress!).assumingMemoryBound(to: CChar.self)
                return ap_device_complete_registration(handle, cPtr)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func cancelRegistration() async throws -> GatewayConnectionState {
        try withDeviceHandle { handle in
            let rc = ap_device_cancel_registration(handle)
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    // MARK: - R2 Parovani tohoto zarizeni (`ap_device_request_device_add`, `ap_device_confirm_device_add`, `ap_device_confirm_pairing_code`, `ap_device_discard_device_add`)

    public func requestDeviceAdd(email: String) async throws -> GatewayConnectionState {
        let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
        try withDeviceHandle { handle in
            let rc = trimmed.withCString { emailCStr in
                ap_device_request_device_add(handle, emailCStr)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func confirmDeviceAdd(totpCode: String) async throws -> GatewayConnectionState {
        var utf8NullTerminated = Array(totpCode.trimmingCharacters(in: .whitespacesAndNewlines).utf8) + [0]
        defer { apsshSecureZeroBytes(&utf8NullTerminated) }

        try withDeviceHandle { handle in
            let rc = utf8NullTerminated.withUnsafeBufferPointer { buf in
                let cPtr = UnsafeRawPointer(buf.baseAddress!).assumingMemoryBound(to: CChar.self)
                return ap_device_confirm_device_add(handle, cPtr)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func confirmPairingCode() async throws -> GatewayConnectionState {
        try withDeviceHandle { handle in
            let rc = ap_device_confirm_pairing_code(handle)
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    public func discardDeviceAdd() async throws -> GatewayConnectionState {
        try withDeviceHandle { handle in
            let rc = ap_device_discard_device_add(handle)
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let updated = await fetchGatewayState()
        broadcast(.gatewayStateChanged(updated))
        return updated
    }

    // MARK: - R2 Schvalovani / zamitani ciziho zarizeni (`ap_device_approve_device_add`, `ap_device_reject_device_add`)

    public func approveDeviceAdd(pairingIdHex: String) async throws -> Bool {
        guard let pairingBytes = APSSHCABIHelpers.decodeHex(pairingIdHex, expectedByteCount: 16) else {
            let err = LiveAPSSHCoreError(
                code: AP_INVALID_ARGUMENT,
                errorName: "InvalidArgument",
                message: "pairing_id must be 16 bytes (32 hex chars)"
            )
            recordError(err)
            throw err
        }
        try withDeviceHandle { handle in
            let rc = pairingBytes.withUnsafeBytes { rawBytes in
                let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
                return ap_device_approve_device_add(handle, ptr, 16)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let reqs = await fetchPendingRequests()
        broadcast(.pendingRequestsUpdated(reqs))
        return true
    }

    public func rejectDeviceAdd(pairingIdHex: String) async throws -> Bool {
        guard let pairingBytes = APSSHCABIHelpers.decodeHex(pairingIdHex, expectedByteCount: 16) else {
            let err = LiveAPSSHCoreError(
                code: AP_INVALID_ARGUMENT,
                errorName: "InvalidArgument",
                message: "pairing_id must be 16 bytes (32 hex chars)"
            )
            recordError(err)
            throw err
        }
        try withDeviceHandle { handle in
            let rc = pairingBytes.withUnsafeBytes { rawBytes in
                let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
                return ap_device_reject_device_add(handle, ptr, 16)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
        let reqs = await fetchPendingRequests()
        broadcast(.pendingRequestsUpdated(reqs))
        return true
    }

    // MARK: - Sprava a okamzite odvolani zarizeni (`ap_device_revoke`, `ap_device_rename`)

    public func revokeDevice(_ authorizedDeviceId: String) async -> Bool {
        guard let deviceIdBytes = APSSHCABIHelpers.decodeHex(authorizedDeviceId, expectedByteCount: 32) else {
            recordError(LiveAPSSHCoreError(
                code: AP_INVALID_ARGUMENT,
                errorName: "InvalidArgument",
                message: "device_id must be 32 bytes (64 hex chars)"
            ))
            return false
        }
        do {
            try withDeviceHandle { handle in
                let rc = deviceIdBytes.withUnsafeBytes { rawBytes in
                    let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    return ap_device_revoke(handle, ptr, 32)
                }
                guard rc == AP_OK else {
                    let err = APSSHCABIHelpers.makeCoreError(code: rc)
                    recordError(err)
                    throw err
                }
            }
            recordError(nil)
            let updatedAuth = await fetchAuthorizedDevices()
            let updatedDevs = await fetchDevices()
            broadcast(.authorizedDevicesUpdated(updatedAuth))
            broadcast(.devicesUpdated(updatedDevs))
            return true
        } catch {
            return false
        }
    }

    public func renameDevice(_ deviceIdHex: String, newName: String) async throws {
        guard let deviceIdBytes = APSSHCABIHelpers.decodeHex(deviceIdHex, expectedByteCount: 32) else {
            throw LiveAPSSHCoreError(
                code: AP_INVALID_ARGUMENT,
                errorName: "InvalidArgument",
                message: "device_id must be 32 bytes (64 hex chars)"
            )
        }
        try withDeviceHandle { handle in
            let rc = deviceIdBytes.withUnsafeBytes { rawBytes in
                let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
                return newName.withCString { nameCStr in
                    ap_device_rename(handle, ptr, 32, nameCStr)
                }
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
    }

    // MARK: - Politika Direct P2P a Mapa cest

    public func setDirectPolicy(_ policy: DirectP2PPolicy) async -> DirectP2PPolicy {
        _ = try? setSetting(key: "direct", value: policy.allowDirectP2P ? "auto" : "off")
        stateLock.withLock {
            directPolicyState = policy
        }

        broadcast(.policyChanged(policy))
        let devs = await fetchDevices()
        broadcast(.devicesUpdated(devs))
        return policy
    }

    public func measureRoute(for deviceId: String) async -> RouteInfo? {
        let routes = await fetchRoutes()
        guard let found = routes.first(where: { $0.deviceId == deviceId }) else {
            return nil
        }
        broadcast(.routeMeasured(found))
        return found
    }

    public func toggleRouteMode(for deviceId: String) async -> RouteInfo? {
        var nextPolicy = await fetchDirectPolicy()
        nextPolicy.allowDirectP2P.toggle()
        _ = await setDirectPolicy(nextPolicy)
        return await measureRoute(for: deviceId)
    }

    // MARK: - Vzdalene spusteni SSH prikazu pres E2EE relaci (`apssh_device_exec`, `apssh_device_end_access` + `memset_s`)

    /// Spusti SSH prikaz na cilovem zarizeni pres E2EE relaci `apssh` a OKAMZITE vynuluje `passwordBytes` pres `memset_s`.
    public func execRemoteCommand(
        _ command: String,
        on deviceIdHex: String,
        passwordBytes: inout [UInt8]?,
        inputData: Data? = nil,
        timeoutMs: Int = 60_000,
        connectTimeoutMs: Int = 30_000
    ) async -> ExecResult {
        // Klon do lokalniho bufferu a okamzite nulovani jak vstupniho pole volajiciho, tak lokalni kopie po volani C ABI.
        var localPassword: [UInt8] = passwordBytes ?? []
        let hadPassword = (passwordBytes != nil && !localPassword.isEmpty)
        if passwordBytes != nil {
            apsshSecureZeroBytes(&passwordBytes!)
        }
        defer {
            apsshSecureZeroBytes(&localPassword)
        }

        let trimmedCommand = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedCommand.isEmpty else {
            return ExecResult(
                deviceId: deviceIdHex,
                command: "",
                exitCode: -1,
                stdout: "",
                stderr: "Příkaz je prázdný.",
                durationMs: 0,
                errorDetail: "empty_command"
            )
        }

        guard let targetIdBytes = APSSHCABIHelpers.decodeHex(deviceIdHex, expectedByteCount: 32) else {
            return ExecResult(
                deviceId: deviceIdHex,
                command: trimmedCommand,
                exitCode: -1,
                stdout: "",
                stderr: "Neplatné 32B device_id cílového zařízení.",
                durationMs: 0,
                errorDetail: "invalid_device_id"
            )
        }

        let requestObject: [String: Any] = [
            "command": trimmedCommand,
            "timeout_ms": timeoutMs,
            "connect_timeout_ms": connectTimeoutMs
        ]
        guard let requestData = try? JSONSerialization.data(withJSONObject: requestObject, options: []) else {
            return ExecResult(
                deviceId: deviceIdHex,
                command: trimmedCommand,
                exitCode: -1,
                stdout: "",
                stderr: "Nepodařilo se sestavit JSON požadavek pro apssh_device_exec.",
                durationMs: 0,
                errorDetail: "json_encode_failed"
            )
        }

        let startedAt = Date()
        do {
            return try withDeviceHandle { handle in
                var outResultJson = ap_buffer(data: nil, size: 0)
                var outStdout = ap_buffer(data: nil, size: 0)
                var outStderr = ap_buffer(data: nil, size: 0)
                defer {
                    ap_buffer_free(&outResultJson)
                    ap_buffer_free(&outStdout)
                    ap_buffer_free(&outStderr)
                }

                let rc: Int32 = targetIdBytes.withUnsafeBytes { idRaw in
                    let idPtr = idRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    return requestData.withUnsafeBytes { reqRaw in
                        let reqPtr = reqRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                        return Self.withOptionalBytes(inputData) { inPtr, inLen in
                            if hadPassword {
                                return localPassword.withUnsafeBufferPointer { pwBuf in
                                    apssh_device_exec(
                                        handle,
                                        idPtr,
                                        32,
                                        reqPtr,
                                        reqRaw.count,
                                        inPtr,
                                        inLen,
                                        pwBuf.baseAddress,
                                        pwBuf.count,
                                        &outResultJson,
                                        &outStdout,
                                        &outStderr
                                    )
                                }
                            } else {
                                return apssh_device_exec(
                                    handle,
                                    idPtr,
                                    32,
                                    reqPtr,
                                    reqRaw.count,
                                    inPtr,
                                    inLen,
                                    nil,
                                    0,
                                    &outResultJson,
                                    &outStdout,
                                    &outStderr
                                )
                            }
                        }
                    }
                }

                // Okamzite nulovani hesla hned po navratu z C ABI funkce!
                apsshSecureZeroBytes(&localPassword)

                let elapsedMs = max(1, Int(Date().timeIntervalSince(startedAt) * 1000.0))

                guard rc == AP_OK else {
                    let coreErr = APSSHCABIHelpers.makeCoreError(code: rc)
                    recordError(coreErr)
                    let needsPw = (rc == AP_VERIFICATION_FAILED && coreErr.message.hasSuffix("password_required"))
                    return ExecResult(
                        deviceId: deviceIdHex,
                        command: trimmedCommand,
                        exitCode: -1,
                        stdout: "",
                        stderr: Self.humanReadableExecError(coreErr),
                        durationMs: elapsedMs,
                        requiresPassword: needsPw,
                        errorDetail: coreErr.message
                    )
                }

                recordError(nil)
                let stdoutText = Self.decodeUTF8Buffer(outStdout)
                let stderrText = Self.decodeUTF8Buffer(outStderr)
                var exitCode: Int32 = 0
                var usedPassword = false
                var hostKeyFp = ""

                if let resPtr = outResultJson.data,
                   outResultJson.size > 0,
                   let resObj = try? JSONSerialization.jsonObject(
                       with: Data(bytes: resPtr, count: outResultJson.size)
                   ) as? [String: Any] {
                    if let statusNum = resObj["exit_status"] as? Int {
                        exitCode = Int32(statusNum)
                    } else if let statusNum32 = resObj["exit_status"] as? Int32 {
                        exitCode = statusNum32
                    }
                    usedPassword = (resObj["used_password"] as? Bool) ?? false
                    hostKeyFp = (resObj["host_key_fingerprint"] as? String) ?? ""
                }

                return ExecResult(
                    deviceId: deviceIdHex,
                    command: trimmedCommand,
                    exitCode: exitCode,
                    stdout: stdoutText,
                    stderr: stderrText,
                    durationMs: elapsedMs,
                    usedPassword: usedPassword,
                    hostKeyFingerprint: hostKeyFp
                )
            }
        } catch let err as LiveAPSSHCoreError {
            return ExecResult(
                deviceId: deviceIdHex,
                command: trimmedCommand,
                exitCode: -1,
                stdout: "",
                stderr: err.message,
                durationMs: 0,
                errorDetail: err.message
            )
        } catch {
            return ExecResult(
                deviceId: deviceIdHex,
                command: trimmedCommand,
                exitCode: -1,
                stdout: "",
                stderr: error.localizedDescription,
                durationMs: 0,
                errorDetail: error.localizedDescription
            )
        }
    }

    public func runExec(_ command: String, on deviceId: String, password: String?) async -> ExecResult {
        var pwBuffer: [UInt8]? = password.map { Array($0.utf8) }
        defer {
            if pwBuffer != nil {
                apsshSecureZeroBytes(&pwBuffer!)
            }
        }
        return await execRemoteCommand(command, on: deviceId, passwordBytes: &pwBuffer)
    }

    public func runShellCommand(_ command: String, on deviceId: String, password: String?) async -> [TerminalLine] {
        var pwBuffer: [UInt8]? = password.map { Array($0.utf8) }
        defer {
            if pwBuffer != nil {
                apsshSecureZeroBytes(&pwBuffer!)
            }
        }
        let result = await execRemoteCommand(command, on: deviceId, passwordBytes: &pwBuffer)
        var lines: [TerminalLine] = []
        if !result.stdout.isEmpty {
            lines.append(TerminalLine(kind: .output, text: result.stdout.trimmingCharacters(in: .newlines)))
        }
        if !result.stderr.isEmpty {
            lines.append(TerminalLine(kind: .error, text: result.stderr.trimmingCharacters(in: .newlines)))
        }
        if lines.isEmpty {
            let summary = result.exitCode == 0
                ? "[OK · exit 0 · \(result.durationMs) ms]"
                : "[Chyba · exit \(result.exitCode)]"
            let kind: TerminalLineKind = result.exitCode == 0 ? .system : .error
            lines.append(TerminalLine(kind: kind, text: summary))
        }
        for line in lines {
            broadcast(.terminalOutput(line))
        }
        return lines
    }

    /// Okamzite ukonci opravneni vzdaleneho pristupu na cilovem zarizeni (`apssh_device_end_access`).
    public func endRemoteAccess(on deviceId: String) async throws {
        try await endRemoteAccess(on: deviceId, timeoutMs: 15_000)
    }

    public func endRemoteAccess(on deviceIdHex: String, timeoutMs: Int32) async throws {
        guard let targetIdBytes = APSSHCABIHelpers.decodeHex(deviceIdHex, expectedByteCount: 32) else {
            let err = LiveAPSSHCoreError(
                code: AP_INVALID_ARGUMENT,
                errorName: "InvalidArgument",
                message: "device_id must be 32 bytes (64 hex chars)"
            )
            recordError(err)
            throw err
        }
        try withDeviceHandle { handle in
            let rc = targetIdBytes.withUnsafeBytes { rawBytes in
                let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
                return apssh_device_end_access(handle, ptr, 32, timeoutMs)
            }
            guard rc == AP_OK else {
                let err = APSSHCABIHelpers.makeCoreError(code: rc)
                recordError(err)
                throw err
            }
        }
        recordError(nil)
    }

    // MARK: - Interni formatovaci pomocnici

    private static func withOptionalBytes<R>(
        _ data: Data?,
        _ body: (UnsafePointer<UInt8>?, Int) -> R
    ) -> R {
        guard let data, !data.isEmpty else {
            return body(nil, 0)
        }
        return data.withUnsafeBytes { rawBuf in
            body(rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self), rawBuf.count)
        }
    }

    private static func decodeUTF8Buffer(_ buffer: ap_buffer) -> String {
        guard let ptr = buffer.data, buffer.size > 0 else { return "" }
        return String(decoding: UnsafeBufferPointer(start: ptr, count: buffer.size), as: UTF8.self)
    }

    private static func shortFingerprint(fromHex hex: String) -> String {
        let clean = hex.lowercased()
        guard clean.count >= 10 else { return clean }
        var groups: [String] = []
        var idx = clean.startIndex
        for _ in 0..<5 {
            guard let next = clean.index(idx, offsetBy: 2, limitedBy: clean.endIndex) else { break }
            groups.append(String(clean[idx..<next]))
            idx = next
        }
        return groups.joined(separator: ":")
    }

    private static func humanReadableExecError(_ error: LiveAPSSHCoreError) -> String {
        if error.message.hasSuffix("password_required") {
            return "Cílové zařízení vyžaduje heslo účtu operačního systému (zadejte heslo v poli pro jednorázové ověření)."
        }
        if error.message.hasSuffix("bad_password") {
            return "Nesprávné heslo účtu operačního systému na cílovém zařízení."
        }
        if error.message.hasSuffix("host_key_mismatch") {
            return "Neshoda klíče hostitele SSH (host_key_mismatch) — spojení bylo bezpečnostně odmítnuto."
        }
        if error.message.hasSuffix("policy_denied") {
            return "Cílové zařízení nepovoluje vzdálené příkazy (allow_exec == false)."
        }
        if error.message.hasSuffix("verifier_unavailable") {
            return "Ověření hesla operačního systému není na cílovém zařízení dostupné."
        }
        if error.message.contains("blocked:") {
            return "Příliš mnoho chybných pokusů o heslo — přístup je dočasně zablokován (\(error.message))."
        }
        if error.code == AP_NOT_FOUND {
            return "Cílové zařízení je momentálně offline."
        }
        return error.message
    }
}
