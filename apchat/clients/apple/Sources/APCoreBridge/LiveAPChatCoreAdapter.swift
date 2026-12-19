import Foundation
import Darwin
import CAPChatV2

// MARK: - Live APChat v2 C-ABI Error & Config

public struct LiveAPChatCoreError: Error, Sendable, Equatable, CustomStringConvertible {
    public let code: Int32
    public let message: String
    public let structuredError: APStructuredCoreError?

    public init(code: Int32, message: String, structuredError: APStructuredCoreError? = nil) {
        self.code = code
        self.message = message
        self.structuredError = structuredError
    }

    public var description: String {
        "LiveAPChatCoreError(code: \(code), message: \(message))"
    }
}

public struct LiveAPChatCoreConfig: Sendable, Equatable {
    public let storeDir: String
    public let masterKeyHex: String
    public let deviceKeysHex: String?
    public let selfUserFpHex: String?
    public let bigBlobRateBytesPerSec: UInt64?
    public let bigBlobBurstBytes: UInt64?

    public init(
        storeDir: String,
        masterKeyHex: String,
        deviceKeysHex: String? = nil,
        selfUserFpHex: String? = nil,
        bigBlobRateBytesPerSec: UInt64? = nil,
        bigBlobBurstBytes: UInt64? = nil
    ) {
        self.storeDir = storeDir
        self.masterKeyHex = masterKeyHex
        self.deviceKeysHex = deviceKeysHex
        self.selfUserFpHex = selfUserFpHex
        self.bigBlobRateBytesPerSec = bigBlobRateBytesPerSec
        self.bigBlobBurstBytes = bigBlobBurstBytes
    }
}

// MARK: - Streaming Random-Access Blob Reader (Zero-Plaintext on Disk)

public final class LiveBlobReader: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?

    internal init(handle: OpaquePointer) {
        self.handle = handle
    }

    deinit {
        close()
    }

    public func read(at offset: UInt64, maxLength: Int) throws -> Data {
        guard maxLength >= 0 else {
            throw LiveAPChatCoreError(code: AP_INVALID_ARGUMENT, message: "maxLength must be non-negative")
        }
        if maxLength == 0 { return Data() }

        lock.lock()
        defer { lock.unlock() }
        guard let handle else {
            throw LiveAPChatCoreError(code: AP_INVALID_ARGUMENT, message: "blob reader is closed")
        }

        var buffer = Data(count: maxLength)
        var bytesRead: Int = 0
        let rc: Int32 = buffer.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return AP_INVALID_ARGUMENT
            }
            return apchat_v2_blob_reader_read_at(handle, offset, base, maxLength, &bytesRead)
        }
        guard rc == AP_OK else {
            throw LiveAPChatCoreAdapter.makeLastError(code: rc)
        }
        if bytesRead < maxLength {
            buffer.removeSubrange(bytesRead..<maxLength)
        }
        return buffer
    }

    public func close() {
        lock.lock()
        let h = handle
        handle = nil
        lock.unlock()
        if let h {
            apchat_v2_blob_reader_close(h)
        }
    }
}

// MARK: - Wake Callback Trampoline (Zero Polling, C Function Pointer Bridge)

private final class WakeCallbackBox: @unchecked Sendable {
    private let lock = NSLock()
    private var handler: (@Sendable () -> Void)?

    func set(_ newHandler: (@Sendable () -> Void)?) {
        lock.lock()
        handler = newHandler
        lock.unlock()
    }

    func fire() {
        lock.lock()
        let cb = handler
        lock.unlock()
        cb?()
    }
}

private func apchatV2WakeTrampoline(_ ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    let box = Unmanaged<WakeCallbackBox>.fromOpaque(ctx).takeUnretainedValue()
    box.fire()
}

// MARK: - Live APChatCorePort Adapter (libapchat_v2.dylib, ZERO TOTP symbols)

/// Native Swift adapter wired directly to `libapchat_v2.dylib` (`apchat_c_v2.h`).
/// ISOLATION: Imports ONLY `CAPChatV2`, NEVER `CAPChatTotp`.
public final class LiveAPChatCoreAdapter: APChatCorePort, @unchecked Sendable {
    private let lock = NSLock()
    private var service: OpaquePointer?
    private let wakeBox = WakeCallbackBox()
    private var retainedWakePtr: UnsafeMutableRawPointer?
    private var isClosed: Bool = false

    private var selfDeviceIdHex: String = ""
    private var selfUserFpHex: String = ""
    private var lastCoreError: LiveAPChatCoreError?

    // Stav primarniho / sekundarniho relaye pro gatewayState()
    private var primaryRelayAddress: String = "apchat-v2"
    private var secondaryRelayAddress: String?
    private var activeRelayIsSecondary: Bool = false
    private var lastMeasuredLatencyMs: Int = 0

    // Local-only UI state not persisted in C++ v2 store yet
    private var currentCall: APActiveCall?
    private var pendingPairingSessions: [String: APPairingSession] = [:]
    private var remindersByConversation: [String: [APReminder]] = [:]
    private var notificationPreferences: APNotificationPreferences = .default

    /// Last C ABI error encountered by non-throwing `APChatCorePort` bridge methods.
    public var lastError: LiveAPChatCoreError? {
        lock.lock()
        defer { lock.unlock() }
        return lastCoreError
    }

    public static var apiVersion: UInt32 {
        apchat_v2_api_version()
    }

    public init(config: LiveAPChatCoreConfig) throws {
        var payload: [String: Any] = [
            "store_dir": config.storeDir,
            "master_key_hex": config.masterKeyHex
        ]
        if let deviceKeysHex = config.deviceKeysHex {
            payload["device_keys_hex"] = deviceKeysHex
        }
        if let selfUserFpHex = config.selfUserFpHex {
            payload["self_user_fp_hex"] = selfUserFpHex
        }
        if let rate = config.bigBlobRateBytesPerSec {
            payload["big_blob_rate_bytes_per_sec"] = rate
        }
        if let burst = config.bigBlobBurstBytes {
            payload["big_blob_burst_bytes"] = burst
        }

        var jsonData = try JSONSerialization.data(withJSONObject: payload, options: [])
        defer { Self.secureZero(&jsonData) }

        var outService: OpaquePointer?
        let openRc: Int32 = jsonData.withUnsafeBytes { rawBuf in
            let ptr = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self)
            return apchat_v2_open(ptr, rawBuf.count, &outService)
        }
        guard openRc == AP_OK, let opened = outService else {
            throw Self.makeLastError(code: openRc)
        }

        let startRc = apchat_v2_start(opened)
        guard startRc == AP_OK else {
            let err = Self.makeLastError(code: startRc)
            apchat_v2_free(opened)
            throw err
        }

        self.service = opened

        if let selfData = try? snapshotJSON(kind: "self"),
           let obj = try? JSONSerialization.jsonObject(with: selfData) as? [String: Any] {
            self.selfDeviceIdHex = (obj["device_id"] as? String) ?? ""
            self.selfUserFpHex = (obj["user_fp"] as? String) ?? ""
        }
    }

    deinit {
        lock.lock()
        let svc = service
        let wakePtr = retainedWakePtr
        service = nil
        retainedWakePtr = nil
        isClosed = true
        wakeBox.set(nil)
        lock.unlock()

        if let svc {
            _ = apchat_v2_set_wake_callback(svc, nil, nil)
            _ = apchat_v2_close(svc)
            apchat_v2_free(svc)
        }
        // Released exclusively in deinit AFTER apchat_v2_close + apchat_v2_free have joined the actor thread.
        if let wakePtr {
            Unmanaged<WakeCallbackBox>.fromOpaque(wakePtr).release()
        }
    }

    // MARK: - Lifecycle & Raw C-ABI Helpers

    public var isDeviceRegistered: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !selfDeviceIdHex.isEmpty
    }

    public func close() throws {
        lock.lock()
        guard let svc = service, !isClosed else {
            lock.unlock()
            return
        }
        isClosed = true
        wakeBox.set(nil)
        _ = apchat_v2_set_wake_callback(svc, nil, nil)
        lock.unlock()

        let rc = apchat_v2_close(svc)
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
    }

    public func onForegroundOrThrow() throws {
        let svc = try requireService()
        let rc = apchat_v2_on_foreground(svc)
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
    }

    public func onBackgroundOrThrow() throws {
        let svc = try requireService()
        let rc = apchat_v2_on_background(svc)
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
    }

    public func onNetworkChangedOrThrow() throws {
        let svc = try requireService()
        let rc = apchat_v2_on_network_changed(svc)
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
    }

    public func onForeground() {
        do {
            try onForegroundOrThrow()
            recordError(nil)
        } catch let err as LiveAPChatCoreError {
            recordError(err)
        } catch {
            recordError(LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription))
        }
    }

    public func onBackground() {
        do {
            try onBackgroundOrThrow()
            recordError(nil)
        } catch let err as LiveAPChatCoreError {
            recordError(err)
        } catch {
            recordError(LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription))
        }
    }

    public func onNetworkChanged() {
        do {
            try onNetworkChangedOrThrow()
            recordError(nil)
        } catch let err as LiveAPChatCoreError {
            recordError(err)
        } catch {
            recordError(LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription))
        }
    }

    public func onPushWake(budgetMs: UInt32) throws {
        let svc = try requireService()
        let rc = apchat_v2_on_push_wake(svc, budgetMs)
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
    }

    public func snapshotJSON(kind: String, params: [String: Any]? = nil) throws -> Data {
        let svc = try requireService()
        let paramsData: Data? = try params.map { try JSONSerialization.data(withJSONObject: $0, options: []) }

        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }

        let rc: Int32 = kind.withCString { kindPtr in
            if let paramsData, !paramsData.isEmpty {
                return paramsData.withUnsafeBytes { rawBuf in
                    let ptr = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self)
                    return apchat_v2_snapshot(svc, kindPtr, ptr, rawBuf.count, &buf)
                }
            } else {
                return apchat_v2_snapshot(svc, kindPtr, nil, 0, &buf)
            }
        }
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
        return Self.copyBuffer(buf)
    }

    @discardableResult
    public func dispatchIntentJSON(
        action: String,
        params: [String: Any],
        expectOutput: Bool = true
    ) throws -> Data? {
        let svc = try requireService()
        let paramsData = try JSONSerialization.data(withJSONObject: params, options: [])

        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }

        let rc: Int32 = action.withCString { actionPtr in
            paramsData.withUnsafeBytes { rawBuf in
                let ptr = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self)
                if expectOutput {
                    return apchat_v2_dispatch_intent(svc, actionPtr, ptr, rawBuf.count, &buf)
                } else {
                    return apchat_v2_dispatch_intent(svc, actionPtr, ptr, rawBuf.count, nil)
                }
            }
        }
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
        return expectOutput ? Self.copyBuffer(buf) : nil
    }

    /// Streams an attachment from POSIX file descriptor `fd` in 48 KiB blocks (zero plaintext on disk).
    /// - Important: The C++ core does **NOT** close `fd`; the caller retains ownership and MUST close `fd`.
    public func importBlob(
        fd: Int32,
        conversationIdHex: String,
        mimeHint: String? = nil,
        filename: String? = nil,
        caption: String? = nil
    ) throws -> Data {
        let svc = try requireService()
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }

        let rc: Int32 = conversationIdHex.withCString { convPtr in
            withOptionalCString(mimeHint) { mimePtr in
                withOptionalCString(filename) { filePtr in
                    withOptionalCString(caption) { capPtr in
                        apchat_v2_blob_import_fd(svc, fd, convPtr, mimePtr, filePtr, capPtr, &buf)
                    }
                }
            }
        }
        guard rc == AP_OK else {
            throw Self.makeLastError(code: rc)
        }
        return Self.copyBuffer(buf)
    }

    public func openBlobReader(blobIdHex: String) throws -> LiveBlobReader {
        let svc = try requireService()
        var readerPtr: OpaquePointer?
        let rc = blobIdHex.withCString { bidPtr in
            apchat_v2_blob_reader_open(svc, bidPtr, &readerPtr)
        }
        guard rc == AP_OK, let readerPtr else {
            throw Self.makeLastError(code: rc)
        }
        return LiveBlobReader(handle: readerPtr)
    }

    // MARK: - APChatCorePort

    public func setWakeCallback(_ callback: (@Sendable () -> Void)?) {
        lock.lock()
        defer { lock.unlock() }
        guard let svc = service, !isClosed else {
            return
        }
        wakeBox.set(callback)
        if callback != nil {
            if retainedWakePtr == nil {
                retainedWakePtr = Unmanaged.passRetained(wakeBox).toOpaque()
            }
            _ = apchat_v2_set_wake_callback(svc, apchatV2WakeTrampoline, retainedWakePtr)
        } else {
            // Never release retainedWakePtr here to avoid any race/UAF with an in-flight C callback;
            // retainedWakePtr is released exclusively in deinit after apchat_v2_close + apchat_v2_free.
            _ = apchat_v2_set_wake_callback(svc, nil, nil)
        }
    }

    public func drainEvents() -> [APCoreEvent] {
        guard let svc = try? requireService() else { return [] }
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }

        guard apchat_v2_drain_events(svc, &buf) == AP_OK else { return [] }
        let data = Self.copyBuffer(buf)
        guard !data.isEmpty,
              let array = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }

        var result: [APCoreEvent] = []
        result.reserveCapacity(array.count)
        for item in array {
            guard let eventName = item["event"] as? String else { continue }
            switch eventName {
            case "message_added":
                if let msg = parseStoredMessage(item) {
                    result.append(.messageReceived(msg))
                }
            case "conversation_updated":
                result.append(.conversationsUpdated)
            case "presence_changed":
                let stateStr = (item["state"] as? String) ?? "available"
                let state = APPresenceState(rawValue: stateStr) ?? .available
                result.append(.presenceChanged(contactId: selfUserFpHex, state: state))
            case "scratchpad_updated":
                let convId = (item["conversation_id"] as? String) ?? ""
                let padId = (item["pad_id"] as? String) ?? ""
                let counter = (item["counter"] as? Int) ?? 0
                let conflict = (item["conflict_detected"] as? Bool) ?? false
                result.append(.scratchpadUpdated(APScratchpad(
                    id: padId,
                    conversationId: convId,
                    title: "",
                    content: "",
                    lamportCounter: counter,
                    parentCounter: max(0, counter - 1),
                    hasConcurrentEditConflict: conflict
                )))
            case "contact_updated":
                result.append(.contactsUpdated)
            case "group_updated":
                let groupId = (item["group_id"] as? String) ?? ""
                let version = (item["version"] as? Int) ?? 0
                result.append(.groupsUpdated(groupId: groupId, version: version))
            case "blob_progress":
                let blobId = (item["blob_id"] as? String) ?? ""
                let bytesDone = (item["bytes_done"] as? NSNumber)?.uint64Value ?? 0
                let totalBytes = (item["total_bytes"] as? NSNumber)?.uint64Value ?? 0
                let etaMs = (item["eta_ms"] as? NSNumber)?.uint64Value ?? 0
                result.append(.blobProgress(blobId: blobId, bytesDone: bytesDone, totalBytes: totalBytes, etaMs: etaMs))
            case "lifecycle_changed":
                let state = (item["state"] as? String) ?? ""
                let budgetMs = (item["budget_ms"] as? NSNumber)?.uint32Value ?? 0
                result.append(.lifecycleChanged(state: state, budgetMs: budgetMs))
            default:
                break
            }
        }
        return result
    }

    public func configureRelays(
        primary: String,
        secondary: String? = nil,
        activeIsSecondary: Bool = false,
        latencyMs: Int = 0
    ) {
        lock.lock()
        primaryRelayAddress = primary.isEmpty ? "apchat-v2" : primary
        secondaryRelayAddress = (secondary?.isEmpty == false) ? secondary : nil
        activeRelayIsSecondary = activeIsSecondary && (secondaryRelayAddress != nil)
        lastMeasuredLatencyMs = max(0, latencyMs)
        lock.unlock()
    }

    public func lastStructuredError() -> APStructuredCoreError? {
        lock.lock()
        let recorded = lastCoreError?.structuredError
        lock.unlock()
        return recorded ?? Self.readLastErrorJson()
    }

    public func gatewayState() -> APGatewayState {
        guard let data = try? snapshotJSON(kind: "self"),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (obj["store_open"] as? Bool) == true else {
            return .offline
        }

        lock.lock()
        let primary = primaryRelayAddress
        let secondary = secondaryRelayAddress
        let isSecondary = activeRelayIsSecondary
        let latency = lastMeasuredLatencyMs
        let errCat = lastCoreError?.structuredError?.category.lowercased()
        lock.unlock()

        if errCat == "mitm" || errCat == "network" {
            return .offline
        }
        if isSecondary, let secondary {
            return .failover(latencyMs: latency, primaryRelay: primary, secondaryRelay: secondary)
        }
        return .connected(latencyMs: latency, relayName: primary)
    }

    public func myPresence() -> APPresenceState {
        guard let data = try? snapshotJSON(kind: "self"),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let presence = obj["presence"] as? [String: Any],
              let stateStr = presence["state"] as? String,
              let parsed = APPresenceState(rawValue: stateStr) else {
            return .available
        }
        return parsed
    }

    public func setMyPresence(_ state: APPresenceState) {
        _ = try? dispatchIntentJSON(
            action: "set_presence",
            params: ["state": state.rawValue, "note": ""],
            expectOutput: false
        )
    }

    public func fetchConversations() -> [APConversation] {
        guard let data = try? snapshotJSON(kind: "conversations"),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return arr.compactMap { item -> APConversation? in
            guard let id = item["conversation_id"] as? String else { return nil }
            let kindStr = (item["kind"] as? String) ?? "direct"
            let title = (item["title"] as? String) ?? ""
            let unread = (item["unread_count"] as? Int) ?? 0
            let lastMs = (item["last_sent_at_ms"] as? NSNumber)?.doubleValue ?? 0
            let peerFp = (item["peer_user_fp"] as? String) ?? id

            let kind: APConversationKind
            switch kindStr {
            case "self", "self_notes":
                kind = .selfNotes
            case "group":
                kind = .group(memberCount: 0)
            default:
                kind = .direct(contactId: peerFp)
            }

            return APConversation(
                id: id,
                title: title.isEmpty ? String(id.prefix(12)) : title,
                subtitle: kindStr,
                kind: kind,
                presence: .available,
                unreadCount: unread,
                lastMessagePreview: "",
                lastActivity: Date(timeIntervalSince1970: lastMs / 1000.0)
            )
        }
    }

    public func fetchMessages(conversationId: String) -> [APMessage] {
        guard let data = try? snapshotJSON(
            kind: "history",
            params: ["conversation_id": conversationId, "limit": 200]
        ),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let msgs = obj["messages"] as? [[String: Any]] else {
            return []
        }
        return msgs.compactMap { parseStoredMessage($0) }
    }

    public func sendMessageOrThrow(conversationId: String, text: String, isQuickAck: Bool) throws -> APMessage {
        guard let outData = try dispatchIntentJSON(
            action: "send_text",
            params: ["conversation_id": conversationId, "text": text],
            expectOutput: true
        ),
              let obj = try JSONSerialization.jsonObject(with: outData) as? [String: Any],
              let parsed = parseStoredMessage(obj, overrideQuickAck: isQuickAck, forceOutgoing: true) else {
            throw LiveAPChatCoreError(code: AP_FORMAT, message: "send_text returned invalid JSON payload")
        }
        recordError(nil)
        return parsed
    }

    public func sendMessage(conversationId: String, text: String, isQuickAck: Bool) -> APMessage {
        do {
            return try sendMessageOrThrow(conversationId: conversationId, text: text, isQuickAck: isQuickAck)
        } catch let err as LiveAPChatCoreError {
            recordError(err)
            return APMessage(
                id: "",
                conversationId: conversationId,
                senderName: "Já",
                isOutgoing: true,
                body: "",
                sentAt: Date(),
                isQuickAck: isQuickAck,
                isSignedVerified: false
            )
        } catch {
            recordError(LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription))
            return APMessage(
                id: "",
                conversationId: conversationId,
                senderName: "Já",
                isOutgoing: true,
                body: "",
                sentAt: Date(),
                isQuickAck: isQuickAck,
                isSignedVerified: false
            )
        }
    }

    public func acceptBigTransfer(conversationId: String, messageId: String) -> APMessage? {
        nil
    }

    public func fetchScratchpads(conversationId: String) -> [APScratchpad] {
        guard let data = try? snapshotJSON(
            kind: "scratchpads",
            params: ["conversation_id": conversationId]
        ),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return arr.compactMap { parseScratchpad($0) }
    }

    public func createScratchpadOrThrow(conversationId: String, title: String) throws -> APScratchpad {
        let padId = Self.randomHex(byteCount: 16)
        guard let outData = try dispatchIntentJSON(
            action: "scratchpad_commit",
            params: [
                "conversation_id": conversationId,
                "pad_id": padId,
                "title": title,
                "body": ""
            ],
            expectOutput: true
        ),
              let obj = try JSONSerialization.jsonObject(with: outData) as? [String: Any],
              let parsed = parseScratchpad(obj) else {
            throw LiveAPChatCoreError(code: AP_FORMAT, message: "scratchpad_commit returned invalid JSON payload")
        }
        recordError(nil)
        return parsed
    }

    public func createScratchpad(conversationId: String, title: String) -> APScratchpad {
        do {
            return try createScratchpadOrThrow(conversationId: conversationId, title: title)
        } catch let err as LiveAPChatCoreError {
            recordError(err)
            return APScratchpad(
                id: "",
                conversationId: conversationId,
                title: "",
                content: "",
                lamportCounter: 0,
                parentCounter: 0
            )
        } catch {
            recordError(LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription))
            return APScratchpad(
                id: "",
                conversationId: conversationId,
                title: "",
                content: "",
                lamportCounter: 0,
                parentCounter: 0
            )
        }
    }

    public func renameScratchpad(conversationId: String, padId: String, newTitle: String) -> APScratchpad? {
        let existingBody = fetchScratchpads(conversationId: conversationId)
            .first(where: { $0.id == padId })?.content ?? ""
        return commitScratchpadInternal(
            conversationId: conversationId,
            padId: padId,
            title: newTitle,
            body: existingBody
        )
    }

    public func commitScratchpadWordBoundary(
        conversationId: String,
        padId: String,
        newContent: String
    ) -> APScratchpad? {
        let existingTitle = fetchScratchpads(conversationId: conversationId)
            .first(where: { $0.id == padId })?.title ?? ""
        return commitScratchpadInternal(
            conversationId: conversationId,
            padId: padId,
            title: existingTitle,
            body: newContent
        )
    }

    public func fetchContacts() -> [APContact] {
        guard let data = try? snapshotJSON(kind: "contacts"),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return arr.compactMap { item -> APContact? in
            guard let userFp = item["user_fp"] as? String else { return nil }
            let displayName = (item["display_name"] as? String) ?? ""
            let visStr = (item["visibility"] as? String) ?? "visible"
            let visibility: APContactVisibility = (visStr == "invisible") ? .invisible : .visible
            let notifyOnline = (item["notify_online"] as? Bool) ?? false
            let lastSeenMs = (item["last_seen_ms"] as? NSNumber)?.doubleValue ?? 0
            let attrsDict = (item["custom_attrs"] as? [String: String]) ?? [:]

            let company = attrsDict["company"] ?? ""
            let nickname = attrsDict["nickname"] ?? displayName
            let email = attrsDict["email"] ?? ""
            let primaryPhone = attrsDict["primary_phone"] ?? ""
            let secondaryPhone = attrsDict["secondary_phone"] ?? ""

            let reservedKeys: Set<String> = ["company", "nickname", "email", "primary_phone", "secondary_phone"]
            let customAttrs = attrsDict
                .filter { !reservedKeys.contains($0.key) }
                .sorted { $0.key < $1.key }
                .map { APCustomAttribute(id: "\(userFp):\($0.key)", key: $0.key, value: $0.value) }

            let nameParts = displayName.split(separator: " ", maxSplits: 1).map(String.init)
            let firstName = nameParts.first ?? displayName
            let lastName = nameParts.count > 1 ? nameParts[1] : ""

            return APContact(
                id: userFp,
                firstName: firstName,
                lastName: lastName,
                company: company,
                nickname: nickname,
                email: email,
                primaryPhone: primaryPhone,
                secondaryPhone: secondaryPhone,
                customAttributes: customAttrs,
                visibility: visibility,
                presence: .available,
                onlineAlertEnabled: notifyOnline,
                lastSeen: lastSeenMs > 0 ? Date(timeIntervalSince1970: lastSeenMs / 1000.0) : nil,
                safetyCode: String(userFp.prefix(16)),
                userFingerprint: userFp
            )
        }
    }

    public func updateContact(_ contact: APContact) {
        _ = try? dispatchIntentJSON(
            action: "upsert_contact",
            params: [
                "user_fp": contact.id,
                "display_name": contact.displayName,
                "visibility": contact.visibility.rawValue,
                "notify_online": contact.onlineAlertEnabled
            ],
            expectOutput: false
        )
        let standardFields: [(String, String)] = [
            ("company", contact.company),
            ("nickname", contact.nickname),
            ("email", contact.email),
            ("primary_phone", contact.primaryPhone),
            ("secondary_phone", contact.secondaryPhone)
        ]
        // Persist even empty values so clearing a field in the UI clears it in C++ storage.
        for (key, value) in standardFields {
            addCustomAttribute(contactId: contact.id, key: key, value: value)
        }
        for attr in contact.customAttributes where !attr.key.isEmpty {
            addCustomAttribute(contactId: contact.id, key: attr.key, value: attr.value)
        }
    }

    public func removeContact(contactId: String) {
        _ = try? dispatchIntentJSON(
            action: "delete_contact",
            params: ["user_fp": contactId],
            expectOutput: false
        )
    }

    public func createGroupConversationOrThrow(title: String, members: [[String: Any]] = []) throws -> APConversation {
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveTitle = cleanTitle.isEmpty ? "Nová skupina" : cleanTitle
        guard let outData = try dispatchIntentJSON(
            action: "create_group",
            params: ["name": effectiveTitle, "members": members],
            expectOutput: true
        ),
              let obj = try JSONSerialization.jsonObject(with: outData) as? [String: Any],
              let groupId = obj["group_id"] as? String else {
            throw LiveAPChatCoreError(code: AP_FORMAT, message: "create_group returned invalid JSON payload")
        }
        let returnedName = (obj["name"] as? String) ?? effectiveTitle
        let returnedMembers = (obj["members"] as? [[String: Any]])?.count ?? max(1, members.count)
        recordError(nil)
        return APConversation(
            id: groupId,
            title: returnedName,
            subtitle: "\(max(1, returnedMembers)) členů · Podepsaný gossip v2",
            kind: .group(memberCount: max(1, returnedMembers)),
            presence: .available,
            unreadCount: 0,
            lastMessagePreview: "",
            lastActivity: Date()
        )
    }

    public func createGroupConversation(title: String, memberCount: Int) -> APConversation {
        do {
            return try createGroupConversationOrThrow(title: title)
        } catch let err as LiveAPChatCoreError {
            recordError(err)
            return APConversation(
                id: "",
                title: title.isEmpty ? "Nová skupina" : title,
                subtitle: "\(max(1, memberCount)) členů · Podepsaný gossip v2",
                kind: .group(memberCount: max(1, memberCount)),
                presence: .available,
                unreadCount: 0,
                lastMessagePreview: "",
                lastActivity: Date()
            )
        } catch {
            recordError(LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription))
            return APConversation(
                id: "",
                title: title.isEmpty ? "Nová skupina" : title,
                subtitle: "\(max(1, memberCount)) členů · Podepsaný gossip v2",
                kind: .group(memberCount: max(1, memberCount)),
                presence: .available,
                unreadCount: 0,
                lastMessagePreview: "",
                lastActivity: Date()
            )
        }
    }

    public func updateContactVisibility(contactId: String, visibility: APContactVisibility) {
        _ = try? dispatchIntentJSON(
            action: "set_contact_visibility",
            params: ["user_fp": contactId, "visible": visibility == .visible],
            expectOutput: false
        )
    }

    public func updateContactOnlineAlert(contactId: String, enabled: Bool) {
        let existing = fetchContacts().first(where: { $0.id == contactId })
        _ = try? dispatchIntentJSON(
            action: "upsert_contact",
            params: [
                "user_fp": contactId,
                "display_name": existing?.displayName ?? "",
                "visibility": (existing?.visibility ?? .visible).rawValue,
                "notify_online": enabled
            ],
            expectOutput: false
        )
    }

    public func addCustomAttribute(contactId: String, key: String, value: String) {
        _ = try? dispatchIntentJSON(
            action: "define_custom_attr",
            params: ["attr_key": key, "label": key, "value_type": "text"],
            expectOutput: false
        )
        _ = try? dispatchIntentJSON(
            action: "set_contact_custom_attr",
            params: ["user_fp": contactId, "attr_key": key, "value": value],
            expectOutput: false
        )
    }

    public func createPairingSession() -> APPairingSession {
        // Pokusime se vytvorit realnou pozvanku pres C ABI `invite_create` (vraci 41zn. Crockford Base32 kod + handle_hex).
        if let outData = try? dispatchIntentJSON(action: "invite_create", params: [:], expectOutput: true),
           let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any],
           let code = obj["code"] as? String,
           let handleHex = obj["handle_hex"] as? String {
            let safetyHex = Self.randomHex(byteCount: 32)
            let session = APPairingSession(
                handleHex: handleHex,
                qrPayload: "apchat://pair/v2?code=\(code)",
                manualCode: code,
                safetyCode: safetyHex,
                proposedName: "",
                alias: "",
                expiresAt: Date().addingTimeInterval(300),
                safetyCodeConfirmed: false
            )
            lock.lock()
            pendingPairingSessions[session.id] = session
            lock.unlock()
            return session
        }

        lock.lock()
        defer { lock.unlock() }
        let fp = Self.randomHex(byteCount: 32)
        let session = APPairingSession(
            handleHex: String(fp.prefix(16)),
            qrPayload: "apchat://pair/v2?fp=\(fp.prefix(16))&exp=300",
            manualCode: "",
            safetyCode: fp,
            proposedName: "",
            alias: "",
            expiresAt: Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        pendingPairingSessions[session.id] = session
        return session
    }

    public func verifyInviteCode(_ code: String) -> APPairingSession? {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let outData = try? dispatchIntentJSON(
            action: "invite_verify",
            params: ["code": trimmed],
            expectOutput: true
        ),
              let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any],
              (obj["valid"] as? Bool) == true,
              let handleHex = obj["handle_hex"] as? String else {
            return nil
        }
        let safetyHex = (obj["safety_code_hex"] as? String) ?? Self.randomHex(byteCount: 32)
        let peerName = (obj["name"] as? String) ?? ""
        let session = APPairingSession(
            handleHex: handleHex,
            qrPayload: "apchat://pair/v2?code=\(trimmed)",
            manualCode: trimmed,
            safetyCode: safetyHex,
            proposedName: peerName,
            alias: "",
            expiresAt: Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        lock.lock()
        pendingPairingSessions[session.id] = session
        lock.unlock()
        return session
    }

    public func rejectPairing(sessionId: String) {
        lock.lock()
        let session = pendingPairingSessions.removeValue(forKey: sessionId)
        lock.unlock()
        let handle = session?.handleHex ?? ""
        if handle.count == 16 {
            _ = try? dispatchIntentJSON(
                action: "invite_reject",
                params: ["handle_hex": handle],
                expectOutput: false
            )
        }
    }

    public func wipeDevice() throws {
        let svc = try requireService()
        let rc = apchat_v2_wipe_device(svc)
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
    }

    public func completePairing(sessionId: String, alias: String) -> APContact? {
        let trimmedAlias = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedAlias.isEmpty else { return nil }

        lock.lock()
        let session = pendingPairingSessions.removeValue(forKey: sessionId)
        lock.unlock()
        guard let session, session.expiresAt > Date() else { return nil }

        let userFp = Self.randomHex(byteCount: 32)
        _ = try? dispatchIntentJSON(
            action: "upsert_contact",
            params: [
                "user_fp": userFp,
                "display_name": trimmedAlias,
                "visibility": "visible",
                "notify_online": false
            ],
            expectOutput: false
        )
        return fetchContacts().first(where: { $0.id == userFp })
    }

    // MARK: - Calls, Reminders & Notification Preferences (Local UI Bridge)

    public func startCall(peerName: String, kind: APCallKind) -> APActiveCall {
        lock.lock()
        defer { lock.unlock() }
        let call = APActiveCall(
            id: "call-\(UUID().uuidString.prefix(8))",
            peerName: peerName,
            kind: kind,
            transport: .p2pDirect,
            durationSeconds: 0,
            bandwidthKbps: 1840,
            rttMs: 14,
            packetLossPercent: 0.0,
            videoResolutionLabel: kind == .video ? "720p · H.264 HW" : "Jen hlas",
            isMuted: false,
            isCameraEnabled: kind == .video,
            isMusicModeEnabled: false,
            audioCodecLabel: "Opus 48 kbps (Voice + AEC/NS)"
        )
        currentCall = call
        return call
    }

    public func toggleCallMusicMode() -> APActiveCall? {
        lock.lock()
        defer { lock.unlock() }
        guard var call = currentCall else { return nil }
        call.isMusicModeEnabled.toggle()
        call.audioCodecLabel = call.isMusicModeEnabled
            ? "PCM 48 kHz / 16-bit (Original Sound)"
            : "Opus 48 kbps (Voice + AEC/NS)"
        currentCall = call
        return call
    }

    public func toggleCallMute() -> APActiveCall? {
        lock.lock()
        defer { lock.unlock() }
        guard var call = currentCall else { return nil }
        call.isMuted.toggle()
        currentCall = call
        return call
    }

    public func toggleCallCamera() -> APActiveCall? {
        lock.lock()
        defer { lock.unlock() }
        guard var call = currentCall else { return nil }
        call.isCameraEnabled.toggle()
        call.videoResolutionLabel = call.isCameraEnabled ? "720p · H.264 HW" : "Jen hlas"
        currentCall = call
        return call
    }

    public func endCall() {
        lock.lock()
        currentCall = nil
        lock.unlock()
    }

    public func fetchReminders(conversationId: String) -> [APReminder] {
        lock.lock()
        defer { lock.unlock() }
        return remindersByConversation[conversationId] ?? []
    }

    public func fetchAllReminders() -> [APReminder] {
        lock.lock()
        defer { lock.unlock() }
        return remindersByConversation.values.flatMap { $0 }
    }

    public func sendReminder(
        conversationId: String,
        fireAt: Date,
        text: String,
        repeatWeekdaysMask: UInt8
    ) -> APReminder {
        lock.lock()
        defer { lock.unlock() }
        let initialState: APReminderState = (conversationId == "conv-self") ? .accepted : .pending
        let reminder = APReminder(
            id: "rem-\(UUID().uuidString.prefix(8))",
            conversationId: conversationId,
            senderName: "Já",
            isOutgoing: true,
            fireAt: fireAt,
            text: text,
            state: initialState,
            repeatWeekdaysMask: repeatWeekdaysMask
        )
        remindersByConversation[conversationId, default: []].append(reminder)
        return reminder
    }

    public func acceptReminder(conversationId: String, reminderId: String) -> APReminder? {
        updateReminderState(conversationId: conversationId, reminderId: reminderId, newState: .accepted)
    }

    public func declineReminder(conversationId: String, reminderId: String) -> APReminder? {
        updateReminderState(conversationId: conversationId, reminderId: reminderId, newState: .declined)
    }

    public func acknowledgeReminder(conversationId: String, reminderId: String) -> APReminder? {
        lock.lock()
        defer { lock.unlock() }
        guard var list = remindersByConversation[conversationId],
              let idx = list.firstIndex(where: { $0.id == reminderId }) else {
            return nil
        }
        if list[idx].isRepeating, let nextFire = list[idx].nextRepeatingFireDate(after: max(Date(), list[idx].fireAt)) {
            list[idx].fireAt = nextFire
            list[idx].state = .accepted
        } else {
            list[idx].state = .acknowledged
        }
        remindersByConversation[conversationId] = list
        return list[idx]
    }

    public func snoozeReminder(conversationId: String, reminderId: String, byMinutes: Int) -> APReminder? {
        lock.lock()
        defer { lock.unlock() }
        guard var list = remindersByConversation[conversationId],
              let idx = list.firstIndex(where: { $0.id == reminderId }) else {
            return nil
        }
        let baseDate = max(Date(), list[idx].fireAt)
        list[idx].fireAt = baseDate.addingTimeInterval(TimeInterval(max(1, byMinutes) * 60))
        list[idx].state = .accepted
        remindersByConversation[conversationId] = list
        return list[idx]
    }

    public func fetchNotificationPreferences() -> APNotificationPreferences {
        lock.lock()
        defer { lock.unlock() }
        return notificationPreferences
    }

    public func setNotificationSound(
        _ sound: APNotificationSound,
        for category: APNotificationCategory
    ) -> APNotificationPreferences {
        lock.lock()
        defer { lock.unlock() }
        notificationPreferences.sounds[category] = sound
        return notificationPreferences
    }

    public func setLockScreenPrivacy(_ privacy: APLockScreenPrivacy) -> APNotificationPreferences {
        lock.lock()
        defer { lock.unlock() }
        notificationPreferences.lockScreenPrivacy = privacy
        return notificationPreferences
    }

    // MARK: - Internal Helpers

    private func requireService() throws -> OpaquePointer {
        lock.lock()
        defer { lock.unlock() }
        guard let svc = service, !isClosed else {
            throw LiveAPChatCoreError(code: AP_INVALID_ARGUMENT, message: "service is closed")
        }
        return svc
    }

    private func commitScratchpadInternal(
        conversationId: String,
        padId: String,
        title: String,
        body: String
    ) -> APScratchpad? {
        guard let outData = try? dispatchIntentJSON(
            action: "scratchpad_commit",
            params: [
                "conversation_id": conversationId,
                "pad_id": padId,
                "title": title,
                "body": body
            ],
            expectOutput: true
        ),
              let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] else {
            return nil
        }
        return parseScratchpad(obj)
    }

    private func parseStoredMessage(
        _ obj: [String: Any],
        overrideQuickAck: Bool? = nil,
        forceOutgoing: Bool = false
    ) -> APMessage? {
        guard let convId = obj["conversation_id"] as? String else { return nil }
        let originDev = (obj["origin_device_id"] as? String) ?? ""
        let stream = (obj["stream"] as? String) ?? ""
        let seq = (obj["seq"] as? NSNumber)?.uint64Value ?? 0
        let sentMs = (obj["sent_at_ms"] as? NSNumber)?.doubleValue ?? 0
        let text = (obj["text"] as? String) ?? ""
        let ownFlag = (obj["own"] as? Bool) ?? (originDev == selfDeviceIdHex && !selfDeviceIdHex.isEmpty)
        let isOutgoing = forceOutgoing || ownFlag
        let msgId = "\(originDev):\(stream):\(seq)"

        return APMessage(
            id: msgId,
            conversationId: convId,
            senderName: isOutgoing ? "Já" : String(originDev.prefix(12)),
            isOutgoing: isOutgoing,
            body: text,
            sentAt: Date(timeIntervalSince1970: sentMs / 1000.0),
            isQuickAck: overrideQuickAck ?? (text == "Mám to ✓")
        )
    }

    private func parseScratchpad(_ obj: [String: Any]) -> APScratchpad? {
        guard let padId = obj["pad_id"] as? String,
              let convId = obj["conversation_id"] as? String else {
            return nil
        }
        let title = (obj["title"] as? String) ?? ""
        let text = (obj["text"] as? String) ?? ""
        let counter = (obj["counter"] as? Int) ?? 0
        let parentCounter = (obj["parent_counter"] as? Int) ?? 0
        return APScratchpad(
            id: padId,
            conversationId: convId,
            title: title,
            content: text,
            lamportCounter: counter,
            parentCounter: parentCounter
        )
    }

    private func updateReminderState(
        conversationId: String,
        reminderId: String,
        newState: APReminderState
    ) -> APReminder? {
        lock.lock()
        defer { lock.unlock() }
        guard var list = remindersByConversation[conversationId],
              let idx = list.firstIndex(where: { $0.id == reminderId }) else {
            return nil
        }
        list[idx].state = newState
        remindersByConversation[conversationId] = list
        return list[idx]
    }

    public static func readLastErrorJson() -> APStructuredCoreError? {
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }
        guard apchat_v2_last_error_json(&buf) == AP_OK else { return nil }
        let data = copyBuffer(buf)
        guard !data.isEmpty,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let code = obj["code"] as? String,
              let category = obj["category"] as? String else {
            return nil
        }
        let relayError = (obj["relay_error"] as? String) ?? ""
        let retryAfter = (obj["retry_after_sec"] as? Int) ?? 0
        return APStructuredCoreError(
            code: code,
            category: category,
            relayError: relayError,
            retryAfterSec: retryAfter
        )
    }

    internal static func makeLastError(code: Int32) -> LiveAPChatCoreError {
        let structured = readLastErrorJson()
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }
        if apchat_v2_last_error(&buf) == AP_OK, let ptr = buf.data, buf.size > 0 {
            let msg = String(decoding: UnsafeBufferPointer(start: ptr, count: buf.size), as: UTF8.self)
            return LiveAPChatCoreError(code: code, message: msg, structuredError: structured)
        }
        return LiveAPChatCoreError(code: code, message: "apchat_v2 error \(code)", structuredError: structured)
    }

    private func recordError(_ error: LiveAPChatCoreError?) {
        lock.lock()
        lastCoreError = error
        lock.unlock()
    }

    private static func secureZero(_ data: inout Data) {
        let count = data.count
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { rawBuf in
            if let base = rawBuf.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
    }

    private static func copyBuffer(_ buf: ap_buffer) -> Data {
        guard let ptr = buf.data, buf.size > 0 else { return Data() }
        return Data(bytes: ptr, count: buf.size)
    }

    private static func randomHex(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        for i in 0..<byteCount {
            bytes[i] = UInt8.random(in: 0...255)
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}

private func withOptionalCString<R>(_ string: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
    if let string {
        return string.withCString { body($0) }
    } else {
        return body(nil)
    }
}
