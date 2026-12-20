import CryptoKit
import Darwin
import Foundation
import APDesignSystem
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
        if let s = structuredError, !s.errorDomain.isEmpty {
            return "LiveAPChatCoreError(code: \(code), domain: \(s.errorDomain), subcode: \(s.subcode), message: \(message))"
        }
        return "LiveAPChatCoreError(code: \(code), message: \(message))"
    }
}

public struct LiveAPChatCoreConfig: Sendable, Equatable {
    public let storeDir: String
    public let masterKeyHex: String
    public let profileDir: String?
    public let primaryRelay: String?
    public let deviceKeyPair: SecureEnclaveKeyPair?
    public let deviceKeyBaseTag: String?
    public let keyStoragePolicy: KeyStoragePolicy
    public let deviceKeysHex: String?
    public let selfUserFpHex: String?
    public let bigBlobRateBytesPerSec: UInt64?
    public let bigBlobBurstBytes: UInt64?

    public init(
        storeDir: String,
        masterKeyHex: String,
        profileDir: String? = nil,
        primaryRelay: String? = nil,
        deviceKeyPair: SecureEnclaveKeyPair? = nil,
        deviceKeyBaseTag: String? = nil,
        keyStoragePolicy: KeyStoragePolicy = .requireSecureEnclave,
        deviceKeysHex: String? = nil,
        selfUserFpHex: String? = nil,
        bigBlobRateBytesPerSec: UInt64? = nil,
        bigBlobBurstBytes: UInt64? = nil
    ) {
        self.storeDir = storeDir
        self.masterKeyHex = masterKeyHex
        self.profileDir = profileDir
        self.primaryRelay = primaryRelay
        self.deviceKeyPair = deviceKeyPair
        self.deviceKeyBaseTag = deviceKeyBaseTag
        self.keyStoragePolicy = keyStoragePolicy
        self.deviceKeysHex = deviceKeysHex
        self.selfUserFpHex = selfUserFpHex
        self.bigBlobRateBytesPerSec = bigBlobRateBytesPerSec
        self.bigBlobBurstBytes = bigBlobBurstBytes
    }
}

// MARK: - Hardware Device Keys C Callback Bridge (ap_device_keys_callbacks -> SecureEnclaveKeyPair)

private let kStoreNameSecureEnclave: StaticString = "secure_enclave"
private let kStoreNameSoftwareFallback: StaticString = "sec_key_software"

internal final class HardwareDeviceKeysBox: @unchecked Sendable {
    let keyPair: SecureEnclaveKeyPair
    let onDestroyForTests: (@Sendable () -> Void)?

    init(keyPair: SecureEnclaveKeyPair, onDestroyForTests: (@Sendable () -> Void)? = nil) {
        self.keyPair = keyPair
        self.onDestroyForTests = onDestroyForTests
    }

    var storeNamePointer: UnsafePointer<CChar> {
        let isHw = keyPair.signing.isHardwareBacked && keyPair.agreement.isHardwareBacked
        let staticName: StaticString = isHw ? kStoreNameSecureEnclave : kStoreNameSoftwareFallback
        return UnsafeRawPointer(staticName.utf8Start).assumingMemoryBound(to: CChar.self)
    }

    func makeCallbacks(userData: UnsafeMutableRawPointer) -> ap_device_keys_callbacks {
        ap_device_keys_callbacks(
            signing_public_key: hwSigningPublicKeyTrampoline,
            agreement_public_key: hwAgreementPublicKeyTrampoline,
            sign: hwSignTrampoline,
            agree: hwAgreeTrampoline,
            key_store_name: hwKeyStoreNameTrampoline,
            user_data: userData,
            destroy: hwDestroyTrampoline,
            delete_keys: hwDeleteKeysTrampoline
        )
    }
}

private func hwSigningPublicKeyTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ outKey: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let outKey, outCapacity >= 65 else {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<HardwareDeviceKeysBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        let pub = try box.keyPair.signing.publicKeyX963()
        guard pub.count == 65 else { return AP_DEVICE }
        pub.copyBytes(to: outKey, count: 65)
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

private func hwAgreementPublicKeyTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ outKey: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let outKey, outCapacity >= 65 else {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<HardwareDeviceKeysBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        let pub = try box.keyPair.agreement.publicKeyX963()
        guard pub.count == 65 else { return AP_DEVICE }
        pub.copyBytes(to: outKey, count: 65)
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

private func hwSignTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ message: UnsafePointer<UInt8>?,
    _ messageSize: Int,
    _ outSig: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let outSig, outCapacity >= 64 else {
        return AP_INVALID_ARGUMENT
    }
    if message == nil && messageSize > 0 {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<HardwareDeviceKeysBox>.fromOpaque(userData).takeUnretainedValue()
    let msgData: Data
    if let message, messageSize > 0 {
        msgData = Data(bytes: message, count: messageSize)
    } else {
        msgData = Data()
    }
    do {
        var sig = try box.keyPair.signing.signRawP256(message: msgData)
        defer { LiveAPChatCoreAdapter.secureZero(&sig) }
        guard sig.count == 64 else { return AP_DEVICE }
        sig.copyBytes(to: outSig, count: 64)
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

private func hwAgreeTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ peerPublicKey: UnsafePointer<UInt8>?,
    _ peerKeySize: Int,
    _ outSecret: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let peerPublicKey, peerKeySize == 65, let outSecret, outCapacity >= 32 else {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<HardwareDeviceKeysBox>.fromOpaque(userData).takeUnretainedValue()
    let peerData = Data(bytes: peerPublicKey, count: peerKeySize)
    do {
        var shared = try box.keyPair.agreement.keyAgreement(peerPublicKeyX963: peerData)
        defer { LiveAPChatCoreAdapter.secureZero(&shared) }
        guard shared.count == 32 else { return AP_DEVICE }
        shared.copyBytes(to: outSecret, count: 32)
        return AP_OK
    } catch let err as APSecureEnclaveError {
        if case .invalidPeerPublicKey = err {
            return AP_INVALID_ARGUMENT
        }
        return AP_DEVICE
    } catch {
        return AP_DEVICE
    }
}

private func hwKeyStoreNameTrampoline(_ userData: UnsafeMutableRawPointer?) -> UnsafePointer<CChar>? {
    guard let userData else { return nil }
    let box = Unmanaged<HardwareDeviceKeysBox>.fromOpaque(userData).takeUnretainedValue()
    return box.storeNamePointer
}

private func hwDestroyTrampoline(_ userData: UnsafeMutableRawPointer?) {
    guard let userData else { return }
    let box = Unmanaged<HardwareDeviceKeysBox>.fromOpaque(userData).takeRetainedValue()
    box.onDestroyForTests?()
}

private func hwDeleteKeysTrampoline(_ userData: UnsafeMutableRawPointer?) -> Int32 {
    guard let userData else { return AP_INVALID_ARGUMENT }
    let box = Unmanaged<HardwareDeviceKeysBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        try SecureEnclaveKeyPair.deleteKeyPair(baseTag: box.keyPair.baseTag)
        return AP_OK
    } catch {
        return AP_DEVICE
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

// MARK: - Live APChatCorePort Adapter (libapchat_v2.dylib, ZERO TOTP symbols, ZERO randomHex/synthetic fallbacks)

public final class LiveAPChatCoreAdapter: APChatCorePort, @unchecked Sendable {
    private let lock = NSLock()
    private var service: OpaquePointer?
    private let wakeBox = WakeCallbackBox()
    private var retainedWakePtr: UnsafeMutableRawPointer?
    private var isClosed: Bool = false

    public private(set) var selfDeviceIdHex: String = ""
    public private(set) var selfUserFpHex: String = ""
    public private(set) var selfConversationIdHex: String = ""
    public let storeDirectoryPath: String
    public let profileDirectoryPath: String?
    public let deviceKeyBaseTag: String?
    private var lastCoreError: LiveAPChatCoreError?

    private var primaryRelayAddress: String = ""
    private var secondaryRelayAddress: String?
    private var activeRelayIsSecondary: Bool = false
    private var lastMeasuredLatencyMs: Int = 0
    private var hasManualRelayOverride: Bool = false

    private var pendingPairingSessions: [String: APPairingSession] = [:]
    private var knownReminderConversationMap: [String: String] = [:]

    public var lastError: LiveAPChatCoreError? {
        lock.lock()
        defer { lock.unlock() }
        return lastCoreError
    }

    public static var apiVersion: UInt32 {
        apchat_v2_api_version()
    }

    public convenience init(config: LiveAPChatCoreConfig) throws {
        try self.init(config: config, onHardwareKeysDestroyedForTests: nil)
    }

    internal init(
        config: LiveAPChatCoreConfig,
        onHardwareKeysDestroyedForTests: (@Sendable () -> Void)?
    ) throws {
        self.storeDirectoryPath = config.storeDir
        self.profileDirectoryPath = config.profileDir
        self.deviceKeyBaseTag = config.deviceKeyBaseTag ?? config.deviceKeyPair?.baseTag

        // M-35: Ensure storeDir & profileDir have 0700 permissions and isExcludedFromBackup = true
        try apCoreProtectDirectory(URL(fileURLWithPath: config.storeDir))
        if let profileDir = config.profileDir, !profileDir.isEmpty {
            try apCoreProtectDirectory(URL(fileURLWithPath: profileDir))
        }

        let resolvedKeyPair: SecureEnclaveKeyPair?
        if let explicitPair = config.deviceKeyPair {
            resolvedKeyPair = explicitPair
        } else if let baseTag = config.deviceKeyBaseTag, !baseTag.isEmpty {
            resolvedKeyPair = try SecureEnclaveKeyPair.loadOrCreate(
                baseTag: baseTag,
                storagePolicy: config.keyStoragePolicy
            )
        } else {
            resolvedKeyPair = nil
        }

        var payload: [String: Any] = [
            "store_dir": config.storeDir,
            "master_key_hex": config.masterKeyHex
        ]
        if let profileDir = config.profileDir, !profileDir.isEmpty {
            payload["profile_dir"] = profileDir
        }
        if let primaryRelay = config.primaryRelay, !primaryRelay.isEmpty {
            payload["primary_relay"] = primaryRelay
            self.primaryRelayAddress = primaryRelay
        }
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
        let openRc: Int32
        if let keyPair = resolvedKeyPair {
            let hwBox = HardwareDeviceKeysBox(
                keyPair: keyPair,
                onDestroyForTests: onHardwareKeysDestroyedForTests
            )
            let retainedHw = Unmanaged.passRetained(hwBox)
            var hwCallbacks = hwBox.makeCallbacks(userData: retainedHw.toOpaque())
            openRc = jsonData.withUnsafeBytes { rawBuf in
                let ptr = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self)
                return apchat_v2_open_with_keys(ptr, rawBuf.count, &hwCallbacks, &outService)
            }
            if openRc != AP_OK || outService == nil {
                retainedHw.release()
            }
        } else {
            openRc = jsonData.withUnsafeBytes { rawBuf in
                let ptr = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self)
                return apchat_v2_open_with_keys(ptr, rawBuf.count, nil, &outService)
            }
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

        if let statusObj = try? statusJSONObject(),
           let selfObj = statusObj["self"] as? [String: Any] {
            self.selfDeviceIdHex = (selfObj["device_id"] as? String) ?? ""
            self.selfUserFpHex = (selfObj["user_fp"] as? String) ?? ""
            self.selfConversationIdHex = (selfObj["self_conversation_id"] as? String) ?? ""
        }
        if selfConversationIdHex.isEmpty,
           let selfData = try? snapshotJSON(kind: "self"),
           let obj = try? JSONSerialization.jsonObject(with: selfData) as? [String: Any] {
            if selfDeviceIdHex.isEmpty {
                self.selfDeviceIdHex = (obj["device_id"] as? String) ?? ""
            }
            if selfUserFpHex.isEmpty {
                self.selfUserFpHex = (obj["user_fp"] as? String) ?? ""
            }
            self.selfConversationIdHex = (obj["self_conversation_id"] as? String) ?? ""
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
        if let wakePtr {
            Unmanaged<WakeCallbackBox>.fromOpaque(wakePtr).release()
        }
    }

    // MARK: - Lifecycle & Raw C-ABI Helpers

    public var isDeviceRegistered: Bool {
        let gw = fetchGatewaySnapshot()
        return gw.registered || gw.registrationState == "registered"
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
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
    }

    /// Direct C ABI call to `apchat_v2_status_json`.
    public func statusJSON() throws -> Data {
        let svc = try requireService()
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }
        let rc = apchat_v2_status_json(svc, &buf)
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        return Self.copyBuffer(buf)
    }

    private func statusJSONObject() throws -> [String: Any] {
        let data = try statusJSON()
        return (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }

    /// Direct C ABI DoH lookup of `_ap.<host>` DNS TXT service key (`ap_dns_lookup_service_key`).
    public static func dnsLookupServiceKey(host: String) throws -> [String: Any] {
        let cleanHost = APGatewayUrlNormalizer.extractHost(host)
        var buf = ap_buffer(data: nil, size: 0)
        defer { ap_buffer_free(&buf) }
        let rc = cleanHost.withCString { hostPtr in
            ap_dns_lookup_service_key(hostPtr, &buf)
        }
        guard rc == AP_OK, let ptr = buf.data, buf.size > 0 else {
            throw makeLastError(code: rc)
        }
        let data = Data(bytes: ptr, count: buf.size)
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }

    public func onForegroundOrThrow() throws {
        let svc = try requireService()
        let rc = apchat_v2_on_foreground(svc)
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
    }

    public func onBackgroundOrThrow() throws {
        let svc = try requireService()
        let rc = apchat_v2_on_background(svc)
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
    }

    public func onNetworkChangedOrThrow() throws {
        let svc = try requireService()
        let rc = apchat_v2_on_network_changed(svc)
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
    }

    public func onForeground() {
        _ = try? onForegroundOrThrow()
    }

    public func onBackground() {
        _ = try? onBackgroundOrThrow()
    }

    public func onNetworkChanged() {
        _ = try? onNetworkChangedOrThrow()
    }

    public func onPushWake(budgetMs: UInt32) throws {
        let svc = try requireService()
        let rc = apchat_v2_on_push_wake(svc, budgetMs)
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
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
        var paramsData = try JSONSerialization.data(withJSONObject: params, options: [])
        defer { Self.secureZero(&paramsData) }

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

    // MARK: - Streaming Attachment Import & Random-Access Blob Reader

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
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
        return Self.copyBuffer(buf)
    }

    public func importAttachmentFile(url: URL, conversationId: String, caption: String? = nil) throws {
        let scoped = url.startAccessingSecurityScopedResource()
        defer {
            if scoped { url.stopAccessingSecurityScopedResource() }
        }
        let fd = url.path.withCString { pathPtr in
            Darwin.open(pathPtr, O_RDONLY)
        }
        guard fd >= 0 else {
            let err = LiveAPChatCoreError(
                code: AP_IO,
                message: "Cannot open attachment file (errno \(errno))",
                structuredError: APStructuredCoreError(
                    rc: AP_IO,
                    code: "io_error",
                    category: "storage",
                    errorDomain: "blob",
                    subcode: "open_failed",
                    message: "Cannot open attachment file"
                )
            )
            recordError(err)
            throw err
        }
        defer { _ = Darwin.close(fd) }

        let convHex = resolveConversationIdHex(conversationId, peerName: "")
        let ext = url.pathExtension.lowercased()
        let mimeHint: String? = switch ext {
        case "jpg", "jpeg": "image/jpeg"
        case "png": "image/png"
        case "heic": "image/heic"
        case "webp": "image/webp"
        case "mp4", "m4v": "video/mp4"
        case "mov": "video/quicktime"
        case "pdf": "application/pdf"
        default: nil
        }
        _ = try importBlob(
            fd: fd,
            conversationIdHex: convHex,
            mimeHint: mimeHint,
            filename: url.lastPathComponent,
            caption: caption
        )
    }

    public func openBlobReader(blobIdHex: String) throws -> LiveBlobReader {
        let svc = try requireService()
        var readerPtr: OpaquePointer?
        let rc = blobIdHex.withCString { bidPtr in
            apchat_v2_blob_reader_open(svc, bidPtr, &readerPtr)
        }
        guard rc == AP_OK, let readerPtr else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        return LiveBlobReader(handle: readerPtr)
    }

    // MARK: - APChatCorePort: Events & Structured Errors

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
            case "conversation_updated", "gateway_updated", "gateway_changed", "devices_changed":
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
        primaryRelayAddress = primary
        secondaryRelayAddress = (secondary?.isEmpty == false) ? secondary : nil
        activeRelayIsSecondary = activeIsSecondary && (secondaryRelayAddress != nil)
        lastMeasuredLatencyMs = max(0, latencyMs)
        hasManualRelayOverride = true
        lock.unlock()
    }

    public func lastStructuredError() -> APStructuredCoreError? {
        lock.lock()
        let recorded = lastCoreError?.structuredError
        lock.unlock()
        return recorded ?? Self.readLastErrorJson()
    }

    // MARK: - Dedicated Gateway, Account Registration & Device Management C ABI (apchat_c_v2.h)

    public func fetchGatewaySnapshot() -> APGatewaySnapshot {
        if let top = try? statusJSONObject() {
            if let gwObj = top["gateway"] as? [String: Any] {
                return Self.parseGatewaySnapshot(gwObj)
            }
            return Self.parseGatewaySnapshot(top)
        }
        if let data = try? snapshotJSON(kind: "gateway"),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return Self.parseGatewaySnapshot(obj)
        }
        return APGatewaySnapshot()
    }

    public func fetchDevices() -> [APAccountDevice] {
        guard let svc = try? requireService() else { return [] }
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }
        guard apchat_v2_list_account_devices(svc, &buf) == AP_OK else { return [] }
        let data = Self.copyBuffer(buf)
        guard let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return arr.compactMap { item -> APAccountDevice? in
            guard let devId = (item["device_id"] as? String) ?? (item["device_id_hex"] as? String),
                  !devId.isEmpty else {
                return nil
            }
            let name = (item["name"] as? String) ?? String(devId.prefix(12))
            let devClass = (item["device_class"] as? String) ?? "computer"
            let thisDev = (item["this_device"] as? Bool) ?? (devId == selfDeviceIdHex)
            let online = (item["online"] as? Bool) ?? false
            return APAccountDevice(
                deviceIdHex: devId,
                name: name,
                deviceClass: devClass,
                isThisDevice: thisDev,
                isOnline: online
            )
        }
    }

    /// Direct C ABI binding to `apchat_v2_gateway_configure`:
    /// - When `primaryServiceKeyHex` is empty/nil, C++ automatically performs Zero-TOFU `_ap.<FQDN>` DNS TXT over DoH!
    /// - When a custom 64-hex pin is provided (from `▸ Pokročilé…`), pins that exact X25519 key.
    @discardableResult
    public func configureGateway(
        primaryRelay: String,
        primaryServiceKeyHex: String? = nil,
        secondaryRelay: String? = nil,
        secondaryServiceKeyHex: String? = nil,
        connect: Bool = true
    ) throws -> APGatewaySnapshot {
        let svc = try requireService()
        let normalizedPrimary = APGatewayUrlNormalizer.normalizeEndpoint(primaryRelay)
        var payload: [String: Any] = [
            "primary_relay": normalizedPrimary.isEmpty ? primaryRelay : normalizedPrimary,
            "primary_service_key_hex": (primaryServiceKeyHex ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            "connect": connect
        ]
        if let secondaryRelay, !secondaryRelay.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let normalizedSec = APGatewayUrlNormalizer.normalizeEndpoint(secondaryRelay)
            payload["secondary_relay"] = normalizedSec.isEmpty ? secondaryRelay : normalizedSec
        }
        if let secondaryServiceKeyHex, !secondaryServiceKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            payload["secondary_service_key_hex"] = secondaryServiceKeyHex.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        lock.lock()
        primaryRelayAddress = (payload["primary_relay"] as? String) ?? primaryRelay
        secondaryRelayAddress = payload["secondary_relay"] as? String
        lock.unlock()

        var configData = try JSONSerialization.data(withJSONObject: payload, options: [])
        defer { Self.secureZero(&configData) }

        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc: Int32 = configData.withUnsafeBytes { raw in
            let ptr = raw.baseAddress?.assumingMemoryBound(to: CChar.self)
            return apchat_v2_gateway_configure(svc, ptr, raw.count, &outBuf)
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
        let outData = Self.copyBuffer(outBuf)
        if let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] {
            return Self.parseGatewaySnapshot(obj)
        }
        return fetchGatewaySnapshot()
    }

    @discardableResult
    public func setRelayConfiguration(
        primaryRelay: String,
        primaryServiceKeyHex: String,
        secondaryRelay: String? = nil,
        secondaryServiceKeyHex: String? = nil
    ) throws -> APGatewaySnapshot {
        try configureGateway(
            primaryRelay: primaryRelay,
            primaryServiceKeyHex: primaryServiceKeyHex,
            secondaryRelay: secondaryRelay,
            secondaryServiceKeyHex: secondaryServiceKeyHex,
            connect: false
        )
    }

    @discardableResult
    public func connectGateway() throws -> APGatewaySnapshot {
        let out = try dispatchIntentOrRecordError(action: "gateway_connect", params: [:])
        if let out, let obj = try? JSONSerialization.jsonObject(with: out) as? [String: Any] {
            return Self.parseGatewaySnapshot(obj)
        }
        return fetchGatewaySnapshot()
    }

    public func disconnectGateway() throws {
        _ = try dispatchIntentOrRecordError(action: "gateway_disconnect", params: [:], expectOutput: false)
    }

    public func setInvisible(_ invisible: Bool) {
        _ = try? dispatchIntentOrRecordError(
            action: "set_invisible",
            params: ["invisible": invisible],
            expectOutput: false
        )
    }

    /// Direct C ABI binding to `apchat_v2_register_account` + `apchat_v2_submit_totp_code`.
    @discardableResult
    public func registerAccount(
        email: String? = nil,
        totpCode: String? = nil,
        cancel: Bool = false
    ) throws -> APGatewaySnapshot {
        if cancel {
            let out = try dispatchIntentOrRecordError(action: "register_account", params: ["cancel": true])
            if let out, let obj = try? JSONSerialization.jsonObject(with: out) as? [String: Any] {
                return Self.parseGatewaySnapshot(obj)
            }
            return fetchGatewaySnapshot()
        }

        let svc = try requireService()
        if let email, !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_v2_buffer_free(&outBuf) }
            let rc = email.trimmingCharacters(in: .whitespacesAndNewlines).withCString { emailPtr in
                apchat_v2_register_account(svc, emailPtr, &outBuf)
            }
            guard rc == AP_OK else {
                let err = Self.makeLastError(code: rc)
                recordError(err)
                throw err
            }
            recordError(nil)
            if totpCode == nil || totpCode?.isEmpty == true {
                let data = Self.copyBuffer(outBuf)
                if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    return Self.parseGatewaySnapshot(obj)
                }
            }
        }

        if let totpCode, !totpCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return try submitTotpCode(totpCode)
        }
        return fetchGatewaySnapshot()
    }

    /// Direct C ABI binding to `apchat_v2_device_add` + `apchat_v2_submit_totp_code`.
    @discardableResult
    public func pairStart(
        email: String? = nil,
        totpCode: String? = nil,
        confirmPairing: Bool = false,
        discard: Bool = false
    ) throws -> APGatewaySnapshot {
        if confirmPairing || discard {
            var params: [String: Any] = [:]
            if confirmPairing { params["confirm_pairing"] = true }
            if discard { params["discard"] = true }
            let out = try dispatchIntentOrRecordError(action: "pair_start", params: params)
            if let out, let obj = try? JSONSerialization.jsonObject(with: out) as? [String: Any] {
                return Self.parseGatewaySnapshot(obj)
            }
            return fetchGatewaySnapshot()
        }

        let svc = try requireService()
        if let email, !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_v2_buffer_free(&outBuf) }
            let rc = email.trimmingCharacters(in: .whitespacesAndNewlines).withCString { emailPtr in
                apchat_v2_device_add(svc, emailPtr, &outBuf)
            }
            guard rc == AP_OK else {
                let err = Self.makeLastError(code: rc)
                recordError(err)
                throw err
            }
            recordError(nil)
        }

        if let totpCode, !totpCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return try submitTotpCode(totpCode)
        }
        return fetchGatewaySnapshot()
    }

    /// Direct C ABI binding to `apchat_v2_submit_totp_code`.
    @discardableResult
    public func submitTotpCode(_ totpCode: String) throws -> APGatewaySnapshot {
        let svc = try requireService()
        let cleaned = totpCode.replacingOccurrences(of: " ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
        var cBytes = Array(cleaned.utf8) + [0]
        defer { apTotpLikeZero(&cBytes) }

        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc: Int32 = cBytes.withUnsafeBufferPointer { buf in
            let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
            return apchat_v2_submit_totp_code(svc, ptr, &outBuf)
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
        let data = Self.copyBuffer(outBuf)
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return Self.parseGatewaySnapshot(obj)
        }
        return fetchGatewaySnapshot()
    }

    /// Direct C ABI binding to `apchat_v2_approve_device_add`.
    @discardableResult
    public func pairApprove(pairingIdHex: String, approve: Bool) throws -> APGatewaySnapshot {
        let svc = try requireService()
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc = pairingIdHex.withCString { pidPtr in
            apchat_v2_approve_device_add(svc, pidPtr, approve ? 1 : 0, &outBuf)
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
        let data = Self.copyBuffer(outBuf)
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return Self.parseGatewaySnapshot(obj)
        }
        return fetchGatewaySnapshot()
    }

    /// Direct C ABI binding to `apchat_v2_revoke_device`.
    public func revokeDevice(deviceIdHex: String) throws {
        let svc = try requireService()
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc = deviceIdHex.withCString { devPtr in
            apchat_v2_revoke_device(svc, devPtr, &outBuf)
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
    }

    // MARK: - Encrypted .apbackup Export / Import (H-19)

    public func exportBackup(path: String, passphrase: String, includeBlobs: Bool = true) throws {
        _ = try dispatchIntentOrRecordError(
            action: "export_backup",
            params: [
                "path": path,
                "passphrase": passphrase,
                "include_blobs": includeBlobs
            ]
        )
        _ = Darwin.chmod(path, S_IRUSR | S_IWUSR)
    }

    public func importBackup(path: String, passphrase: String) throws -> APBackupImportSummary {
        let out = try dispatchIntentOrRecordError(
            action: "import_backup",
            params: [
                "path": path,
                "passphrase": passphrase
            ]
        )
        if let out, let obj = try? JSONSerialization.jsonObject(with: out) as? [String: Any] {
            return APBackupImportSummary(
                imported: (obj["imported"] as? Bool) ?? true,
                blobsImported: (obj["blobs_imported"] as? Int) ?? 0,
                dbBytesRestored: (obj["db_bytes_restored"] as? Int) ?? 0,
                userFp: (obj["user_fp"] as? String) ?? ""
            )
        }
        return APBackupImportSummary(imported: true, blobsImported: 0, dbBytesRestored: 0, userFp: "")
    }

    public func gatewayState() -> APGatewayState {
        guard let data = try? snapshotJSON(kind: "self"),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (obj["store_open"] as? Bool) == true else {
            return .offline
        }

        let gw = fetchGatewaySnapshot()

        lock.lock()
        let primary = gw.relay.isEmpty ? primaryRelayAddress : gw.relay
        let secondary = gw.secondaryRelay.isEmpty ? secondaryRelayAddress : gw.secondaryRelay
        let isSecondary = activeRelayIsSecondary || gw.activeRelay == "secondary"
        let latency = lastMeasuredLatencyMs
        let manualOverride = hasManualRelayOverride
        let errStruct = lastCoreError?.structuredError
        lock.unlock()

        if gw.gatewayStateCode == .pinMismatchMitm || gw.primaryPinMismatch {
            return .offline
        }
        if let errStruct,
           (errStruct.category.lowercased() == "network"
            || (errStruct.category.lowercased() == "mitm" && errStruct.errorDomain.lowercased() != "invite")) {
            return .offline
        }

        switch gw.gatewayStateCode {
        case .connectedPrimary:
            return .connected(latencyMs: latency, relayName: primary)
        case .connectedSecondary:
            return .failover(
                latencyMs: latency,
                primaryRelay: primary,
                secondaryRelay: secondary ?? primary
            )
        case .connecting:
            return .connecting
        case .offlineRetrying, .pinMismatchMitm:
            return .offline
        case .unconfigured:
            if manualOverride {
                if isSecondary, let secondary {
                    return .failover(latencyMs: latency, primaryRelay: primary, secondaryRelay: secondary)
                }
                return .connected(latencyMs: latency, relayName: primary)
            }
            return gw.hasTransport ? .offline : .connected(latencyMs: latency, relayName: primary)
        }
    }

    public func myPresence() -> APPresenceState {
        guard let data = try? snapshotJSON(kind: "self"),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .available
        }
        if let presence = obj["presence"] as? [String: Any],
           let stateStr = presence["state"] as? String,
           let parsed = APPresenceState(rawValue: stateStr) {
            return parsed
        }
        if let stateStr = obj["presence_state"] as? String,
           let parsed = APPresenceState(rawValue: stateStr) {
            return parsed
        }
        return .available
    }

    public func setMyPresence(_ state: APPresenceState) {
        _ = try? dispatchIntentOrRecordError(
            action: "set_presence",
            params: ["state": state.rawValue, "note": ""],
            expectOutput: false
        )
    }

    // MARK: - Conversations, Messages & Zero-Bubble Read Receipts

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
            let preview = (item["last_message_preview"] as? String) ?? ""

            let kind: APConversationKind
            switch kindStr {
            case "self", "self_notes":
                kind = .selfNotes
            case "group":
                let count = (item["member_count"] as? Int) ?? 0
                kind = .group(memberCount: count)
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
                lastMessagePreview: preview,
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
        return msgs.reversed().compactMap { parseStoredMessage($0) }
    }

    public func sendMessageOrThrow(conversationId: String, text: String, isQuickAck: Bool) throws -> APMessage {
        guard let outData = try dispatchIntentOrRecordError(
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

    /// Sends a read receipt ONLY (`mark_read`) with zero text message bubble!
    public func markConversationRead(conversationId: String) throws {
        let convHex = resolveConversationIdHex(conversationId, peerName: "")
        _ = try dispatchIntentOrRecordError(
            action: "mark_read",
            params: ["conversation_id": convHex],
            expectOutput: false
        )
    }

    public func acceptBigTransfer(conversationId: String, messageId: String) -> APMessage? {
        nil
    }

    // MARK: - Scratchpads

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
        let padId = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        guard let outData = try dispatchIntentOrRecordError(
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
            return APScratchpad(id: "", conversationId: conversationId, title: "", content: "", lamportCounter: 0, parentCounter: 0)
        } catch {
            recordError(LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription))
            return APScratchpad(id: "", conversationId: conversationId, title: "", content: "", lamportCounter: 0, parentCounter: 0)
        }
    }

    public func renameScratchpad(conversationId: String, padId: String, newTitle: String) -> APScratchpad? {
        let existingBody = fetchScratchpads(conversationId: conversationId)
            .first(where: { $0.id == padId })?.content ?? ""
        return commitScratchpadInternal(conversationId: conversationId, padId: padId, title: newTitle, body: existingBody)
    }

    public func commitScratchpadWordBoundary(conversationId: String, padId: String, newContent: String) -> APScratchpad? {
        let existingTitle = fetchScratchpads(conversationId: conversationId)
            .first(where: { $0.id == padId })?.title ?? ""
        return commitScratchpadInternal(conversationId: conversationId, padId: padId, title: existingTitle, body: newContent)
    }

    // MARK: - Contacts, Canonical Invite v2 & Two-Phase Safety Code Verification (C-04, M-33, M-41)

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
            let isBlocked = (item["blocked"] as? Bool) ?? (attrsBool(item["custom_attrs"], key: "blocked"))
            let keyVerified = (item["key_verified"] as? Bool) ?? false
            let notifyOnline = (item["notify_online"] as? Bool) ?? false
            let lastSeenMs = (item["last_seen_ms"] as? NSNumber)?.doubleValue ?? 0
            let attrsDict = (item["custom_attrs"] as? [String: String]) ?? [:]

            let company = attrsDict["company"] ?? ((item["company"] as? String) ?? "")
            let nickname = attrsDict["nickname"] ?? ((item["nickname"] as? String)?.isEmpty == false ? (item["nickname"] as! String) : displayName)
            let email = attrsDict["email"] ?? ((item["email"] as? String) ?? "")
            let primaryPhone = attrsDict["primary_phone"] ?? ((item["phone"] as? String) ?? "")
            let secondaryPhone = attrsDict["secondary_phone"] ?? ""
            let storedSafety = attrsDict["safety_code"] ?? ""

            let fullSafetyCode = storedSafety.count >= 64 ? storedSafety : userFp

            let reservedKeys: Set<String> = [
                "company", "nickname", "email", "primary_phone", "secondary_phone", "safety_code", "blocked"
            ]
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
                isBlocked: isBlocked,
                isKeyVerified: keyVerified,
                presence: .available,
                onlineAlertEnabled: notifyOnline,
                lastSeen: lastSeenMs > 0 ? Date(timeIntervalSince1970: lastSeenMs / 1000.0) : nil,
                safetyCode: fullSafetyCode,
                userFingerprint: userFp
            )
        }
    }

    public func updateContact(_ contact: APContact) {
        if let svc = try? requireService() {
            let payload: [String: Any] = [
                "user_fp": contact.id,
                "display_name": contact.displayName,
                "visibility": contact.visibility.rawValue,
                "notify_online": contact.onlineAlertEnabled
            ]
            if let data = try? JSONSerialization.data(withJSONObject: payload) {
                let rc: Int32 = data.withUnsafeBytes { raw in
                    let ptr = raw.baseAddress?.assumingMemoryBound(to: CChar.self)
                    return apchat_v2_upsert_contact(svc, ptr, raw.count)
                }
                if rc != AP_OK {
                    recordError(Self.makeLastError(code: rc))
                }
            }
        }
        _ = try? dispatchIntentOrRecordError(
            action: "block_contact",
            params: [
                "user_fp": contact.id,
                "blocked": contact.isBlocked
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
        for (key, value) in standardFields {
            addCustomAttribute(contactId: contact.id, key: key, value: value)
        }
        if contact.safetyCode.count >= 64 {
            addCustomAttribute(contactId: contact.id, key: "safety_code", value: contact.safetyCode)
        }
        for attr in contact.customAttributes where !attr.key.isEmpty {
            addCustomAttribute(contactId: contact.id, key: attr.key, value: attr.value)
        }
    }

    public func removeContact(contactId: String) {
        _ = try? dispatchIntentOrRecordError(
            action: "delete_contact",
            params: ["user_fp": contactId],
            expectOutput: false
        )
    }

    public func createGroupConversationOrThrow(title: String, members: [[String: Any]] = []) throws -> APConversation {
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveTitle = cleanTitle.isEmpty ? "Nová skupina" : cleanTitle
        guard let outData = try dispatchIntentOrRecordError(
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
        _ = try? dispatchIntentOrRecordError(
            action: "set_contact_visibility",
            params: ["user_fp": contactId, "visible": visibility == .visible],
            expectOutput: false
        )
    }

    public func updateContactOnlineAlert(contactId: String, enabled: Bool) {
        let existing = fetchContacts().first(where: { $0.id == contactId })
        _ = try? dispatchIntentOrRecordError(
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

    /// Direct C ABI binding to `apchat_v2_invite_parse` (validates canonical `apchat://invite/v2/<41-chars>` or 41-char code).
    public func parseInvite(_ uriOrCode: String) throws -> APInviteParsed {
        let trimmed = uriOrCode.trimmingCharacters(in: .whitespacesAndNewlines)
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc = trimmed.withCString { ptr in
            apchat_v2_invite_parse(ptr, &outBuf)
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        let data = Self.copyBuffer(outBuf)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (obj["valid"] as? Bool) == true,
              let uri = obj["uri"] as? String,
              let code = obj["code"] as? String,
              let compact = obj["compact_code"] as? String,
              let handleHex = obj["handle_hex"] as? String else {
            let err = LiveAPChatCoreError(code: AP_FORMAT, message: "invite_parse returned invalid payload")
            recordError(err)
            throw err
        }
        recordError(nil)
        return APInviteParsed(valid: true, uri: uri, code: code, compactCode: compact, handleHex: handleHex)
    }

    /// Direct C ABI binding to `apchat_v2_invite_create` (ZERO `randomHex`, ZERO synthetic pairing URIs!).
    public func createInvite(displayName: String) throws -> APPairingSession {
        let svc = try requireService()
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let cleanName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let rc = cleanName.withCString { namePtr in
            apchat_v2_invite_create(svc, namePtr, &outBuf)
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        let data = Self.copyBuffer(outBuf)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let uri = obj["uri"] as? String,
              let code = obj["code"] as? String,
              let handleHex = obj["handle_hex"] as? String else {
            let err = LiveAPChatCoreError(code: AP_FORMAT, message: "invite_create returned invalid JSON")
            recordError(err)
            throw err
        }

        let boxAHex = (obj["box_a_hex"] as? String) ?? ""
        let safetyHex = (obj["safety_code_hex"] as? String) ?? selfUserFpHex

        let session = APPairingSession(
            role: .initiator,
            handleHex: handleHex,
            qrPayload: uri,
            manualCode: code,
            boxAHex: boxAHex,
            boxBHex: "",
            peerUserFp: "",
            safetyCode: safetyHex,
            proposedName: "",
            alias: "",
            expiresAt: Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        lock.lock()
        pendingPairingSessions[session.id] = session
        lock.unlock()
        recordError(nil)
        return session
    }

    /// Direct C ABI binding to `apchat_v2_invite_accept`.
    public func acceptInvite(
        uriOrCode: String,
        boxAHex: String? = nil,
        displayName: String = "APChat"
    ) throws -> APPairingSession {
        let svc = try requireService()
        let parsed = try parseInvite(uriOrCode)
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc = parsed.uri.withCString { uriPtr in
            withOptionalCString((boxAHex?.isEmpty == false) ? boxAHex : nil) { boxPtr in
                displayName.withCString { namePtr in
                    apchat_v2_invite_accept(svc, uriPtr, boxPtr, namePtr, &outBuf)
                }
            }
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        let data = Self.copyBuffer(outBuf)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let peerUserFp = (obj["peer_user_fp"] as? String) ?? (obj["user_fp"] as? String),
              let safetyHex = (obj["safety_code_hex"] as? String) ?? (obj["safety_code"] as? String) else {
            let err = LiveAPChatCoreError(code: AP_FORMAT, message: "invite_accept returned invalid JSON")
            recordError(err)
            throw err
        }

        let session = APPairingSession(
            role: .acceptor,
            handleHex: (obj["handle_hex"] as? String) ?? parsed.handleHex,
            qrPayload: parsed.uri,
            manualCode: parsed.code,
            boxAHex: boxAHex ?? "",
            boxBHex: (obj["box_b_hex"] as? String) ?? "",
            peerUserFp: peerUserFp,
            safetyCode: APSafetyCodeFormatter.canonicalHex(safetyHex),
            proposedName: (obj["peer_name"] as? String) ?? "",
            alias: (obj["peer_name"] as? String) ?? "",
            expiresAt: Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        lock.lock()
        pendingPairingSessions[session.id] = session
        lock.unlock()
        recordError(nil)
        return session
    }

    /// Direct C ABI binding to `apchat_v2_invite_complete`.
    public func completeInvite(
        handleHex: String,
        boxBHex: String? = nil
    ) throws -> APPairingSession {
        let svc = try requireService()
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc = handleHex.withCString { handlePtr in
            withOptionalCString((boxBHex?.isEmpty == false) ? boxBHex : nil) { boxPtr in
                apchat_v2_invite_complete(svc, handlePtr, boxPtr, &outBuf)
            }
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        let data = Self.copyBuffer(outBuf)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let peerUserFp = (obj["peer_user_fp"] as? String) ?? (obj["user_fp"] as? String),
              let safetyHex = (obj["safety_code_hex"] as? String) ?? (obj["safety_code"] as? String) else {
            let err = LiveAPChatCoreError(code: AP_FORMAT, message: "invite_complete returned invalid JSON")
            recordError(err)
            throw err
        }

        let peerName = (obj["peer_name"] as? String) ?? ""
        let canonicalSafety = APSafetyCodeFormatter.canonicalHex(safetyHex)

        lock.lock()
        let existingKey = pendingPairingSessions.first(where: { $0.value.handleHex == handleHex })?.key
        let existing = existingKey.flatMap { pendingPairingSessions[$0] }
        let session = APPairingSession(
            id: existing?.id ?? UUID().uuidString,
            role: .initiator,
            handleHex: handleHex,
            qrPayload: existing?.qrPayload ?? "",
            manualCode: existing?.manualCode ?? "",
            boxAHex: existing?.boxAHex ?? "",
            boxBHex: boxBHex ?? "",
            peerUserFp: peerUserFp,
            safetyCode: canonicalSafety,
            proposedName: peerName,
            alias: (existing?.alias.isEmpty == false) ? existing!.alias : peerName,
            expiresAt: existing?.expiresAt ?? Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        pendingPairingSessions[session.id] = session
        lock.unlock()
        recordError(nil)
        return session
    }

    /// Two-Phase Contact Safety Code Verification (`apchat_v2_verify_contact_safety_code`, M-41).
    /// Contact stays `key_verified == false` until this explicit check succeeds!
    public func verifyContactSafetyCode(userFpHex: String, safetyCode: String) throws {
        let svc = try requireService()
        let rc = userFpHex.withCString { fpPtr in
            safetyCode.withCString { scPtr in
                apchat_v2_verify_contact_safety_code(svc, fpPtr, scPtr)
            }
        }
        guard rc == AP_OK else {
            let err = Self.makeLastError(code: rc)
            recordError(err)
            throw err
        }
        recordError(nil)
    }

    public func createPairingSession() -> APPairingSession? {
        try? createInvite(displayName: "APChat")
    }

    public func verifyInviteCode(_ code: String) -> APPairingSession? {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        // First validate syntax & checksum via real `apchat_v2_invite_parse`
        guard let parsed = try? parseInvite(trimmed), parsed.valid else {
            return nil
        }
        // Attempt online relay accept; if offline (no Box A cached locally), return the parsed pending session
        // ready for relay fetch or Box A exchange — NEVER generating fake randomHex fingerprints!
        if let accepted = try? acceptInvite(uriOrCode: parsed.uri, boxAHex: nil, displayName: "APChat") {
            return accepted
        }
        let pending = APPairingSession(
            role: .acceptor,
            handleHex: parsed.handleHex,
            qrPayload: parsed.uri,
            manualCode: parsed.code,
            safetyCode: "",
            proposedName: "",
            alias: "",
            expiresAt: Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        lock.lock()
        pendingPairingSessions[pending.id] = pending
        lock.unlock()
        return pending
    }

    public func rejectPairing(sessionId: String) {
        lock.lock()
        let session = pendingPairingSessions.removeValue(forKey: sessionId)
        lock.unlock()
        let handle = session?.handleHex ?? ""
        if handle.count == 16 {
            let action = (session?.role == .initiator) ? "invite_cancel" : "invite_reject"
            _ = try? dispatchIntentJSON(
                action: action,
                params: ["handle_hex": handle],
                expectOutput: false
            )
        }
    }

    public func completePairing(sessionId: String, alias: String) -> APContact? {
        let trimmedAlias = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedAlias.isEmpty else { return nil }

        lock.lock()
        var session = pendingPairingSessions[sessionId]
        lock.unlock()
        guard var active = session, active.expiresAt > Date() else { return nil }

        // If initiator hasn't fetched Box B yet, try `apchat_v2_invite_complete` via relay
        if active.peerUserFp.isEmpty && active.role == .initiator && active.handleHex.count == 16 {
            if let completed = try? completeInvite(handleHex: active.handleHex, boxBHex: active.boxBHex.isEmpty ? nil : active.boxBHex) {
                active = completed
            }
        }
        // If acceptor hasn't accepted Box A yet, try `apchat_v2_invite_accept` via relay
        if active.peerUserFp.isEmpty && active.role == .acceptor && !active.qrPayload.isEmpty {
            if let accepted = try? acceptInvite(uriOrCode: active.qrPayload, boxAHex: active.boxAHex.isEmpty ? nil : active.boxAHex, displayName: trimmedAlias) {
                active = accepted
            }
        }

        guard active.peerUserFp.count == 64, active.safetyCode.count >= 64 else {
            return nil
        }

        // Phase 2 of Two-Phase Pairing (M-41): verify 64-hex safety code via C ABI BEFORE marking verified!
        do {
            try verifyContactSafetyCode(userFpHex: active.peerUserFp, safetyCode: active.safetyCode)
        } catch {
            return nil
        }

        lock.lock()
        pendingPairingSessions.removeValue(forKey: sessionId)
        session = nil
        _ = session
        lock.unlock()

        if let svc = try? requireService() {
            let payload: [String: Any] = [
                "user_fp": active.peerUserFp,
                "display_name": trimmedAlias,
                "visibility": "visible",
                "notify_online": false
            ]
            if let data = try? JSONSerialization.data(withJSONObject: payload) {
                _ = data.withUnsafeBytes { raw in
                    let ptr = raw.baseAddress?.assumingMemoryBound(to: CChar.self)
                    return apchat_v2_upsert_contact(svc, ptr, raw.count)
                }
            }
        }
        addCustomAttribute(contactId: active.peerUserFp, key: "safety_code", value: active.safetyCode)
        return fetchContacts().first(where: { $0.id == active.peerUserFp })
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

    // MARK: - Reminders (100% C++ apchat_v2_dispatch_intent / apchat_v2_snapshot("reminders"))

    public func fetchReminders(conversationId: String) -> [APReminder] {
        let convHex = resolveReminderConversationHex(conversationId)
        guard let data = try? snapshotJSON(
            kind: "reminders",
            params: ["conversation_id": convHex]
        ),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let list = obj["reminders"] as? [[String: Any]] else {
            return []
        }
        let uiConvId = uiConversationId(forHex: convHex, fallback: conversationId)
        return list.compactMap { parseReminder($0, conversationId: uiConvId) }
    }

    public func fetchAllReminders() -> [APReminder] {
        var convHexToUiId: [String: String] = [:]
        if !selfConversationIdHex.isEmpty {
            convHexToUiId[selfConversationIdHex] = selfConversationIdHex
        }
        for conv in fetchConversations() where Self.isHex32(conv.id) {
            convHexToUiId[conv.id] = conv.id
        }
        lock.lock()
        for (hex, uiId) in knownReminderConversationMap {
            convHexToUiId[hex] = uiId
        }
        lock.unlock()

        var seenIds = Set<String>()
        var collected: [APReminder] = []

        for (convHex, uiId) in convHexToUiId {
            guard let data = try? snapshotJSON(kind: "reminders", params: ["conversation_id": convHex]),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let list = obj["reminders"] as? [[String: Any]] else {
                continue
            }
            for item in list {
                if let parsed = parseReminder(item, conversationId: uiId),
                   seenIds.insert(parsed.id).inserted {
                    collected.append(parsed)
                }
            }
        }

        if let data = try? snapshotJSON(kind: "reminders"),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let list = obj["reminders"] as? [[String: Any]] {
            let defaultConv = selfConversationIdHex.isEmpty ? "conv-self" : selfConversationIdHex
            for item in list {
                let itemConv = (item["conversation_id"] as? String) ?? defaultConv
                if let parsed = parseReminder(item, conversationId: itemConv),
                   seenIds.insert(parsed.id).inserted {
                    collected.append(parsed)
                }
            }
        }
        return collected
    }

    public func sendReminder(
        conversationId: String,
        fireAt: Date,
        text: String,
        repeatWeekdaysMask: UInt8
    ) -> APReminder {
        let convHex = resolveReminderConversationHex(conversationId)
        lock.lock()
        knownReminderConversationMap[convHex] = conversationId
        lock.unlock()

        let fireAtMs = UInt64(max(0, Int64(fireAt.timeIntervalSince1970 * 1000.0)))
        do {
            if let outData = try dispatchIntentOrRecordError(
                action: "reminder_offer",
                params: [
                    "conversation_id": convHex,
                    "fire_at_ms": fireAtMs,
                    "text": text,
                    "repeat_weekdays_mask": Int(repeatWeekdaysMask & 0x7F)
                ]
            ),
               let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any],
               let parsed = parseReminder(obj, conversationId: conversationId) {
                return parsed
            }
        } catch {
            // Structured error recorded in lastError
        }

        return APReminder(
            id: "",
            conversationId: conversationId,
            senderName: "Já",
            isOutgoing: true,
            fireAt: fireAt,
            text: text,
            state: .declined,
            repeatWeekdaysMask: repeatWeekdaysMask
        )
    }

    public func acceptReminder(conversationId: String, reminderId: String) -> APReminder? {
        let convHex = resolveReminderConversationHex(conversationId)
        guard let outData = try? dispatchIntentOrRecordError(
            action: "reminder_accept",
            params: ["conversation_id": convHex, "reminder_id": reminderId]
        ),
              let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] else {
            return nil
        }
        return parseReminder(obj, conversationId: conversationId)
    }

    public func declineReminder(conversationId: String, reminderId: String) -> APReminder? {
        let convHex = resolveReminderConversationHex(conversationId)
        if let outData = try? dispatchIntentJSON(
            action: "reminder_decline",
            params: ["conversation_id": convHex, "reminder_id": reminderId],
            expectOutput: true
        ),
           let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] {
            recordError(nil)
            return parseReminder(obj, conversationId: conversationId)
        }

        guard let outData = try? dispatchIntentOrRecordError(
            action: "reminder_cancel",
            params: ["conversation_id": convHex, "reminder_id": reminderId]
        ),
              let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] else {
            return nil
        }
        return parseReminder(obj, conversationId: conversationId)
    }

    public func acknowledgeReminder(conversationId: String, reminderId: String) -> APReminder? {
        let convHex = resolveReminderConversationHex(conversationId)
        guard let outData = try? dispatchIntentOrRecordError(
            action: "reminder_ack",
            params: ["conversation_id": convHex, "reminder_id": reminderId]
        ),
              let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] else {
            return nil
        }
        return parseReminder(obj, conversationId: conversationId)
    }

    public func snoozeReminder(conversationId: String, reminderId: String, byMinutes: Int) -> APReminder? {
        let convHex = resolveReminderConversationHex(conversationId)
        let snoozeMs = UInt64(max(1, byMinutes)) * 60_000
        guard let outData = try? dispatchIntentOrRecordError(
            action: "reminder_snooze",
            params: [
                "conversation_id": convHex,
                "reminder_id": reminderId,
                "snooze_ms": snoozeMs
            ]
        ),
              let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] else {
            return nil
        }
        return parseReminder(obj, conversationId: conversationId)
    }

    // MARK: - Notification Preferences (C++ snapshot("app_settings") / save_app_settings)

    public func fetchNotificationPreferences() -> APNotificationPreferences {
        guard let data = try? snapshotJSON(kind: "app_settings"),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .default
        }
        var prefs = APNotificationPreferences.default

        if let privacyRaw = obj["lock_screen_privacy"] as? String {
            switch privacyRaw {
            case "full_preview", "fullPreview":
                prefs.lockScreenPrivacy = .fullPreview
            case "hidden":
                prefs.lockScreenPrivacy = .hidden
            default:
                prefs.lockScreenPrivacy = .senderOnly
            }
        }

        if let soundsJson = obj["notification_sounds_json"] as? String,
           let soundsData = soundsJson.data(using: .utf8),
           let dict = try? JSONSerialization.jsonObject(with: soundsData) as? [String: String] {
            for (catRaw, soundRaw) in dict {
                if let cat = APNotificationCategory(rawValue: catRaw) {
                    prefs.sounds[cat] = APNotificationSound.fromWireValue(soundRaw)
                }
            }
        }
        return prefs
    }

    public func setNotificationSound(
        _ sound: APNotificationSound,
        for category: APNotificationCategory
    ) -> APNotificationPreferences {
        var prefs = fetchNotificationPreferences()
        prefs.sounds[category] = sound
        saveNotificationPreferencesToCore(prefs)
        return prefs
    }

    public func setLockScreenPrivacy(_ privacy: APLockScreenPrivacy) -> APNotificationPreferences {
        var prefs = fetchNotificationPreferences()
        prefs.lockScreenPrivacy = privacy
        saveNotificationPreferencesToCore(prefs)
        return prefs
    }

    private func saveNotificationPreferencesToCore(_ prefs: APNotificationPreferences) {
        var dict: [String: String] = [:]
        for (cat, snd) in prefs.sounds {
            dict[cat.rawValue] = snd.rawValue
        }
        let soundsJson: String
        if let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]),
           let str = String(data: data, encoding: .utf8) {
            soundsJson = str
        } else {
            soundsJson = "{}"
        }
        let privacyWire: String
        switch prefs.lockScreenPrivacy {
        case .senderOnly: privacyWire = "name_only"
        case .fullPreview: privacyWire = "full_preview"
        case .hidden: privacyWire = "hidden"
        }
        _ = try? dispatchIntentJSON(
            action: "save_app_settings",
            params: [
                "lock_screen_privacy": privacyWire,
                "notification_sounds_json": soundsJson
            ],
            expectOutput: false
        )
    }

    // MARK: - Internal Helpers

    private func requireService() throws -> OpaquePointer {
        lock.lock()
        defer { lock.unlock() }
        guard let svc = service, !isClosed else {
            throw LiveAPChatCoreError(
                code: AP_INVALID_ARGUMENT,
                message: "service is closed",
                structuredError: APStructuredCoreError(
                    rc: AP_INVALID_ARGUMENT,
                    code: "closed",
                    category: "internal",
                    errorDomain: "service",
                    subcode: "closed",
                    message: "service is closed"
                )
            )
        }
        return svc
    }

    @discardableResult
    private func dispatchIntentOrRecordError(
        action: String,
        params: [String: Any],
        expectOutput: Bool = true
    ) throws -> Data? {
        do {
            let out = try dispatchIntentJSON(action: action, params: params, expectOutput: expectOutput)
            recordError(nil)
            return out
        } catch let err as LiveAPChatCoreError {
            recordError(err)
            throw err
        } catch {
            let wrapped = LiveAPChatCoreError(code: AP_INTERNAL, message: error.localizedDescription)
            recordError(wrapped)
            throw wrapped
        }
    }

    private static func parseGatewaySnapshot(_ obj: [String: Any]) -> APGatewaySnapshot {
        let stateRaw = (obj["gateway_state"] as? String) ?? "unconfigured"
        let pendingArr = (obj["pending_requests"] as? [[String: Any]]) ?? []
        let parsedRequests: [APPendingDeviceRequest] = pendingArr.compactMap { req in
            guard let pid = (req["pairing_id"] as? String) ?? (req["pairing_id_hex"] as? String),
                  !pid.isEmpty else {
                return nil
            }
            let name = (req["device_name"] as? String) ?? "Nové zařízení"
            let devClass = (req["device_class"] as? String) ?? "computer"
            let newDevId = (req["new_device_id"] as? String) ?? ""
            let pCode = (req["pairing_code"] as? String) ?? (req["pairing_code_hex"] as? String) ?? ""
            let expSec = (req["expires_at"] as? NSNumber)?.doubleValue ?? 0
            let expires: Date? = expSec > 0
                ? Date(timeIntervalSince1970: expSec > 10_000_000_000 ? expSec / 1000.0 : expSec)
                : nil
            return APPendingDeviceRequest(
                pairingIdHex: pid,
                deviceName: name,
                deviceClass: devClass,
                newDeviceIdHex: newDevId,
                pairingCodeHex: pCode,
                expiresAt: expires
            )
        }

        let stepsArr = (obj["onboarding_steps"] as? [[String: Any]]) ?? []
        let parsedSteps: [APOnboardingStep] = stepsArr.compactMap { s in
            guard let id = s["id"] as? String else { return nil }
            return APOnboardingStep(
                id: id,
                state: (s["state"] as? String) ?? "waiting",
                detail: (s["detail"] as? String) ?? ""
            )
        }

        let primaryMismatch = (obj["primary_pin_mismatch"] as? Bool) ?? false
        var code = APGatewayConnectionCode.from(raw: stateRaw)
        if primaryMismatch {
            code = .pinMismatchMitm
        }

        return APGatewaySnapshot(
            gatewayStateCode: code,
            hasTransport: (obj["has_transport"] as? Bool) ?? false,
            started: (obj["started"] as? Bool) ?? false,
            connected: (obj["connected"] as? Bool) ?? false,
            registered: (obj["registered"] as? Bool) ?? false,
            registrationState: (obj["registration_state"] as? String) ?? "unregistered",
            relay: (obj["relay"] as? String) ?? "",
            secondaryRelay: (obj["secondary_relay"] as? String) ?? "",
            activeRelay: (obj["active_relay"] as? String) ?? "primary",
            pinSource: (obj["pin_source"] as? String) ?? "none",
            primaryPinMismatch: primaryMismatch,
            primaryServiceKeyHex: (obj["primary_service_key_hex"] as? String) ?? "",
            invisible: (obj["invisible"] as? Bool) ?? false,
            userId: (obj["user_id"] as? String) ?? "",
            selfDeviceId: (obj["self_device_id"] as? String) ?? "",
            safetyCodeHex: (obj["safety_code_hex"] as? String) ?? "",
            pairingCodeHex: (obj["pairing_code_hex"] as? String) ?? "",
            pendingOperation: (obj["pending_operation"] as? String) ?? "none",
            pendingRequests: parsedRequests,
            onboardingSteps: parsedSteps
        )
    }

    private func parseReminder(_ obj: [String: Any], conversationId: String) -> APReminder? {
        guard let remId = obj["reminder_id"] as? String, !remId.isEmpty else {
            return nil
        }
        let proposerFp = (obj["proposer_user_fp"] as? String) ?? ""
        let fireMs = (obj["fire_at_ms"] as? NSNumber)?.doubleValue ?? 0
        let createdMs = (obj["created_at_ms"] as? NSNumber)?.doubleValue ?? (Date().timeIntervalSince1970 * 1000.0)
        let snoozedMs = (obj["snoozed_until_ms"] as? NSNumber)?.doubleValue ?? 0
        let effectiveMs = snoozedMs > fireMs ? snoozedMs : fireMs
        let text = (obj["text"] as? String) ?? ""
        let maskInt = (obj["repeat_weekdays_mask"] as? Int) ?? 0
        let stateRaw = ((obj["state"] as? String) ?? "pending").lowercased()

        let mappedState: APReminderState
        switch stateRaw {
        case "accepted", "snoozed":
            mappedState = .accepted
        case "declined", "cancelled":
            mappedState = .declined
        case "ringing":
            mappedState = .ringing
        case "acknowledged":
            mappedState = .acknowledged
        default:
            mappedState = .pending
        }

        let isOutgoing = !selfUserFpHex.isEmpty && proposerFp == selfUserFpHex
        let senderName: String
        if isOutgoing {
            senderName = "Já"
        } else if let contact = fetchContacts().first(where: { $0.id == proposerFp }) {
            senderName = contact.displayName
        } else {
            senderName = proposerFp.isEmpty ? "Kontakt" : String(proposerFp.prefix(12))
        }

        return APReminder(
            id: remId,
            conversationId: conversationId,
            senderName: senderName,
            isOutgoing: isOutgoing,
            fireAt: Date(timeIntervalSince1970: effectiveMs / 1000.0),
            createdAt: Date(timeIntervalSince1970: createdMs / 1000.0),
            text: text,
            state: mappedState,
            repeatWeekdaysMask: UInt8(clamping: maskInt & 0x7F)
        )
    }

    private func resolveConversationIdHex(_ rawId: String?, peerName: String) -> String {
        if let rawId, Self.isHex32(rawId) {
            return rawId.lowercased()
        }
        let convs = fetchConversations()
        if !peerName.isEmpty, let match = convs.first(where: { $0.title == peerName && Self.isHex32($0.id) }) {
            return match.id.lowercased()
        }
        if let first = convs.first(where: { Self.isHex32($0.id) }) {
            return first.id.lowercased()
        }
        if Self.isHex32(selfConversationIdHex) {
            return selfConversationIdHex.lowercased()
        }
        return Self.deterministicHex32(from: rawId ?? peerName)
    }

    private func resolveReminderConversationHex(_ conversationId: String) -> String {
        if Self.isHex32(conversationId) {
            return conversationId.lowercased()
        }
        if (conversationId == "conv-self" || conversationId.isEmpty), Self.isHex32(selfConversationIdHex) {
            return selfConversationIdHex.lowercased()
        }
        return Self.deterministicHex32(from: conversationId)
    }

    private func uiConversationId(forHex hex: String, fallback: String) -> String {
        lock.lock()
        let mapped = knownReminderConversationMap[hex]
        lock.unlock()
        return mapped ?? fallback
    }

    private static func isHex32(_ value: String) -> Bool {
        guard value.count == 32 else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 48 && scalar.value <= 57) ||
            (scalar.value >= 65 && scalar.value <= 70) ||
            (scalar.value >= 97 && scalar.value <= 102)
        }
    }

    private static func deterministicHex32(from seed: String) -> String {
        let digest = SHA256.hash(data: Data(seed.utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    private func attrsBool(_ rawAttrs: Any?, key: String) -> Bool {
        guard let dict = rawAttrs as? [String: String], let val = dict[key] else {
            return false
        }
        return val == "true" || val == "1"
    }

    private func commitScratchpadInternal(
        conversationId: String,
        padId: String,
        title: String,
        body: String
    ) -> APScratchpad? {
        guard let outData = try? dispatchIntentOrRecordError(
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
        if let kind = (obj["kind"] as? String)?.lowercased(), !kind.isEmpty {
            let isChatKind = kind.hasPrefix("text")
                || kind.hasPrefix("blob")
                || kind.hasPrefix("media")
                || kind.hasPrefix("file")
            guard isChatKind else { return nil }
        }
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
            isQuickAck: overrideQuickAck ?? false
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

    /// Reads structured C ABI error from `apchat_v2_last_error_json` (H-18: full `error_domain`, `subcode`, `message`, `rc`).
    public static func readLastErrorJson(fallbackRc: Int32 = 0) -> APStructuredCoreError? {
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
        let rcVal = Int32((obj["rc"] as? Int) ?? Int(fallbackRc))
        let errorDomain = (obj["error_domain"] as? String) ?? ""
        let subcode = (obj["subcode"] as? String) ?? ""
        let message = (obj["message"] as? String) ?? ""
        let relayError = (obj["relay_error"] as? String) ?? ""
        let retryAfter = (obj["retry_after_sec"] as? Int) ?? 0
        return APStructuredCoreError(
            rc: rcVal,
            code: code,
            category: category,
            errorDomain: errorDomain,
            subcode: subcode,
            message: message,
            relayError: relayError,
            retryAfterSec: retryAfter
        )
    }

    internal static func makeLastError(code: Int32) -> LiveAPChatCoreError {
        let structured = readLastErrorJson(fallbackRc: code)
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&buf) }
        if apchat_v2_last_error(&buf) == AP_OK, let ptr = buf.data, buf.size > 0 {
            let msg = String(decoding: UnsafeBufferPointer(start: ptr, count: buf.size), as: UTF8.self)
            return LiveAPChatCoreError(code: code, message: msg, structuredError: structured)
        }
        let fallbackMsg = structured?.message.isEmpty == false ? structured!.message : "apchat_v2 error \(code)"
        return LiveAPChatCoreError(code: code, message: fallbackMsg, structuredError: structured)
    }

    private func recordError(_ error: LiveAPChatCoreError?) {
        lock.lock()
        lastCoreError = error
        lock.unlock()
    }

    internal static func secureZero(_ data: inout Data) {
        let count = data.count
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { rawBuf in
            if let base = rawBuf.baseAddress {
                _ = Darwin.memset_s(base, count, 0, count)
            }
        }
    }

    private func apTotpLikeZero(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        let count = bytes.count
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = Darwin.memset_s(base, count, 0, count)
            }
        }
    }

    private static func copyBuffer(_ buf: ap_buffer) -> Data {
        guard let ptr = buf.data, buf.size > 0 else { return Data() }
        return Data(bytes: ptr, count: buf.size)
    }
}

private func withOptionalCString<R>(_ string: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
    if let string {
        return string.withCString { body($0) }
    } else {
        return body(nil)
    }
}
