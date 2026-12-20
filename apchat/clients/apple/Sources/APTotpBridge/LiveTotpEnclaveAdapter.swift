import CryptoKit
import Darwin
import Foundation
import Security
import APTotpContract
import CAPChatTotp
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

// MARK: - Hardware Key Port Protocol & Fail-Closed Keychain Implementation (M-14, M-34, M-36)
// Security invariant:
// - ZERO plaintext `.apple_kek` / `.apple_epoch` file fallbacks anywhere in production code!
// - `TotpKeychainKeyPort` fails closed if Apple Keychain is unavailable.
// - Headless unit tests without Keychain entitlements inject an in-memory `TotpVaultKeyPort` defined strictly in `Tests/`.

public protocol TotpVaultKeyPort: AnyObject, Sendable {
    var onDestroyForTests: (@Sendable () -> Void)? { get set }
    func wrapKey(_ plain: Data) throws -> Data
    func unwrapKey(_ wrapped: Data) throws -> [UInt8]
    func readEpoch() throws -> UInt64
    func writeEpoch(_ epoch: UInt64) throws
    func destroyKeyMaterial() throws
}

private final class TotpKeyPortCallbackBox: @unchecked Sendable {
    let port: any TotpVaultKeyPort

    init(port: any TotpVaultKeyPort) {
        self.port = port
    }
}

/// Fail-closed Apple Keychain key port for `apchat_totp_open_with_key_port`:
/// - AES-256-GCM wrap / unwrap of the vault key and backoff key via `CryptoKit.AES.GCM` with a 32B KEK in Apple Keychain
///   (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
/// - Monotonic 64-bit `read_epoch` / `write_epoch` in Apple Keychain (anti-rollback protection).
public final class TotpKeychainKeyPort: TotpVaultKeyPort, @unchecked Sendable {
    private let lockObj = NSLock()
    private let kekService = "com.ithaca.apchat.totp.keyport.kek"
    private let epochService = "com.ithaca.apchat.totp.keyport.epoch"
    private let accountId: String
    public var onDestroyForTests: (@Sendable () -> Void)?

    public init(vaultPath: String) {
        let canonicalPath = URL(fileURLWithPath: vaultPath).standardizedFileURL.path
        let digest = SHA256.hash(data: Data(canonicalPath.utf8))
        self.accountId = digest.map { String(format: "%02x", $0) }.joined()
    }

    public func wrapKey(_ plain: Data) throws -> Data {
        guard !plain.isEmpty else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "plain key must be non-empty")
        }
        lockObj.lock()
        defer { lockObj.unlock() }

        var kekBytes = try loadOrCreateKekLocked()
        defer { apTotpSecureZeroBytes(&kekBytes) }

        let symmetricKey = SymmetricKey(data: kekBytes)
        let sealed = try AES.GCM.seal(plain, using: symmetricKey)
        guard let combined = sealed.combined else {
            throw LiveTotpError(code: AP_INTERNAL, message: "AES.GCM combined representation unavailable")
        }
        return combined
    }

    public func unwrapKey(_ wrapped: Data) throws -> [UInt8] {
        guard wrapped.count > 28 else {
            throw LiveTotpError(code: AP_VERIFICATION_FAILED, message: "wrapped key too short for AES-GCM")
        }
        lockObj.lock()
        defer { lockObj.unlock() }

        var kekBytes = try loadExistingKekLocked()
        defer { apTotpSecureZeroBytes(&kekBytes) }

        let symmetricKey = SymmetricKey(data: kekBytes)
        let sealedBox = try AES.GCM.SealedBox(combined: wrapped)
        var opened = try AES.GCM.open(sealedBox, using: symmetricKey)
        defer { apTotpSecureZeroData(&opened) }
        return Array(opened)
    }

    public func readEpoch() throws -> UInt64 {
        lockObj.lock()
        defer { lockObj.unlock() }
        return try readEpochLocked()
    }

    public func writeEpoch(_ epoch: UInt64) throws {
        lockObj.lock()
        defer { lockObj.unlock() }

        let current = try readEpochLocked()
        guard epoch >= current else {
            throw LiveTotpError(
                code: AP_VERIFICATION_FAILED,
                message: "monotonic epoch rollback rejected (\(epoch) < \(current))"
            )
        }
        try storeEpochLocked(epoch)
    }

    /// Cryptographically destroys the Keychain KEK during `resetVault()` while preserving the monotonic epoch counter.
    public func destroyKeyMaterial() throws {
        lockObj.lock()
        defer { lockObj.unlock() }

        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kekService,
            kSecAttrAccount as String: accountId
        ]
        let status = SecItemDelete(deleteQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw LiveTotpError(code: AP_DEVICE, message: "Keychain KEK delete failed (\(status))")
        }
    }

    /// Removes both KEK and monotonic epoch Keychain records (used on full device wipe / test cleanup).
    public func purgeAllKeychainRecords() throws {
        lockObj.lock()
        defer { lockObj.unlock() }

        for service in [kekService, epochService] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: accountId
            ]
            let status = SecItemDelete(query as CFDictionary)
            if status != errSecSuccess && status != errSecItemNotFound {
                throw LiveTotpError(code: AP_DEVICE, message: "Keychain purge failed for \(service) (\(status))")
            }
        }
    }

    // MARK: - Fail-Closed Keychain Storage (Zero Disk Fallback)

    private func loadOrCreateKekLocked() throws -> [UInt8] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kekService,
            kSecAttrAccount as String: accountId,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let copyStatus = SecItemCopyMatching(query as CFDictionary, &item)
        if copyStatus == errSecSuccess, var data = item as? Data, data.count == 32 {
            defer { apTotpSecureZeroData(&data) }
            return Array(data)
        }
        guard copyStatus == errSecItemNotFound else {
            throw LiveTotpError(code: AP_DEVICE, message: "Keychain KEK read failed (OSStatus \(copyStatus))")
        }

        var newKey = try Self.generateRandomKey32()
        var keyData = Data(newKey)
        defer { apTotpSecureZeroData(&keyData) }

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kekService,
            kSecAttrAccount as String: accountId,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: keyData
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            apTotpSecureZeroBytes(&newKey)
            throw LiveTotpError(code: AP_DEVICE, message: "Keychain KEK store failed (OSStatus \(addStatus))")
        }
        return newKey
    }

    private func loadExistingKekLocked() throws -> [UInt8] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: kekService,
            kSecAttrAccount as String: accountId,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, var data = item as? Data, data.count == 32 {
            defer { apTotpSecureZeroData(&data) }
            return Array(data)
        }
        throw LiveTotpError(code: AP_VERIFICATION_FAILED, message: "Keychain KEK missing or unreadable (OSStatus \(status))")
    }

    private func readEpochLocked() throws -> UInt64 {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: epochService,
            kSecAttrAccount as String: accountId,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess {
            guard let data = item as? Data, data.count == 8 else {
                throw LiveTotpError(code: AP_FORMAT, message: "Corrupt Keychain epoch size")
            }
            return Self.decodeBigEndianUInt64(data)
        }
        if status == errSecItemNotFound {
            return 0
        }
        throw LiveTotpError(code: AP_DEVICE, message: "Keychain epoch read failed (OSStatus \(status))")
    }

    private func storeEpochLocked(_ epoch: UInt64) throws {
        let encoded = Self.encodeBigEndianUInt64(epoch)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: epochService,
            kSecAttrAccount as String: accountId
        ]
        let updateAttrs: [String: Any] = [
            kSecValueData as String: encoded
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw LiveTotpError(code: AP_DEVICE, message: "Keychain epoch update failed (OSStatus \(updateStatus))")
        }

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: epochService,
            kSecAttrAccount as String: accountId,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: encoded
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw LiveTotpError(code: AP_DEVICE, message: "Keychain epoch add failed (OSStatus \(addStatus))")
        }
    }

    private static func generateRandomKey32() throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard rc == errSecSuccess else {
            throw LiveTotpError(code: AP_INTERNAL, message: "SecRandomCopyBytes failed (\(rc))")
        }
        return bytes
    }

    private static func encodeBigEndianUInt64(_ value: UInt64) -> Data {
        var be = value.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    private static func decodeBigEndianUInt64(_ data: Data) -> UInt64 {
        var result: UInt64 = 0
        for byte in data.prefix(8) {
            result = (result << 8) | UInt64(byte)
        }
        return result
    }
}

private func makeTotpKeyPortCallbacks(userData: UnsafeMutableRawPointer) -> apchat_totp_key_port_callbacks {
    apchat_totp_key_port_callbacks(
        wrap_key: totpKeyPortWrapTrampoline,
        unwrap_key: totpKeyPortUnwrapTrampoline,
        read_epoch: totpKeyPortReadEpochTrampoline,
        write_epoch: totpKeyPortWriteEpochTrampoline,
        user_data: userData,
        destroy: totpKeyPortDestroyTrampoline
    )
}

private func totpKeyPortWrapTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ plainKey: UnsafePointer<UInt8>?,
    _ plainLen: Int,
    _ outWrapped: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int,
    _ outWrappedLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let userData, let plainKey, plainLen > 0, let outWrapped, let outWrappedLen else {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<TotpKeyPortCallbackBox>.fromOpaque(userData).takeUnretainedValue()
    var plainData = Data(bytes: plainKey, count: plainLen)
    defer { apTotpSecureZeroData(&plainData) }

    do {
        let wrapped = try box.port.wrapKey(plainData)
        guard wrapped.count <= outCapacity else {
            return AP_INVALID_ARGUMENT
        }
        wrapped.copyBytes(to: outWrapped, count: wrapped.count)
        outWrappedLen.pointee = wrapped.count
        return AP_OK
    } catch let err as LiveTotpError {
        return err.code
    } catch {
        return AP_DEVICE
    }
}

private func totpKeyPortUnwrapTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ wrappedKey: UnsafePointer<UInt8>?,
    _ wrappedLen: Int,
    _ outPlain: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let wrappedKey, wrappedLen > 0, let outPlain, outCapacity > 0 else {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<TotpKeyPortCallbackBox>.fromOpaque(userData).takeUnretainedValue()
    let wrappedData = Data(bytes: wrappedKey, count: wrappedLen)
    do {
        var plainBytes = try box.port.unwrapKey(wrappedData)
        defer { apTotpSecureZeroBytes(&plainBytes) }
        guard plainBytes.count == outCapacity else {
            return AP_VERIFICATION_FAILED
        }
        plainBytes.withUnsafeBufferPointer { buf in
            if let base = buf.baseAddress {
                outPlain.update(from: base, count: outCapacity)
            }
        }
        return AP_OK
    } catch let err as LiveTotpError {
        return err.code
    } catch {
        return AP_VERIFICATION_FAILED
    }
}

private func totpKeyPortReadEpochTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ outEpoch: UnsafeMutablePointer<UInt64>?
) -> Int32 {
    guard let userData, let outEpoch else {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<TotpKeyPortCallbackBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        outEpoch.pointee = try box.port.readEpoch()
        return AP_OK
    } catch let err as LiveTotpError {
        return err.code
    } catch {
        return AP_IO
    }
}

private func totpKeyPortWriteEpochTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ epoch: UInt64
) -> Int32 {
    guard let userData else {
        return AP_INVALID_ARGUMENT
    }
    let box = Unmanaged<TotpKeyPortCallbackBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        try box.port.writeEpoch(epoch)
        return AP_OK
    } catch let err as LiveTotpError {
        return err.code
    } catch {
        return AP_IO
    }
}

private func totpKeyPortDestroyKeyMaterialTrampoline(_ userData: UnsafeMutableRawPointer?) -> Int32 {
    guard let userData else { return AP_INVALID_ARGUMENT }
    let box = Unmanaged<TotpKeyPortCallbackBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        try box.port.destroyKeyMaterial()
        return AP_OK
    } catch let err as LiveTotpError {
        return err.code
    } catch {
        return AP_DEVICE
    }
}

private func totpKeyPortDestroyTrampoline(_ userData: UnsafeMutableRawPointer?) {
    guard let userData else { return }
    let box = Unmanaged<TotpKeyPortCallbackBox>.fromOpaque(userData).takeRetainedValue()
    box.port.onDestroyForTests?()
}

// MARK: - Hardware Biometric Secret Store Protocol & Fail-Closed SEP Keychain Implementation

public protocol TotpBiometricSecretStore: Sendable {
    func storeBiometricPin(_ pinData: Data, account: String) -> Bool
    func loadBiometricPin(account: String, prompt: String) -> [UInt8]?
    func deleteBiometricPin(account: String)
}

public struct KeychainTotpBiometricSecretStore: TotpBiometricSecretStore, Sendable {
    private let service = "com.ithaca.apchat.totp.biometric.sep"

    public init() {}

    public func storeBiometricPin(_ pinData: Data, account: String) -> Bool {
        guard !pinData.isEmpty else { return false }
        deleteBiometricPin(account: account)

        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryCurrentSet,
            &accessError
        ) else {
            if let accessError {
                _ = accessError.takeRetainedValue()
            }
            return false
        }
        if let accessError {
            _ = accessError.takeRetainedValue()
        }

        var addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessControl as String: accessControl,
            kSecValueData as String: pinData
        ]
        #if canImport(LocalAuthentication)
        let enrollContext = LAContext()
        enrollContext.interactionNotAllowed = true
        addQuery[kSecUseAuthenticationContext as String] = enrollContext
        defer { enrollContext.invalidate() }
        #endif

        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    public func loadBiometricPin(account: String, prompt: String) -> [UInt8]? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        #if canImport(LocalAuthentication)
        let laContext = LAContext()
        laContext.localizedReason = prompt
        query[kSecUseAuthenticationContext as String] = laContext
        defer { laContext.invalidate() }
        #endif

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, var data = item as? Data, !data.isEmpty {
            defer { apTotpSecureZeroData(&data) }
            return Array(data)
        }
        return nil
    }

    public func deleteBiometricPin(account: String) {
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        _ = SecItemDelete(deleteQuery as CFDictionary)
    }
}

// MARK: - Incremental Multi-QR Assembler (libapchat_totp.dylib)

public final class LiveTotpMultiQrAssembler: @unchecked Sendable {
    private let lockObj = NSLock()
    private var handle: OpaquePointer?

    public init() throws {
        var outPtr: OpaquePointer?
        let rc = apchat_totp_multi_qr_create(&outPtr)
        guard rc == AP_OK, let created = outPtr else {
            throw LiveTotpEnclaveAdapter.makeLastError(code: rc)
        }
        self.handle = created
    }

    deinit {
        lockObj.lock()
        let h = handle
        handle = nil
        if let h {
            apchat_totp_multi_qr_destroy(h)
        }
        lockObj.unlock()
    }

    public func feed(frame: String) throws -> APTotpMultiQrProgress {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard let h = handle else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "multi_qr assembler is closed")
        }
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_totp_buffer_free(&outBuf) }

        let frameBytes = Array(frame.utf8)
        let rc: Int32 = frameBytes.withUnsafeBufferPointer { buf in
            let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
            return apchat_totp_multi_qr_feed(h, ptr, buf.count, &outBuf)
        }
        guard rc == AP_OK else {
            throw LiveTotpEnclaveAdapter.makeLastError(code: rc)
        }
        let data = LiveTotpEnclaveAdapter.copyBuffer(outBuf)
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return APTotpMultiQrProgress(
                received: (obj["received"] as? Int) ?? 0,
                total: (obj["total"] as? Int) ?? 0,
                complete: (obj["complete"] as? Bool) ?? false
            )
        }
        return APTotpMultiQrProgress(received: 0, total: 0, complete: false)
    }

    public func finalizeImport(
        into adapter: LiveTotpEnclaveAdapter,
        qrKeyHex: String,
        pin6: String
    ) throws -> APTotpImportSummary {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard let h = handle else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "multi_qr assembler is closed")
        }
        return try adapter.finalizeMultiQrAssembler(h, qrKeyHex: qrKeyHex, pin6: pin6)
    }
}

// MARK: - Live TOTP Enclave Error

public struct LiveTotpError: Error, Sendable, Equatable, CustomStringConvertible {
    public let code: Int32
    public let message: String

    public init(code: Int32, message: String) {
        self.code = code
        self.message = message
    }

    public var description: String {
        "LiveTotpError(code: \(code), message: \(message))"
    }
}

// MARK: - Live TotpEnclavePort Adapter (libapchat_totp.dylib, 100% Isolated from CAPChatV2 & APCoreBridge)

public final class LiveTotpEnclaveAdapter: TotpEnclavePort, @unchecked Sendable {
    private let lockObj = NSLock()
    private var vault: OpaquePointer?
    private var activeAssembler: LiveTotpMultiQrAssembler?
    private let vaultPath: String
    private var attempts: Int = 0
    private let maxAttemptsHint: Int
    private let biometricStore: any TotpBiometricSecretStore
    private let biometricAccount: String
    public let keyPort: any TotpVaultKeyPort

    private static let strictOtpLabelAllowed: CharacterSet = {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/:?&=#%+")
        return allowed
    }()

    public static var apiVersion: UInt32 {
        apchat_totp_api_version()
    }

    public init(
        vaultPath: String,
        kdfIterations: UInt32 = 0,
        maxAttemptsHint: Int = 5,
        keyPort: (any TotpVaultKeyPort)? = nil,
        biometricStore: any TotpBiometricSecretStore = KeychainTotpBiometricSecretStore()
    ) throws {
        let canonicalURL = URL(fileURLWithPath: vaultPath).standardizedFileURL
        self.vaultPath = canonicalURL.path
        self.maxAttemptsHint = maxAttemptsHint
        self.biometricStore = biometricStore

        try apTotpProtectVaultDirectory(canonicalURL.deletingLastPathComponent())

        let pathDigest = SHA256.hash(data: Data(canonicalURL.path.utf8))
        self.biometricAccount = "vault:" + pathDigest.map { String(format: "%02x", $0) }.joined()

        let resolvedPort: any TotpVaultKeyPort = keyPort ?? TotpKeychainKeyPort(vaultPath: canonicalURL.path)
        self.keyPort = resolvedPort

        let box = TotpKeyPortCallbackBox(port: resolvedPort)
        let retainedBox = Unmanaged.passRetained(box)
        var callbacks = makeTotpKeyPortCallbacks(userData: retainedBox.toOpaque())

        var outVault: OpaquePointer?
        let rc = canonicalURL.path.withCString { pathPtr in
            apchat_totp_open_with_key_port(pathPtr, kdfIterations, &callbacks, &outVault)
        }
        guard rc == AP_OK, let opened = outVault else {
            retainedBox.release()
            throw Self.makeLastError(code: rc)
        }
        _ = apchat_totp_set_destroy_key_callback(opened, totpKeyPortDestroyKeyMaterialTrampoline)
        self.vault = opened
    }

    deinit {
        lockObj.lock()
        let v = vault
        vault = nil
        activeAssembler = nil
        if let v {
            _ = apchat_totp_lock(v)
            apchat_totp_free(v)
        }
        lockObj.unlock()
    }

    public var vaultExists: Bool {
        FileManager.default.fileExists(atPath: vaultPath)
    }

    /// Enrolls PIN for hardware biometric unlock in Apple Keychain (`SecAccessControl` `.biometryCurrentSet`).
    @discardableResult
    public func enrollBiometricUnlock(pin: String) -> Bool {
        var pinData = Data(pin.utf8)
        defer { apTotpSecureZeroData(&pinData) }
        return biometricStore.storeBiometricPin(pinData, account: biometricAccount)
    }

    // MARK: - Synchronized Vault Access

    private func withVault<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard let v = vault else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "totp vault handle is closed")
        }
        return try body(v)
    }

    private func markVaultFileExcludedFromBackup() {
        var url = URL(fileURLWithPath: vaultPath)
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        _ = Darwin.chmod(url.path, S_IRUSR | S_IWUSR)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    // MARK: - Vault Creation, Reset & Direct URI API

    public func createPin(_ pin: String) throws {
        try createWithPin(pin)
    }

    public func createWithPin(_ pin: String) throws {
        var pinBytes = Array(pin.utf8)
        defer { apTotpSecureZeroBytes(&pinBytes) }

        try withVault { v in
            let rc: Int32 = pinBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_create_pin(v, ptr, buf.count)
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            attempts = 0
        }
        markVaultFileExcludedFromBackup()
    }

    /// Locks the vault in RAM, zeroizes secrets, shreds the Keychain KEK (`destroy_key` callback) + biometric item, and securely deletes the vault file.
    public func resetVault() throws {
        biometricStore.deleteBiometricPin(account: biometricAccount)
        try withVault { v in
            activeAssembler = nil
            let rc = apchat_totp_reset_vault(v)
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            attempts = 0
        }
    }

    @discardableResult
    public func addUri(_ otpauthUri: String) throws -> String {
        var uriBytes = Array(otpauthUri.utf8)
        defer { apTotpSecureZeroBytes(&uriBytes) }

        let id = try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let rc: Int32 = uriBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_add_uri(v, ptr, buf.count, &outBuf)
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            let data = Self.copyBuffer(outBuf)
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let entryId = obj["id"] as? String {
                return entryId
            }
            return ""
        }
        markVaultFileExcludedFromBackup()
        return id
    }

    public func listCodesOrThrow(at date: Date = Date()) throws -> [APTotpAccount] {
        try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let nowSec = UInt64(max(0, Int64(date.timeIntervalSince1970)))
            let rc = apchat_totp_list_codes(v, nowSec, &outBuf)
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            return try Self.parseCodesBuffer(outBuf)
        }
    }

    public func listCodesNow() throws -> [APTotpAccount] {
        try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let rc = apchat_totp_list_codes_now(v, &outBuf)
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            return try Self.parseCodesBuffer(outBuf)
        }
    }

    public func verifyCurrentCode(entryIdHex: String? = nil, code6: String) throws -> Bool {
        var cCode = Array(code6.utf8)
        cCode.append(0)
        defer { apTotpSecureZeroBytes(&cCode) }

        return try withVault { v in
            var matched: Int32 = 0
            let rc: Int32 = cCode.withUnsafeBufferPointer { codeBuf in
                let codePtr = UnsafeRawPointer(codeBuf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                if let entryIdHex, !entryIdHex.isEmpty {
                    return entryIdHex.withCString { entryPtr in
                        apchat_totp_verify_current_code(v, entryPtr, codePtr, &matched)
                    }
                } else {
                    return apchat_totp_verify_current_code(v, nil, codePtr, &matched)
                }
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            return matched != 0
        }
    }

    // MARK: - TotpEnclavePort

    public var isUnlocked: Bool {
        (try? withVault { v in
            var flag: Int32 = 0
            guard apchat_totp_is_unlocked(v, &flag) == AP_OK else { return false }
            return flag != 0
        }) ?? false
    }

    public var failedPinAttempts: Int {
        lockObj.lock()
        defer { lockObj.unlock() }
        return attempts
    }

    public func unlockWithBiometrics() throws {
        guard var pinBytes = biometricStore.loadBiometricPin(
            account: biometricAccount,
            prompt: "Odemknout izolovaný TOTP trezor"
        ), !pinBytes.isEmpty else {
            throw APTotpUnlockError.biometryUnavailable
        }
        defer { apTotpSecureZeroBytes(&pinBytes) }

        try withVault { v in
            let rc: Int32 = pinBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_unlock_pin_now(v, ptr, buf.count)
            }
            if rc == AP_OK {
                attempts = 0
                return
            }
            if rc == AP_BUSY {
                let status = Self.readBackoffStatus(v)
                attempts = max(attempts + 1, status.failedAttempts)
                let retry = max(1, status.remainingLockoutSeconds(at: Date()))
                throw APTotpUnlockError.lockedOut(retryAfterSeconds: retry)
            }
            throw APTotpUnlockError.biometryUnavailable
        }
    }

    public func unlockWithBiometricsAsync() async throws {
        try await Task.detached(priority: .userInitiated) { [self] in
            try self.unlockWithBiometrics()
        }.value
    }

    public func unlockWithPinNow(_ pin: String) throws {
        var pinBytes = Array(pin.utf8)
        defer { apTotpSecureZeroBytes(&pinBytes) }

        try withVault { v in
            let rc: Int32 = pinBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_unlock_pin_now(v, ptr, buf.count)
            }
            try handleUnlockReturnCode(rc, vault: v, referenceDate: Date())
        }
    }

    public func unlockWithPin(_ pin: String) throws {
        try unlockWithPinNow(pin)
    }

    public func unlockWithPin(_ pin: String, at date: Date) throws {
        var pinBytes = Array(pin.utf8)
        defer { apTotpSecureZeroBytes(&pinBytes) }

        try withVault { v in
            let nowMs = UInt64(max(0, Int64(date.timeIntervalSince1970 * 1000.0)))
            let rc: Int32 = pinBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_unlock_pin(v, ptr, buf.count, nowMs)
            }
            try handleUnlockReturnCode(rc, vault: v, referenceDate: date)
        }
    }

    private func handleUnlockReturnCode(_ rc: Int32, vault: OpaquePointer, referenceDate: Date) throws {
        if rc == AP_OK {
            attempts = 0
            return
        }
        switch rc {
        case AP_BUSY:
            let status = Self.readBackoffStatus(vault)
            attempts = max(attempts + 1, status.failedAttempts)
            let retry = max(1, status.remainingLockoutSeconds(at: referenceDate))
            throw APTotpUnlockError.lockedOut(retryAfterSeconds: retry)
        case AP_VERIFICATION_FAILED, AP_INVALID_ARGUMENT:
            let status = Self.readBackoffStatus(vault)
            attempts = max(attempts + 1, status.failedAttempts)
            let remaining = max(0, maxAttemptsHint - attempts)
            throw APTotpUnlockError.invalidPin(remainingAttempts: remaining)
        default:
            throw Self.makeLastError(code: rc)
        }
    }

    public func lock() {
        _ = try? withVault { v in
            activeAssembler = nil
            _ = apchat_totp_lock(v)
        }
    }

    public func currentCodes(at date: Date) -> [APTotpAccount] {
        (try? listCodesOrThrow(at: date)) ?? []
    }

    public static func buildValidatedOtpAuthUri(
        issuer: String,
        label: String,
        secretBase32: String
    ) throws -> String {
        let cleanSecret = secretBase32
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .uppercased()

        guard !cleanSecret.isEmpty,
              cleanSecret.unicodeScalars.allSatisfy({ scalar in
                  (scalar.value >= 65 && scalar.value <= 90) || // A-Z
                  (scalar.value >= 50 && scalar.value <= 55) || // 2-7
                  scalar.value == 61                            // '='
              }) else {
            throw LiveTotpError(
                code: AP_INVALID_ARGUMENT,
                message: "secretBase32 contains characters outside RFC 4648 Base32 alphabet (A-Z, 2-7, =)"
            )
        }

        guard let encodedIssuer = issuer.addingPercentEncoding(withAllowedCharacters: strictOtpLabelAllowed),
              let encodedLabel = label.addingPercentEncoding(withAllowedCharacters: strictOtpLabelAllowed) else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "failed to percent-encode issuer or label")
        }

        var components = URLComponents()
        components.scheme = "otpauth"
        components.host = "totp"
        components.percentEncodedPath = encodedIssuer.isEmpty
            ? "/\(encodedLabel)"
            : "/\(encodedIssuer):\(encodedLabel)"

        var items: [URLQueryItem] = [URLQueryItem(name: "secret", value: cleanSecret)]
        if !issuer.isEmpty {
            items.append(URLQueryItem(name: "issuer", value: issuer))
        }
        components.queryItems = items

        guard let uri = components.string else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "failed to construct otpauth URI")
        }
        return uri
    }

    public func addAccount(issuer: String, label: String, secretBase32: String) throws {
        let uri = try Self.buildValidatedOtpAuthUri(issuer: issuer, label: label, secretBase32: secretBase32)
        _ = try addUri(uri)
    }

    public func removeEntry(id: String) throws {
        try withVault { v in
            let rc = id.withCString { idPtr in
                apchat_totp_remove_entry(v, idPtr)
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
        }
        markVaultFileExcludedFromBackup()
    }

    // MARK: - .aptotp Export/Import, Multi-QR (Batch & Incremental 1..N), Passphrase & Entry URI

    public func exportAptotp(passphrase: String) throws -> Data {
        var passBytes = Array(passphrase.utf8)
        defer { apTotpSecureZeroBytes(&passBytes) }

        return try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let rc: Int32 = passBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_export_aptotp(v, ptr, buf.count, &outBuf)
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            return Self.copyBuffer(outBuf)
        }
    }

    public func importAptotp(data: Data, passphrase: String) throws -> APTotpImportSummary {
        var passBytes = Array(passphrase.utf8)
        defer { apTotpSecureZeroBytes(&passBytes) }

        let summary = try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let rc: Int32 = data.withUnsafeBytes { dataRaw in
                let dataPtr = dataRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                return passBytes.withUnsafeBufferPointer { passBuf in
                    let passPtr = UnsafeRawPointer(passBuf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                    return apchat_totp_import_aptotp(v, dataPtr, dataRaw.count, passPtr, passBuf.count, &outBuf)
                }
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            return Self.parseImportSummary(Self.copyBuffer(outBuf))
        }
        markVaultFileExcludedFromBackup()
        return summary
    }

    @discardableResult
    public func exportAptotpFile(path: String, passphrase: String) throws -> Int {
        let encrypted = try exportAptotp(passphrase: passphrase)
        let targetURL = URL(fileURLWithPath: path).standardizedFileURL
        try FileManager.default.createDirectory(
            at: targetURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try encrypted.write(to: targetURL, options: .atomic)
        _ = Darwin.chmod(targetURL.path, S_IRUSR | S_IWUSR)
        return encrypted.count
    }

    public func importAptotpFile(path: String, passphrase: String) throws -> APTotpImportSummary {
        let targetURL = URL(fileURLWithPath: path).standardizedFileURL
        let encrypted = try Data(contentsOf: targetURL)
        return try importAptotp(data: encrypted, passphrase: passphrase)
    }

    public func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport {
        var pinBytes = Array(pin6.utf8)
        defer { apTotpSecureZeroBytes(&pinBytes) }

        return try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let rc: Int32 = pinBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_export_multi_qr(v, ptr, buf.count, &outBuf)
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            let data = Self.copyBuffer(outBuf)
            guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let transferId = obj["transfer_id"] as? String,
                  let qrKeyHex = obj["qr_key_hex"] as? String,
                  let frames = obj["frames"] as? [String] else {
                throw LiveTotpError(code: AP_FORMAT, message: "export_multi_qr returned invalid JSON")
            }
            return APTotpMultiQrExport(transferId: transferId, qrKeyHex: qrKeyHex, frames: frames)
        }
    }

    public func importMultiQr(frames: [String], qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        var pinBytes = Array(pin6.utf8)
        defer { apTotpSecureZeroBytes(&pinBytes) }

        let summary = try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let cStrings: [UnsafeMutablePointer<CChar>?] = frames.map { strdup($0) }
            defer {
                for ptr in cStrings {
                    if let ptr { free(ptr) }
                }
            }
            let constPtrs: [UnsafePointer<CChar>?] = cStrings.map { UnsafePointer($0) }

            let rc: Int32 = constPtrs.withUnsafeBufferPointer { frameBuf in
                qrKeyHex.withCString { keyPtr in
                    pinBytes.withUnsafeBufferPointer { pBuf in
                        let pPtr = UnsafeRawPointer(pBuf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                        return apchat_totp_import_multi_qr(
                            v,
                            frameBuf.baseAddress,
                            frameBuf.count,
                            keyPtr,
                            pPtr,
                            pBuf.count,
                            &outBuf
                        )
                    }
                }
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            return Self.parseImportSummary(Self.copyBuffer(outBuf))
        }
        markVaultFileExcludedFromBackup()
        return summary
    }

    public func resetMultiQrAssembler() throws {
        let fresh = try LiveTotpMultiQrAssembler()
        lockObj.lock()
        activeAssembler = fresh
        lockObj.unlock()
    }

    public func feedMultiQrFrame(_ frame: String) throws -> APTotpMultiQrProgress {
        lockObj.lock()
        let assembler: LiveTotpMultiQrAssembler
        if let existing = activeAssembler {
            assembler = existing
        } else {
            lockObj.unlock()
            let created = try LiveTotpMultiQrAssembler()
            lockObj.lock()
            if let raced = activeAssembler {
                assembler = raced
            } else {
                activeAssembler = created
                assembler = created
            }
        }
        lockObj.unlock()
        return try assembler.feed(frame: frame)
    }

    public func finalizeMultiQrImport(qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        lockObj.lock()
        let assembler = activeAssembler
        activeAssembler = nil
        lockObj.unlock()
        guard let assembler else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "no active multi-QR scan assembler")
        }
        let summary = try assembler.finalizeImport(into: self, qrKeyHex: qrKeyHex, pin6: pin6)
        markVaultFileExcludedFromBackup()
        return summary
    }

    internal func finalizeMultiQrAssembler(
        _ assembler: OpaquePointer,
        qrKeyHex: String,
        pin6: String
    ) throws -> APTotpImportSummary {
        var pinBytes = Array(pin6.utf8)
        defer { apTotpSecureZeroBytes(&pinBytes) }

        return try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let rc: Int32 = qrKeyHex.withCString { keyPtr in
                pinBytes.withUnsafeBufferPointer { pBuf in
                    let pPtr = UnsafeRawPointer(pBuf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                    return apchat_totp_multi_qr_finalize_import(assembler, v, keyPtr, pPtr, pBuf.count, &outBuf)
                }
            }
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }
            return Self.parseImportSummary(Self.copyBuffer(outBuf))
        }
    }

    public func generatePassphrase() throws -> String {
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_totp_buffer_free(&outBuf) }

        let rc = apchat_totp_generate_passphrase(&outBuf)
        guard rc == AP_OK, let ptr = outBuf.data, outBuf.size > 0 else {
            throw Self.makeLastError(code: rc)
        }
        return String(decoding: UnsafeBufferPointer(start: ptr, count: outBuf.size), as: UTF8.self)
    }

    public func exportEntryUri(id: String) throws -> String {
        try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let rc = id.withCString { idPtr in
                apchat_totp_export_entry_uri(v, idPtr, &outBuf)
            }
            guard rc == AP_OK, let ptr = outBuf.data, outBuf.size > 0 else {
                throw Self.makeLastError(code: rc)
            }
            return String(decoding: UnsafeBufferPointer(start: ptr, count: outBuf.size), as: UTF8.self)
        }
    }

    public func backoffStatus() -> APTotpBackoffStatus {
        (try? withVault { v in Self.readBackoffStatus(v) })
            ?? APTotpBackoffStatus(failedAttempts: failedPinAttempts, lockoutUntilMs: 0)
    }

    // MARK: - Internal Helpers

    private static func parseCodesBuffer(_ outBuf: ap_buffer) throws -> [APTotpAccount] {
        let data = copyBuffer(outBuf)
        guard !data.isEmpty,
              let arr = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return arr.compactMap { item -> APTotpAccount? in
            guard let id = item["id"] as? String,
                  let code = item["code"] as? String else {
                return nil
            }
            let issuer = (item["issuer"] as? String) ?? ""
            let account = (item["account"] as? String) ?? ""
            let digits = (item["digits"] as? Int) ?? 6
            let period = (item["period"] as? Int) ?? 30
            let remaining = (item["remaining_sec"] as? Int) ?? 0
            return APTotpAccount(
                id: id,
                issuer: issuer,
                label: account,
                digits: digits,
                period: period,
                currentCode: code,
                secondsRemaining: remaining
            )
        }
    }

    private static func readBackoffStatus(_ vault: OpaquePointer) -> APTotpBackoffStatus {
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_totp_buffer_free(&outBuf) }
        guard apchat_totp_backoff_status(vault, &outBuf) == AP_OK else {
            return APTotpBackoffStatus(failedAttempts: 0, lockoutUntilMs: 0)
        }
        let data = copyBuffer(outBuf)
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let failed = (obj["failed_attempts"] as? Int) ?? 0
            let untilMs = (obj["lockout_until_ms"] as? NSNumber)?.uint64Value ?? 0
            return APTotpBackoffStatus(failedAttempts: failed, lockoutUntilMs: untilMs)
        }
        return APTotpBackoffStatus(failedAttempts: 0, lockoutUntilMs: 0)
    }

    private static func parseImportSummary(_ data: Data) -> APTotpImportSummary {
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return APTotpImportSummary(
                added: (obj["added"] as? Int) ?? 0,
                skippedDuplicates: (obj["skipped_duplicates"] as? Int) ?? 0
            )
        }
        return APTotpImportSummary(added: 0, skippedDuplicates: 0)
    }

    internal static func makeLastError(code: Int32) -> LiveTotpError {
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_totp_buffer_free(&buf) }
        if apchat_totp_last_error(&buf) == AP_OK, let ptr = buf.data, buf.size > 0 {
            let msg = String(decoding: UnsafeBufferPointer(start: ptr, count: buf.size), as: UTF8.self)
            return LiveTotpError(code: code, message: msg)
        }
        return LiveTotpError(code: code, message: "apchat_totp error \(code)")
    }

    internal static func copyBuffer(_ buf: ap_buffer) -> Data {
        guard let ptr = buf.data, buf.size > 0 else { return Data() }
        return Data(bytes: ptr, count: buf.size)
    }
}
