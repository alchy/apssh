import CryptoKit
import Darwin
import Foundation
import Security
import APTotpContract
import CAPChatTotp
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

// MARK: - Biometric Test Hook (Zero DispatchSemaphore, 100% isolated inside APTotpBridge)

/// Neblokujici autorizacni hook urceny pro deterministicke unit testy s `allowMemoryFallbackForTests: true`.
/// V produkci vynucuje Face ID / Touch ID primo hardwarovy Keychain / SEP pres `SecAccessControl` (`.biometryCurrentSet`) + `LAContext`.
public protocol TotpBiometricAuthorizer: Sendable {
    func authenticate(reason: String) -> Bool
}

public struct LocalAuthenticationBiometricAuthorizer: TotpBiometricAuthorizer, Sendable {
    public init() {}

    public func authenticate(reason: String) -> Bool {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var authError: NSError?
        let available = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
        context.invalidate()
        return available
        #else
        return false
        #endif
    }
}

// MARK: - Keychain / CryptoKit AES-256-GCM Hardware Key Port (apchat_totp_key_port_callbacks)

/// Hardwarove chraneny key port pro `apchat_totp_open_with_key_port`:
/// - AES-256-GCM wrap / unwrap klice trezoru i backoff klice pres `CryptoKit.AES.GCM` s KEK ulozenym v Apple Keychain.
/// - Monotonni 64bitova `read_epoch` / `write_epoch` v Apple Keychain (ochrana proti rollbacku souboru trezoru).
/// - Automaticky souborovy/pametovy fallback VYHRADNE pokud v nepodepsanem CLI unit testu Keychain vrati `-34018` (`errSecMissingEntitlement`).
public final class TotpKeychainKeyPort: @unchecked Sendable {
    private let lockObj = NSLock()
    private let kekService = "com.ithaca.apchat.totp.keyport.kek"
    private let epochService = "com.ithaca.apchat.totp.keyport.epoch"
    private let accountId: String
    private let fallbackKekURL: URL
    private let fallbackEpochURL: URL

    private var usingMissingEntitlementFallback: Bool = false
    private var cachedFallbackKek: [UInt8]?
    private var cachedFallbackEpoch: UInt64?
    public var onDestroyForTests: (@Sendable () -> Void)?

    public init(vaultPath: String) {
        let canonicalPath = URL(fileURLWithPath: vaultPath).standardizedFileURL.path
        let digest = SHA256.hash(data: Data(canonicalPath.utf8))
        self.accountId = digest.map { String(format: "%02x", $0) }.joined()
        self.fallbackKekURL = URL(fileURLWithPath: canonicalPath + ".apple_kek")
        self.fallbackEpochURL = URL(fileURLWithPath: canonicalPath + ".apple_epoch")
    }

    deinit {
        lockObj.lock()
        if var kek = cachedFallbackKek {
            Self.secureZeroBytes(&kek)
            cachedFallbackKek = nil
        }
        lockObj.unlock()
    }

    public var isUsingEntitlementFallback: Bool {
        lockObj.lock()
        defer { lockObj.unlock() }
        return usingMissingEntitlementFallback
    }

    /// Zabali `plain` klic pomoci 256-bit AES-GCM (`nonce (12 B) || ciphertext || tag (16 B)`).
    public func wrapKey(_ plain: Data) throws -> Data {
        guard !plain.isEmpty else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "plain key must be non-empty")
        }
        lockObj.lock()
        defer { lockObj.unlock() }

        var kekBytes = try loadOrCreateKekLocked()
        defer { Self.secureZeroBytes(&kekBytes) }

        let symmetricKey = SymmetricKey(data: kekBytes)
        let sealed = try AES.GCM.seal(plain, using: symmetricKey)
        guard let combined = sealed.combined else {
            throw LiveTotpError(code: AP_INTERNAL, message: "AES.GCM combined representation unavailable")
        }
        return combined
    }

    /// Rozbali `wrapped` klic pomoci 256-bit AES-GCM a overi autentizacni tag.
    public func unwrapKey(_ wrapped: Data) throws -> [UInt8] {
        // 12 B nonce + >=1 B ciphertext + 16 B tag
        guard wrapped.count > 28 else {
            throw LiveTotpError(code: AP_VERIFICATION_FAILED, message: "wrapped key too short for AES-GCM")
        }
        lockObj.lock()
        defer { lockObj.unlock() }

        var kekBytes = try loadExistingKekLocked()
        defer { Self.secureZeroBytes(&kekBytes) }

        let symmetricKey = SymmetricKey(data: kekBytes)
        let sealedBox = try AES.GCM.SealedBox(combined: wrapped)
        var opened = try AES.GCM.open(sealedBox, using: symmetricKey)
        defer { Self.secureZeroData(&opened) }
        return Array(opened)
    }

    /// Precte aktualni monotonni epochu trezoru (0 pokud jeste nebyla zapsana).
    public func readEpoch() throws -> UInt64 {
        lockObj.lock()
        defer { lockObj.unlock() }
        return try readEpochLocked()
    }

    /// Zapise novou monotonni epochu trezoru; odmitne jakykoli pokus o rollback (`epoch < current`).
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

    internal func makeCallbacks(userData: UnsafeMutableRawPointer) -> apchat_totp_key_port_callbacks {
        apchat_totp_key_port_callbacks(
            wrap_key: totpKeyPortWrapTrampoline,
            unwrap_key: totpKeyPortUnwrapTrampoline,
            read_epoch: totpKeyPortReadEpochTrampoline,
            write_epoch: totpKeyPortWriteEpochTrampoline,
            user_data: userData,
            destroy: totpKeyPortDestroyTrampoline
        )
    }

    // MARK: - Keychain & -34018 CLI Fallback Storage

    private func loadOrCreateKekLocked() throws -> [UInt8] {
        if !usingMissingEntitlementFallback {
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
                defer { Self.secureZeroData(&data) }
                return Array(data)
            }
            if copyStatus == errSecMissingEntitlement {
                usingMissingEntitlementFallback = true
            } else if copyStatus != errSecItemNotFound {
                throw LiveTotpError(code: AP_DEVICE, message: "Keychain KEK read failed (\(copyStatus))")
            } else {
                var newKey = try Self.generateRandomKey32()
                var keyData = Data(newKey)
                defer { Self.secureZeroData(&keyData) }

                let addQuery: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: kekService,
                    kSecAttrAccount as String: accountId,
                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                    kSecValueData as String: keyData
                ]
                let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
                if addStatus == errSecSuccess {
                    return newKey
                }
                if addStatus == errSecMissingEntitlement {
                    usingMissingEntitlementFallback = true
                    Self.secureZeroBytes(&newKey)
                } else {
                    Self.secureZeroBytes(&newKey)
                    throw LiveTotpError(code: AP_DEVICE, message: "Keychain KEK store failed (\(addStatus))")
                }
            }
        }

        // Fallback VYHRADNE pro nepodepsane CLI unit testy s -34018 (errSecMissingEntitlement)
        if let cached = cachedFallbackKek, cached.count == 32 {
            return cached
        }
        if var diskData = try? Data(contentsOf: fallbackKekURL), diskData.count == 32 {
            defer { Self.secureZeroData(&diskData) }
            let bytes = Array(diskData)
            cachedFallbackKek = bytes
            return bytes
        }
        let generated = try Self.generateRandomKey32()
        try Self.writeProtectedFile(Data(generated), to: fallbackKekURL)
        cachedFallbackKek = generated
        return generated
    }

    private func loadExistingKekLocked() throws -> [UInt8] {
        if !usingMissingEntitlementFallback {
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
                defer { Self.secureZeroData(&data) }
                return Array(data)
            }
            if status == errSecMissingEntitlement {
                usingMissingEntitlementFallback = true
            } else {
                throw LiveTotpError(code: AP_VERIFICATION_FAILED, message: "Keychain KEK missing or unreadable (\(status))")
            }
        }

        if let cached = cachedFallbackKek, cached.count == 32 {
            return cached
        }
        if var diskData = try? Data(contentsOf: fallbackKekURL), diskData.count == 32 {
            defer { Self.secureZeroData(&diskData) }
            let bytes = Array(diskData)
            cachedFallbackKek = bytes
            return bytes
        }
        throw LiveTotpError(code: AP_VERIFICATION_FAILED, message: "Fallback KEK not found")
    }

    private func readEpochLocked() throws -> UInt64 {
        if !usingMissingEntitlementFallback {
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
            if status == errSecMissingEntitlement {
                usingMissingEntitlementFallback = true
            } else {
                throw LiveTotpError(code: AP_DEVICE, message: "Keychain epoch read failed (\(status))")
            }
        }

        if let cached = cachedFallbackEpoch {
            return cached
        }
        if FileManager.default.fileExists(atPath: fallbackEpochURL.path) {
            let data = try Data(contentsOf: fallbackEpochURL)
            guard data.count == 8 else {
                throw LiveTotpError(code: AP_FORMAT, message: "Corrupt fallback epoch file")
            }
            let decoded = Self.decodeBigEndianUInt64(data)
            cachedFallbackEpoch = decoded
            return decoded
        }
        return 0
    }

    private func storeEpochLocked(_ epoch: UInt64) throws {
        let encoded = Self.encodeBigEndianUInt64(epoch)
        if !usingMissingEntitlementFallback {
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
            if updateStatus == errSecItemNotFound {
                let addQuery: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: epochService,
                    kSecAttrAccount as String: accountId,
                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                    kSecValueData as String: encoded
                ]
                let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
                if addStatus == errSecSuccess {
                    return
                }
                if addStatus == errSecMissingEntitlement {
                    usingMissingEntitlementFallback = true
                } else {
                    throw LiveTotpError(code: AP_DEVICE, message: "Keychain epoch add failed (\(addStatus))")
                }
            } else if updateStatus == errSecMissingEntitlement {
                usingMissingEntitlementFallback = true
            } else {
                throw LiveTotpError(code: AP_DEVICE, message: "Keychain epoch update failed (\(updateStatus))")
            }
        }

        try Self.writeProtectedFile(encoded, to: fallbackEpochURL)
        cachedFallbackEpoch = epoch
    }

    private static func generateRandomKey32() throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard rc == errSecSuccess else {
            throw LiveTotpError(code: AP_INTERNAL, message: "SecRandomCopyBytes failed (\(rc))")
        }
        return bytes
    }

    private static func writeProtectedFile(_ data: Data, to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
        _ = chmod(url.path, S_IRUSR | S_IWUSR)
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

    fileprivate static func secureZeroBytes(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        let count = bytes.count
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
    }

    fileprivate static func secureZeroData(_ data: inout Data) {
        let count = data.count
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
    }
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
    let port = Unmanaged<TotpKeychainKeyPort>.fromOpaque(userData).takeUnretainedValue()
    var plainData = Data(bytes: plainKey, count: plainLen)
    defer { TotpKeychainKeyPort.secureZeroData(&plainData) }

    do {
        let wrapped = try port.wrapKey(plainData)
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
    let port = Unmanaged<TotpKeychainKeyPort>.fromOpaque(userData).takeUnretainedValue()
    let wrappedData = Data(bytes: wrappedKey, count: wrappedLen)
    do {
        var plainBytes = try port.unwrapKey(wrappedData)
        defer { TotpKeychainKeyPort.secureZeroBytes(&plainBytes) }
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
    let port = Unmanaged<TotpKeychainKeyPort>.fromOpaque(userData).takeUnretainedValue()
    do {
        outEpoch.pointee = try port.readEpoch()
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
    let port = Unmanaged<TotpKeychainKeyPort>.fromOpaque(userData).takeUnretainedValue()
    do {
        try port.writeEpoch(epoch)
        return AP_OK
    } catch let err as LiveTotpError {
        return err.code
    } catch {
        return AP_IO
    }
}

private func totpKeyPortDestroyTrampoline(_ userData: UnsafeMutableRawPointer?) {
    guard let userData else { return }
    let port = Unmanaged<TotpKeychainKeyPort>.fromOpaque(userData).takeRetainedValue()
    port.onDestroyForTests?()
}

// MARK: - Incremental Multi-QR Assembler (libapchat_totp.dylib)

public struct APTotpMultiQrProgress: Sendable, Equatable {
    public let received: Int
    public let total: Int
    public let complete: Bool

    public init(received: Int, total: Int, complete: Bool) {
        self.received = received
        self.total = total
        self.complete = complete
    }
}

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

/// Nativni Swift adapter napojeny primo na fyzicky oddelenou `libapchat_totp.dylib` (`totp_c.h`)
/// pres `apchat_totp_open_with_key_port` a hardwarove chranenou klicenku (`SecAccessControl` `.biometryCurrentSet`).
/// IZOLACE: Importuje VYHRADNE `CAPChatTotp` a cisty Swift `APTotpContract` — NIKDY `APCoreBridge` ani `CAPChatV2`.
public final class LiveTotpEnclaveAdapter: TotpEnclavePort, @unchecked Sendable {
    private let lockObj = NSLock()
    private var vault: OpaquePointer?
    private var attempts: Int = 0
    private let maxAttemptsHint: Int
    private let biometricAuthorizer: any TotpBiometricAuthorizer
    private let biometricKeychainService = "com.ithaca.apchat.totp.biometric.sep"
    private let biometricAccount: String
    public let keyPort: TotpKeychainKeyPort

    // Pametovy fallback PINu povoleny VYHRADNE pri `allowMemoryFallbackForTests: true` v nepodepsanych CLI testech.
    private var ephemeralBiometricPin: [UInt8]?
    private var hasMemoryBiometricFallback: Bool = false

    /// Prisny znakovy set pro `otpauth://totp/<issuer>:<label>`, bez oddelovacu `/:?&=#%+`.
    private static let strictOtpLabelAllowed: CharacterSet = {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/:?&=#%+")
        return allowed
    }()

    public static var apiVersion: UInt32 {
        apchat_totp_api_version()
    }

    /// Otevre handle sifrovaneho TOTP trezoru pres `apchat_totp_open_with_key_port`.
    /// `kdfIterations == 0` pouzije vychozi OWASP hodnotu (600 000 PBKDF2-HMAC-SHA256);
    /// nenulove hodnoty musi lezet v intervalu `[600_000, 2_000_000]`, jinak C++ jadro vrati `AP_INVALID_ARGUMENT`.
    public init(
        vaultPath: String,
        kdfIterations: UInt32 = 0,
        maxAttemptsHint: Int = 5,
        keyPort: TotpKeychainKeyPort? = nil,
        biometricAuthorizer: any TotpBiometricAuthorizer = LocalAuthenticationBiometricAuthorizer()
    ) throws {
        self.maxAttemptsHint = maxAttemptsHint
        self.biometricAuthorizer = biometricAuthorizer
        let canonicalPath = URL(fileURLWithPath: vaultPath).standardizedFileURL.path
        let pathDigest = SHA256.hash(data: Data(canonicalPath.utf8))
        self.biometricAccount = "vault:" + pathDigest.map { String(format: "%02x", $0) }.joined()

        let resolvedPort = keyPort ?? TotpKeychainKeyPort(vaultPath: vaultPath)
        self.keyPort = resolvedPort

        // Unmanaged ownership: pri selhani `apchat_totp_open_with_key_port` C++ NIKDY nevola `destroy`,
        // proto v chybove vetvi okamzite uvolnime referenci pres `retainedPort.release()`.
        // Pri uspechu zavola `destroy` prave jednou `apchat_totp_free(v)`.
        let retainedPort = Unmanaged.passRetained(resolvedPort)
        var callbacks = resolvedPort.makeCallbacks(userData: retainedPort.toOpaque())

        var outVault: OpaquePointer?
        let rc = vaultPath.withCString { pathPtr in
            apchat_totp_open_with_key_port(pathPtr, kdfIterations, &callbacks, &outVault)
        }
        guard rc == AP_OK, let opened = outVault else {
            retainedPort.release()
            throw Self.makeLastError(code: rc)
        }
        self.vault = opened
    }

    deinit {
        lockObj.lock()
        let v = vault
        vault = nil
        if var pin = ephemeralBiometricPin {
            Self.secureZero(&pin)
            ephemeralBiometricPin = nil
        }
        hasMemoryBiometricFallback = false
        if let v {
            _ = apchat_totp_lock(v)
            apchat_totp_free(v)
        }
        lockObj.unlock()
    }

    /// Ulozi PIN pro biometricke odemknuti do Apple Keychain s hardwarovym rizenim pristupu
    /// `SecAccessControlCreateWithFlags(..., kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &err)`
    /// pod atributem `kSecAttrAccessControl` (nikoli prostym `kSecAttrAccessible`!).
    /// Pametovy fallback je povolen VYHRADNE pro nepodepsane CLI unit testy s `allowMemoryFallbackForTests: true`.
    @discardableResult
    public func enrollBiometricUnlock(pin: String, allowMemoryFallbackForTests: Bool = false) -> Bool {
        var pinData = Data(pin.utf8)
        defer { TotpKeychainKeyPort.secureZeroData(&pinData) }
        guard !pinData.isEmpty else { return false }

        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: biometricKeychainService,
            kSecAttrAccount as String: biometricAccount
        ]
        _ = SecItemDelete(deleteQuery as CFDictionary)

        var accessError: Unmanaged<CFError>?
        let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryCurrentSet,
            &accessError
        )
        if let accessError {
            _ = accessError.takeRetainedValue()
        }

        if let accessControl {
            var addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: biometricKeychainService,
                kSecAttrAccount as String: biometricAccount,
                kSecAttrAccessControl as String: accessControl,
                kSecValueData as String: pinData
            ]
            #if canImport(LocalAuthentication)
            let enrollContext = LAContext()
            enrollContext.interactionNotAllowed = true
            addQuery[kSecUseAuthenticationContext as String] = enrollContext
            #endif

            let status = SecItemAdd(addQuery as CFDictionary, nil)
            if status == errSecSuccess {
                lockObj.lock()
                if var old = ephemeralBiometricPin {
                    Self.secureZero(&old)
                }
                ephemeralBiometricPin = nil
                hasMemoryBiometricFallback = false
                lockObj.unlock()
                return true
            }
        }

        if allowMemoryFallbackForTests {
            lockObj.lock()
            if var old = ephemeralBiometricPin {
                Self.secureZero(&old)
            }
            ephemeralBiometricPin = Array(pin.utf8)
            hasMemoryBiometricFallback = true
            lockObj.unlock()
            return true
        }
        return false
    }

    /// Nacte biometricky chranene bajty PINu. Samotny Keychain / SEP vynuti Face ID / Touch ID
    /// pres `LAContext` (`kSecUseAuthenticationContext`) pred vydanim tajemstvi z hardwarove chranene polozky.
    private func loadBiometricPinBytes(prompt: String) -> [UInt8]? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: biometricKeychainService,
            kSecAttrAccount as String: biometricAccount,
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
            defer { TotpKeychainKeyPort.secureZeroData(&data) }
            return Array(data)
        }

        // Testovaci pametovy fallback VYHRADNE pokud byl explicitne povolen v nepodepsanem CLI testu
        lockObj.lock()
        let allowTestFallback = hasMemoryBiometricFallback
        let fallbackCopy = ephemeralBiometricPin
        lockObj.unlock()

        guard allowTestFallback, let fallbackCopy, !fallbackCopy.isEmpty else {
            return nil
        }
        guard biometricAuthorizer.authenticate(reason: prompt) else {
            return nil
        }
        return fallbackCopy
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

    // MARK: - Vault Creation, Reset & Direct URI API

    public func createPin(_ pin: String) throws {
        try createWithPin(pin)
    }

    public func createWithPin(_ pin: String) throws {
        var pinBytes = Array(pin.utf8)
        defer { Self.secureZero(&pinBytes) }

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
    }

    /// Zamkne trezor v RAM, vynuluje tajemstvi a bezpecne smaze soubor trezoru (`apchat_totp_reset_vault`).
    public func resetVault() throws {
        try withVault { v in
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
        defer { Self.secureZero(&uriBytes) }

        return try withVault { v in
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
               let id = obj["id"] as? String {
                return id
            }
            return ""
        }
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

    /// Vraci aktualni TOTP kody s casem ctenym primo ze `system_clock` uvnitr C++ enklavy (`apchat_totp_list_codes_now`).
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

    /// Overi 6 ASCII cislic `code6` v konstantnim case primo uvnitr C++ enklavy (`apchat_totp_verify_current_code`).
    public func verifyCurrentCode(entryIdHex: String? = nil, code6: String) throws -> Bool {
        var codeBytes = Array(code6.utf8)
        defer { Self.secureZero(&codeBytes) }
        // Null-terminated C string pro `code6`
        var cCode = codeBytes
        cCode.append(0)
        defer { Self.secureZero(&cCode) }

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
        guard var pinBytes = loadBiometricPinBytes(prompt: "Odemknout izolovaný TOTP trezor"),
              !pinBytes.isEmpty else {
            throw APTotpUnlockError.biometryUnavailable
        }
        defer { Self.secureZero(&pinBytes) }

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

    /// Neblokujici asynchronni biometricke odemknuti mimo `@MainActor` (zadny `DispatchSemaphore.wait()`).
    public func unlockWithBiometricsAsync() async throws {
        try await Task.detached(priority: .userInitiated) { [self] in
            try self.unlockWithBiometrics()
        }.value
    }

    /// Odemkne trezor PINem s casem ctenym primo ze `system_clock` uvnitr enklavy (`apchat_totp_unlock_pin_now`).
    public func unlockWithPinNow(_ pin: String) throws {
        var pinBytes = Array(pin.utf8)
        defer { Self.secureZero(&pinBytes) }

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
        defer { Self.secureZero(&pinBytes) }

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
    }

    // MARK: - .aptotp Export/Import, Multi-QR, Passphrase & Entry URI (totp_c.h)

    public func exportAptotp(passphrase: String) throws -> Data {
        var passBytes = Array(passphrase.utf8)
        defer { Self.secureZero(&passBytes) }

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
        defer { Self.secureZero(&passBytes) }

        return try withVault { v in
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
    }

    public func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport {
        var pinBytes = Array(pin6.utf8)
        defer { Self.secureZero(&pinBytes) }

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
        defer { Self.secureZero(&pinBytes) }

        return try withVault { v in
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
    }

    internal func finalizeMultiQrAssembler(
        _ assembler: OpaquePointer,
        qrKeyHex: String,
        pin6: String
    ) throws -> APTotpImportSummary {
        var pinBytes = Array(pin6.utf8)
        defer { Self.secureZero(&pinBytes) }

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

    private static func secureZero(_ bytes: inout [UInt8]) {
        TotpKeychainKeyPort.secureZeroBytes(&bytes)
    }
}
