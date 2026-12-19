import Foundation
import Darwin
import Security
import APTotpContract
import CAPChatTotp
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

// MARK: - Biometric Evaluator (LAContext, 100 % isolated inside APTotpBridge)

/// Protokol pro overeni biometriky (Face ID / Touch ID) bez vazby na chatovaci jadro.
public protocol TotpBiometricAuthorizer: Sendable {
    func authenticate(reason: String) -> Bool
}

public struct LocalAuthenticationBiometricAuthorizer: TotpBiometricAuthorizer, Sendable {
    public init() {}

    public func authenticate(reason: String) -> Bool {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            return false
        }
        let semaphore = DispatchSemaphore(value: 0)
        final class BoolBox: @unchecked Sendable {
            var value: Bool = false
        }
        let resultBox = BoolBox()
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, _ in
            resultBox.value = success
            semaphore.signal()
        }
        semaphore.wait()
        context.invalidate()
        return resultBox.value
        #else
        return false
        #endif
    }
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

/// Native Swift adapter wired directly to the physically isolated `libapchat_totp.dylib` (`totp_c.h`).
/// ISOLATION: Imports ONLY `CAPChatTotp` and pure-Swift `APTotpContract` — NEVER `APCoreBridge` or `CAPChatV2`.
public final class LiveTotpEnclaveAdapter: TotpEnclavePort, @unchecked Sendable {
    private let lockObj = NSLock()
    private var vault: OpaquePointer?
    private var attempts: Int = 0
    private let maxAttemptsHint: Int
    private let biometricAuthorizer: any TotpBiometricAuthorizer
    private let biometricKeychainService = "com.ithaca.apchat.totp.biometric"
    private let biometricAccount: String
    // V pripade bez-Keychain testovaciho prostredi lze mit biometricky PIN v pameti pouze po explicitni registraci
    private var ephemeralBiometricPin: [UInt8]?

    /// Strict character set for `otpauth://totp/<issuer>:<label>` path components,
    /// explicitly excluding URI/query delimiters `/:?&=#%+`.
    private static let strictOtpLabelAllowed: CharacterSet = {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/:?&=#%+")
        return allowed
    }()

    public static var apiVersion: UInt32 {
        apchat_totp_api_version()
    }

    /// Opens a handle to an encrypted `apchat.totp.vault` file.
    /// Pass `kdfIterations == 0` for production OWASP default (600,000 PBKDF2-HMAC-SHA256 iterations),
    /// or `>= 1000` (e.g. `1000`) for fast test runs.
    public init(
        vaultPath: String,
        kdfIterations: UInt32 = 0,
        maxAttemptsHint: Int = 5,
        biometricAuthorizer: any TotpBiometricAuthorizer = LocalAuthenticationBiometricAuthorizer()
    ) throws {
        self.maxAttemptsHint = maxAttemptsHint
        self.biometricAuthorizer = biometricAuthorizer
        self.biometricAccount = "vault:\(vaultPath.hashValue)"
        var outVault: OpaquePointer?
        let rc = vaultPath.withCString { pathPtr in
            apchat_totp_open(pathPtr, kdfIterations, &outVault)
        }
        guard rc == AP_OK, let opened = outVault else {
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
        if let v {
            _ = apchat_totp_lock(v)
            apchat_totp_free(v)
        }
        lockObj.unlock()
    }

    /// Ulozi PIN pro biometricke odemknuti (Touch ID / Face ID) do lokalni klicenky (kSecAttrAccessibleWhenUnlockedThisDeviceOnly).
    /// Pokud klicenka neni dostupna (napr. nepodepsane CLI testy), lze pouzit `allowMemoryFallbackForTests: true`.
    public func enrollBiometricUnlock(pin: String, allowMemoryFallbackForTests: Bool = false) {
        var pinData = Data(pin.utf8)
        defer {
            let count = pinData.count
            if count > 0 {
                pinData.withUnsafeMutableBytes { raw in
                    if let base = raw.baseAddress {
                        _ = memset_s(base, count, 0, count)
                    }
                }
            }
        }

        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: biometricKeychainService,
            kSecAttrAccount as String: biometricAccount
        ]
        _ = SecItemDelete(deleteQuery as CFDictionary)

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: biometricKeychainService,
            kSecAttrAccount as String: biometricAccount,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: pinData
        ]
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        if status != errSecSuccess && allowMemoryFallbackForTests {
            lockObj.lock()
            if var old = ephemeralBiometricPin {
                Self.secureZero(&old)
            }
            ephemeralBiometricPin = Array(pin.utf8)
            lockObj.unlock()
        }
    }

    private func loadBiometricPinBytes() -> [UInt8]? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: biometricKeychainService,
            kSecAttrAccount as String: biometricAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
           let data = item as? Data, !data.isEmpty {
            return Array(data)
        }
        lockObj.lock()
        defer { lockObj.unlock() }
        return ephemeralBiometricPin
    }

    // MARK: - Synchronized Vault Access

    /// Executes `body` while holding `lockObj` across the entire C ABI call.
    private func withVault<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard let v = vault else {
            throw LiveTotpError(code: AP_INVALID_ARGUMENT, message: "totp vault handle is closed")
        }
        return try body(v)
    }

    // MARK: - Vault Creation & Direct URI API

    /// Creates a brand-new PIN-protected vault on disk and leaves it unlocked.
    public func createPin(_ pin: String) throws {
        try createWithPin(pin)
    }

    /// Creates a brand-new PIN-protected vault on disk and leaves it unlocked.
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

    /// Adds an `otpauth://totp/...` URI directly to the unlocked vault, atomically saves it,
    /// and returns the 32-char lowercase hex entry ID.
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

    /// Strict variant of `currentCodes(at:)` that throws `LiveTotpError` when the vault is locked.
    public func listCodesOrThrow(at date: Date = Date()) throws -> [APTotpAccount] {
        try withVault { v in
            var outBuf = ap_buffer(data: nil, size: 0)
            defer { apchat_totp_buffer_free(&outBuf) }

            let nowSec = UInt64(max(0, Int64(date.timeIntervalSince1970)))
            let rc = apchat_totp_list_codes(v, nowSec, &outBuf)
            guard rc == AP_OK else {
                throw Self.makeLastError(code: rc)
            }

            let data = Self.copyBuffer(outBuf)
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
        guard biometricAuthorizer.authenticate(reason: "Odemknout izolovaný TOTP trezor") else {
            throw APTotpUnlockError.biometryUnavailable
        }
        guard var pinBytes = loadBiometricPinBytes(), !pinBytes.isEmpty else {
            throw APTotpUnlockError.biometryUnavailable
        }
        defer { Self.secureZero(&pinBytes) }

        try withVault { v in
            let nowMs = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1000.0)))
            let rc: Int32 = pinBytes.withUnsafeBufferPointer { buf in
                let ptr = UnsafeRawPointer(buf.baseAddress)?.assumingMemoryBound(to: CChar.self)
                return apchat_totp_unlock_pin(v, ptr, buf.count, nowMs)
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

    public func unlockWithPin(_ pin: String) throws {
        try unlockWithPin(pin, at: Date())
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
            if rc == AP_OK {
                attempts = 0
                return
            }

            switch rc {
            case AP_BUSY:
                let status = Self.readBackoffStatus(v)
                attempts = max(attempts + 1, status.failedAttempts)
                let retry = max(1, status.remainingLockoutSeconds(at: date))
                throw APTotpUnlockError.lockedOut(retryAfterSeconds: retry)
            case AP_VERIFICATION_FAILED, AP_INVALID_ARGUMENT:
                let status = Self.readBackoffStatus(v)
                attempts = max(attempts + 1, status.failedAttempts)
                let remaining = max(0, maxAttemptsHint - attempts)
                throw APTotpUnlockError.invalidPin(remainingAttempts: remaining)
            default:
                // I/O, missing vault, corrupt format, or internal errors MUST NOT be misreported as invalidPin.
                throw Self.makeLastError(code: rc)
            }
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

    /// Builds a validated `otpauth://totp/...` URI via `URLComponents` + `URLQueryItem`
    /// with strict percent-encoding and RFC 4648 Base32 validation to prevent URI/query injection.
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
        guard !bytes.isEmpty else { return }
        let count = bytes.count
        bytes.withUnsafeMutableBytes { rawBuf in
            if let base = rawBuf.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
    }
}
