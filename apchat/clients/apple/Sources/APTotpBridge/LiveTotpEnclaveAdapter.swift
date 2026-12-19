import Foundation
import Darwin
import APTotpContract
import CAPChatTotp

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
    public init(vaultPath: String, kdfIterations: UInt32 = 0, maxAttemptsHint: Int = 5) throws {
        self.maxAttemptsHint = maxAttemptsHint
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
        if let v {
            _ = apchat_totp_lock(v)
            apchat_totp_free(v)
        }
        lockObj.unlock()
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
        throw APTotpUnlockError.biometryUnavailable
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
                attempts += 1
                throw APTotpUnlockError.lockedOut(retryAfterSeconds: 30)
            case AP_VERIFICATION_FAILED, AP_INVALID_ARGUMENT:
                attempts += 1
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

    // MARK: - Internal Helpers

    private static func makeLastError(code: Int32) -> LiveTotpError {
        var buf = ap_buffer(data: nil, size: 0)
        defer { apchat_totp_buffer_free(&buf) }
        if apchat_totp_last_error(&buf) == AP_OK, let ptr = buf.data, buf.size > 0 {
            let msg = String(decoding: UnsafeBufferPointer(start: ptr, count: buf.size), as: UTF8.self)
            return LiveTotpError(code: code, message: msg)
        }
        return LiveTotpError(code: code, message: "apchat_totp error \(code)")
    }

    private static func copyBuffer(_ buf: ap_buffer) -> Data {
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
