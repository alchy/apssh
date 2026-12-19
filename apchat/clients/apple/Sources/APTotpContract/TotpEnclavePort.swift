import Foundation
import Observation

// MARK: - Isolated TOTP Enclave Port
// Architecture invariant (Consensus §8):
// - On macOS: backed by a sandboxed XPC Service (`TotpXPC`) with ZERO network entitlements.
// - On iOS: backed by Swift CryptoKit + Secure Enclave (`kSecAccessControlBiometryCurrentSet`).
// - NEVER linked with or sharing memory/state with `APChatCorePort` or `ChatStore`.

public struct APTotpAccount: Identifiable, Sendable, Equatable {
    public let id: String
    public let issuer: String
    public let label: String
    public let digits: Int
    public let period: Int
    public let currentCode: String
    public let secondsRemaining: Int

    public var formattedCode: String {
        guard currentCode.count == 6 else { return currentCode }
        let mid = currentCode.index(currentCode.startIndex, offsetBy: 3)
        return "\(currentCode[..<mid]) \(currentCode[mid...])"
    }

    public init(
        id: String,
        issuer: String,
        label: String,
        digits: Int = 6,
        period: Int = 30,
        currentCode: String,
        secondsRemaining: Int
    ) {
        self.id = id
        self.issuer = issuer
        self.label = label
        self.digits = digits
        self.period = period
        self.currentCode = currentCode
        self.secondsRemaining = secondsRemaining
    }
}

public enum APTotpUnlockError: Error, Sendable, Equatable {
    case biometryUnavailable
    case invalidPin(remainingAttempts: Int)
    case lockedOut(retryAfterSeconds: Int)
}

public protocol TotpEnclavePort: Sendable {
    var isUnlocked: Bool { get }
    var failedPinAttempts: Int { get }
    func createPin(_ pin: String) throws
    func unlockWithBiometrics() throws
    func unlockWithPin(_ pin: String) throws
    func lock()
    func currentCodes(at date: Date) -> [APTotpAccount]
    func addAccount(issuer: String, label: String, secretBase32: String) throws
    func removeEntry(id: String) throws
}

public extension TotpEnclavePort {
    func createPin(_ pin: String) throws {
        try unlockWithPin(pin)
    }
}

// MARK: - Preview / Local Test Enclave Adapter

public final class PreviewTotpEnclaveAdapter: TotpEnclavePort, @unchecked Sendable {
    private struct StoredSeed {
        let id: String
        let issuer: String
        let label: String
        let seedHash: UInt64
        let period: Int
    }

    private let lockObj = NSLock()
    private var expectedPin: String
    private let maxAttempts: Int
    private var unlocked: Bool = false
    private var attempts: Int = 0
    private var seeds: [StoredSeed]

    public init(expectedPin: String = "123456", maxAttempts: Int = 5) {
        self.expectedPin = expectedPin
        self.maxAttempts = maxAttempts
        self.seeds = [
            StoredSeed(id: "totp-relay", issuer: "AP Relay Gateway", label: "admin@ap-relay.eu", seedHash: 0x4A91_7C23_881B_10EF, period: 30),
            StoredSeed(id: "totp-git", issuer: "Ithaca Forge", label: "j@ithaca.dev", seedHash: 0x91D0_5F11_2C7A_4412, period: 30),
            StoredSeed(id: "totp-vault", issuer: "Studio Backup", label: "archive-key", seedHash: 0x2F08_BE44_71C3_99A0, period: 30)
        ]
    }

    public func createPin(_ pin: String) throws {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard pin.count >= 6 else {
            throw APTotpUnlockError.invalidPin(remainingAttempts: maxAttempts)
        }
        expectedPin = pin
        unlocked = true
        attempts = 0
    }

    public var isUnlocked: Bool {
        lockObj.lock()
        defer { lockObj.unlock() }
        return unlocked
    }

    public var failedPinAttempts: Int {
        lockObj.lock()
        defer { lockObj.unlock() }
        return attempts
    }

    public func unlockWithBiometrics() throws {
        lockObj.lock()
        unlocked = true
        attempts = 0
        lockObj.unlock()
    }

    public func unlockWithPin(_ pin: String) throws {
        lockObj.lock()
        defer { lockObj.unlock() }

        if attempts >= maxAttempts {
            throw APTotpUnlockError.lockedOut(retryAfterSeconds: 60)
        }
        if pin == expectedPin {
            unlocked = true
            attempts = 0
        } else {
            attempts += 1
            let remaining = max(0, maxAttempts - attempts)
            if remaining == 0 {
                throw APTotpUnlockError.lockedOut(retryAfterSeconds: 60)
            }
            throw APTotpUnlockError.invalidPin(remainingAttempts: remaining)
        }
    }

    public func lock() {
        lockObj.lock()
        unlocked = false
        lockObj.unlock()
    }

    public func currentCodes(at date: Date) -> [APTotpAccount] {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked else { return [] }

        let epoch = Int(date.timeIntervalSince1970)
        return seeds.map { seed in
            let step = UInt64(max(0, epoch / seed.period))
            let remaining = seed.period - (epoch % seed.period)
            // Deterministic 6-digit preview code rotating every `period` seconds.
            let mixed = (seed.seedHash ^ (step &* 0x9E37_79B9_7F4A_7C15)).byteSwapped
            let codeInt = Int(mixed % 1_000_000)
            let codeStr = String(format: "%06d", codeInt)
            return APTotpAccount(
                id: seed.id,
                issuer: seed.issuer,
                label: seed.label,
                digits: 6,
                period: seed.period,
                currentCode: codeStr,
                secondsRemaining: remaining
            )
        }
    }

    public func addAccount(issuer: String, label: String, secretBase32: String) throws {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked else {
            throw APTotpUnlockError.biometryUnavailable
        }
        var hash: UInt64 = 14695981039346656037
        for byte in secretBase32.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 1099511628211
        }
        seeds.append(
            StoredSeed(
                id: "totp-\(UUID().uuidString.prefix(8))",
                issuer: issuer,
                label: label,
                seedHash: hash,
                period: 30
            )
        )
    }

    public func removeEntry(id: String) throws {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked else {
            throw APTotpUnlockError.biometryUnavailable
        }
        seeds.removeAll { $0.id == id }
    }
}

// MARK: - Isolated TOTP ViewModel (Never touches APChatCorePort)

@MainActor
@Observable
public final class TotpVaultViewModel {
    private let enclave: TotpEnclavePort
    private let idleTimeout: Duration
    private var idleLockTask: Task<Void, Never>?

    public private(set) var isUnlocked: Bool = false
    public private(set) var accounts: [APTotpAccount] = []
    public var pinInput: String = ""
    public var errorMessage: String?
    public var copiedAccountId: String?

    public init(enclave: TotpEnclavePort, idleTimeout: Duration = .seconds(90)) {
        self.enclave = enclave
        self.idleTimeout = idleTimeout
        self.isUnlocked = enclave.isUnlocked
        if isUnlocked {
            self.accounts = enclave.currentCodes(at: Date())
            scheduleIdleAutoLock()
        }
    }

    /// Direct enclave handle for isolated wizard provisioning (NEVER passed to APCoreBridge).
    public var enclavePort: TotpEnclavePort {
        enclave
    }

    public func unlockWithBiometrics(at date: Date = Date()) {
        do {
            try enclave.unlockWithBiometrics()
            isUnlocked = enclave.isUnlocked
            pinInput = ""
            errorMessage = nil
            accounts = enclave.currentCodes(at: date)
            recordActivity()
        } catch {
            errorMessage = "Biometrické ověření selhalo. Použijte 6místný PIN."
        }
    }

    public func appendPinDigit(_ digit: String, at date: Date = Date()) {
        guard !isUnlocked, pinInput.count < 6 else { return }
        pinInput.append(contentsOf: digit.prefix(1))
        errorMessage = nil

        if pinInput.count == 6 {
            submitPin(pinInput, at: date)
        }
    }

    public func deletePinDigit() {
        guard !pinInput.isEmpty else { return }
        pinInput.removeLast()
        errorMessage = nil
    }

    public func submitPin(_ pin: String, at date: Date = Date()) {
        do {
            try enclave.unlockWithPin(pin)
            isUnlocked = enclave.isUnlocked
            pinInput = ""
            errorMessage = nil
            accounts = enclave.currentCodes(at: date)
            recordActivity()
        } catch let error as APTotpUnlockError {
            pinInput = ""
            switch error {
            case .invalidPin(let remaining):
                errorMessage = "Nesprávný PIN. Zbývá pokusů: \(remaining)."
            case .lockedOut(let seconds):
                errorMessage = "Trezor dočasně uzamčen (\(seconds) s)."
            case .biometryUnavailable:
                errorMessage = "Biometrika není k dispozici."
            }
        } catch {
            pinInput = ""
            errorMessage = "Nepodařilo se odemknout trezor."
        }
    }

    /// Resets the inactivity auto-lock timer (default 90 s).
    public func recordActivity() {
        guard isUnlocked else {
            idleLockTask?.cancel()
            idleLockTask = nil
            return
        }
        scheduleIdleAutoLock()
    }

    private func scheduleIdleAutoLock() {
        idleLockTask?.cancel()
        let timeout = idleTimeout
        idleLockTask = Task { [weak self] in
            do {
                try await Task.sleep(for: timeout)
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            self?.lockImmediately()
        }
    }

    /// Immediately locks the TOTP enclave and wipes in-memory codes.
    /// Must be called on leaving the TOTP tab, on `.onDisappear`, on backgrounding, and on idle timeout.
    public func lockImmediately() {
        idleLockTask?.cancel()
        idleLockTask = nil
        enclave.lock()
        isUnlocked = false
        accounts = []
        pinInput = ""
        copiedAccountId = nil
    }

    public func refreshCodes(at date: Date = Date()) {
        guard enclave.isUnlocked else {
            isUnlocked = false
            accounts = []
            return
        }
        isUnlocked = true
        accounts = enclave.currentCodes(at: date)
    }

    public func markCopied(_ accountId: String) {
        copiedAccountId = accountId
        recordActivity()
    }

    public func removeEntry(id: String, at date: Date = Date()) {
        guard isUnlocked else { return }
        do {
            try enclave.removeEntry(id: id)
            if copiedAccountId == id {
                copiedAccountId = nil
            }
            accounts = enclave.currentCodes(at: date)
            recordActivity()
        } catch {
            errorMessage = "Nepodařilo se odstranit TOTP klíč."
        }
    }
}
