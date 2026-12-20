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

public struct APTotpImportSummary: Sendable, Equatable {
    public let added: Int
    public let skippedDuplicates: Int

    public init(added: Int, skippedDuplicates: Int) {
        self.added = added
        self.skippedDuplicates = skippedDuplicates
    }
}

public struct APTotpMultiQrExport: Sendable, Equatable {
    public let transferId: String
    public let qrKeyHex: String
    public let frames: [String]

    public init(transferId: String, qrKeyHex: String, frames: [String]) {
        self.transferId = transferId
        self.qrKeyHex = qrKeyHex
        self.frames = frames
    }
}

public struct APTotpBackoffStatus: Sendable, Equatable {
    public let failedAttempts: Int
    public let lockoutUntilMs: UInt64

    public init(failedAttempts: Int, lockoutUntilMs: UInt64) {
        self.failedAttempts = failedAttempts
        self.lockoutUntilMs = lockoutUntilMs
    }

    public func remainingLockoutSeconds(at date: Date = Date()) -> Int {
        let nowMs = UInt64(max(0, Int64(date.timeIntervalSince1970 * 1000.0)))
        guard lockoutUntilMs > nowMs else { return 0 }
        return Int((lockoutUntilMs - nowMs + 999) / 1000)
    }
}

public protocol TotpEnclavePort: Sendable {
    var isUnlocked: Bool { get }
    var failedPinAttempts: Int { get }
    func createPin(_ pin: String) throws
    func resetVault() throws
    func unlockWithBiometrics() throws
    func unlockWithBiometricsAsync() async throws
    func unlockWithPin(_ pin: String) throws
    func unlockWithPinNow(_ pin: String) throws
    func lock()
    func currentCodes(at date: Date) -> [APTotpAccount]
    func listCodesNow() throws -> [APTotpAccount]
    func verifyCurrentCode(entryIdHex: String?, code6: String) throws -> Bool
    func addAccount(issuer: String, label: String, secretBase32: String) throws
    func removeEntry(id: String) throws
    func exportAptotp(passphrase: String) throws -> Data
    func importAptotp(data: Data, passphrase: String) throws -> APTotpImportSummary
    func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport
    func importMultiQr(frames: [String], qrKeyHex: String, pin6: String) throws -> APTotpImportSummary
    func generatePassphrase() throws -> String
    func exportEntryUri(id: String) throws -> String
    func backoffStatus() -> APTotpBackoffStatus
}

public extension TotpEnclavePort {
    func createPin(_ pin: String) throws {
        try unlockWithPin(pin)
    }

    func resetVault() throws {
        lock()
    }

    func unlockWithBiometricsAsync() async throws {
        try unlockWithBiometrics()
    }

    func unlockWithPinNow(_ pin: String) throws {
        try unlockWithPin(pin)
    }

    func listCodesNow() throws -> [APTotpAccount] {
        guard isUnlocked else {
            throw APTotpUnlockError.biometryUnavailable
        }
        return currentCodes(at: Date())
    }

    func verifyCurrentCode(entryIdHex: String?, code6: String) throws -> Bool {
        guard isUnlocked else {
            throw APTotpUnlockError.biometryUnavailable
        }
        let clean = code6.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count == 6, clean.allSatisfy(\.isNumber) else {
            return false
        }
        let codes = currentCodes(at: Date())
        if let entryIdHex, !entryIdHex.isEmpty {
            return codes.first(where: { $0.id == entryIdHex })?.currentCode == clean
        }
        return codes.contains(where: { $0.currentCode == clean })
    }

    func exportAptotp(passphrase: String) throws -> Data {
        throw APTotpUnlockError.biometryUnavailable
    }

    func importAptotp(data: Data, passphrase: String) throws -> APTotpImportSummary {
        throw APTotpUnlockError.biometryUnavailable
    }

    func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport {
        throw APTotpUnlockError.biometryUnavailable
    }

    func importMultiQr(frames: [String], qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        throw APTotpUnlockError.biometryUnavailable
    }

    func generatePassphrase() throws -> String {
        let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
        var groups: [String] = []
        groups.reserveCapacity(6)
        for _ in 0..<6 {
            var chunk = ""
            for _ in 0..<4 {
                chunk.append(alphabet[Int.random(in: 0..<alphabet.count)])
            }
            groups.append(chunk)
        }
        return groups.joined(separator: "-")
    }

    func exportEntryUri(id: String) throws -> String {
        throw APTotpUnlockError.biometryUnavailable
    }

    func backoffStatus() -> APTotpBackoffStatus {
        APTotpBackoffStatus(failedAttempts: failedPinAttempts, lockoutUntilMs: 0)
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
            StoredSeed(id: "totp-relay", issuer: "AP Relay Gateway", label: "admin@relay.example.test", seedHash: 0x4A91_7C23_881B_10EF, period: 30),
            StoredSeed(id: "totp-git", issuer: "Ithaca Forge", label: "j@relay.example.test", seedHash: 0x91D0_5F11_2C7A_4412, period: 30),
            StoredSeed(id: "totp-vault", issuer: "Studio Backup", label: "archive-key@relay.example.test", seedHash: 0x2F08_BE44_71C3_99A0, period: 30)
        ]
    }

    public func resetVault() throws {
        lockObj.lock()
        unlocked = false
        attempts = 0
        seeds.removeAll()
        lockObj.unlock()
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

    public func exportAptotp(passphrase: String) throws -> Data {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked, !passphrase.isEmpty else {
            throw APTotpUnlockError.biometryUnavailable
        }
        let payload = seeds.map { "\($0.issuer)|\($0.label)" }.joined(separator: "\n")
        return Data(("APTOTP-PREVIEW:" + payload).utf8)
    }

    public func importAptotp(data: Data, passphrase: String) throws -> APTotpImportSummary {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked, !passphrase.isEmpty, !data.isEmpty else {
            throw APTotpUnlockError.biometryUnavailable
        }
        return APTotpImportSummary(added: 0, skippedDuplicates: seeds.count)
    }

    public func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked, pin6.count == 6 else {
            throw APTotpUnlockError.invalidPin(remainingAttempts: max(0, maxAttempts - attempts))
        }
        return APTotpMultiQrExport(
            transferId: "0123456789abcdef",
            qrKeyHex: String(repeating: "ab", count: 32),
            frames: ["AQ1-PREVIEW-FRAME-1", "AQ1-PREVIEW-FRAME-2"]
        )
    }

    public func importMultiQr(frames: [String], qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked, !frames.isEmpty, qrKeyHex.count == 64, pin6.count == 6 else {
            throw APTotpUnlockError.invalidPin(remainingAttempts: max(0, maxAttempts - attempts))
        }
        return APTotpImportSummary(added: 1, skippedDuplicates: 0)
    }

    public func exportEntryUri(id: String) throws -> String {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard unlocked, let seed = seeds.first(where: { $0.id == id }) else {
            throw APTotpUnlockError.biometryUnavailable
        }
        return "otpauth://totp/\(seed.issuer):\(seed.label)?secret=JBSWY3DPEHPK3PXP&issuer=\(seed.issuer)"
    }

    public func backoffStatus() -> APTotpBackoffStatus {
        lockObj.lock()
        defer { lockObj.unlock() }
        let lockoutMs: UInt64 = attempts >= maxAttempts
            ? UInt64((Date().timeIntervalSince1970 + 60) * 1000)
            : 0
        return APTotpBackoffStatus(failedAttempts: attempts, lockoutUntilMs: lockoutMs)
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
    public private(set) var lockoutUntilDate: Date?
    public private(set) var lastExportPassphrase: String?
    public private(set) var lastExportedUri: String?
    public private(set) var activeMultiQrExport: APTotpMultiQrExport?
    public private(set) var lastMultiQrImportSummary: APTotpImportSummary?

    public func lockoutRemainingSeconds(at date: Date = Date()) -> Int {
        guard let until = lockoutUntilDate else { return 0 }
        let delta = Int(ceil(until.timeIntervalSince(date)))
        return max(0, delta)
    }

    public func clearLockoutIfExpired(at date: Date = Date()) {
        if let until = lockoutUntilDate, until <= date {
            lockoutUntilDate = nil
        }
    }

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

    /// Neblokujici asynchronni biometricke odemknuti (nikdy neblokuje @MainActor).
    public func unlockWithBiometricsAsync(at date: Date = Date()) async {
        do {
            try await enclave.unlockWithBiometricsAsync()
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
            lockoutUntilDate = nil
            accounts = enclave.currentCodes(at: date)
            recordActivity()
        } catch let error as APTotpUnlockError {
            pinInput = ""
            switch error {
            case .invalidPin(let remaining):
                errorMessage = "Nesprávný PIN. Zbývá pokusů: \(remaining)."
            case .lockedOut(let seconds):
                lockoutUntilDate = date.addingTimeInterval(TimeInterval(max(1, seconds)))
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
        lastExportPassphrase = nil
        lastExportedUri = nil
        activeMultiQrExport = nil
        lastMultiQrImportSummary = nil
    }

    @discardableResult
    public func prepareMultiQrExport(pin6: String) -> APTotpMultiQrExport? {
        guard isUnlocked else { return nil }
        let trimmed = pin6.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 6, trimmed.allSatisfy(\.isNumber) else {
            errorMessage = "Zadejte platný 6místný přenosový PIN."
            return nil
        }
        do {
            let exported = try enclave.exportMultiQr(pin6: trimmed)
            activeMultiQrExport = exported
            errorMessage = nil
            recordActivity()
            return exported
        } catch {
            errorMessage = "Export offline multi-QR selhal."
            return nil
        }
    }

    @discardableResult
    public func importMultiQrFrames(
        frames: [String],
        qrKeyHex: String,
        pin6: String,
        at date: Date = Date()
    ) -> APTotpImportSummary? {
        guard isUnlocked else { return nil }
        let cleanFrames = frames
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let cleanKey = qrKeyHex.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPin = pin6.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanFrames.isEmpty, cleanKey.count == 64, cleanPin.count == 6 else {
            errorMessage = "Vyplňte všechny rámce multi-QR, 64zn. klíč i 6místný PIN."
            return nil
        }
        do {
            let summary = try enclave.importMultiQr(frames: cleanFrames, qrKeyHex: cleanKey, pin6: cleanPin)
            lastMultiQrImportSummary = summary
            accounts = enclave.currentCodes(at: date)
            errorMessage = nil
            recordActivity()
            return summary
        } catch {
            errorMessage = "Import offline multi-QR selhal (zkontrolujte PIN, klíč a úplnost rámců)."
            return nil
        }
    }

    public func generateBackupPassphrase() -> String? {
        do {
            let phrase = try enclave.generatePassphrase()
            lastExportPassphrase = phrase
            recordActivity()
            return phrase
        } catch {
            errorMessage = "Nepodařilo se vygenerovat záložní frázi."
            return nil
        }
    }

    public func exportEntryUri(id: String) -> String? {
        guard isUnlocked else { return nil }
        do {
            let uri = try enclave.exportEntryUri(id: id)
            lastExportedUri = uri
            recordActivity()
            return uri
        } catch {
            errorMessage = "Nepodařilo se exportovat TOTP URI."
            return nil
        }
    }

    public func clearExportSecrets() {
        lastExportPassphrase = nil
        lastExportedUri = nil
        activeMultiQrExport = nil
        lastMultiQrImportSummary = nil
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
