import Darwin
import Foundation
import Observation

// MARK: - Isolated TOTP Enclave Port
// Architecture invariant (Gate G4 / C-06):
// - Backed out-of-process by `APChatTotpHelper` (`IPCTotpEnclaveClient`) with ZERO network links
//   and ZERO `libapchat_v2` / `ChatServiceV2` symbols.
// - NEVER exports raw TOTP seeds over IPC.

public func apTotpSecureZeroBytes(_ bytes: inout [UInt8]) {
    guard !bytes.isEmpty else { return }
    let count = bytes.count
    bytes.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            _ = Darwin.memset_s(base, count, 0, count)
        }
    }
}

public func apTotpSecureZeroData(_ data: inout Data) {
    let count = data.count
    guard count > 0 else { return }
    data.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress {
            _ = Darwin.memset_s(base, count, 0, count)
        }
    }
}

/// Marks a directory or file as excluded from iCloud / iTunes / Time Machine backups (M-35) and enforces 0700 directory permissions.
public func apTotpProtectVaultDirectory(_ directoryURL: URL) throws {
    try FileManager.default.createDirectory(
        at: directoryURL,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: NSNumber(value: Int16(0o700))]
    )
    _ = Darwin.chmod(directoryURL.path, S_IRWXU)
    var mutableURL = directoryURL
    var resourceValues = URLResourceValues()
    resourceValues.isExcludedFromBackup = true
    try mutableURL.setResourceValues(resourceValues)
}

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
    var vaultExists: Bool { get }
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
    @discardableResult
    func addUri(_ otpauthUri: String) throws -> String
    func addAccount(issuer: String, label: String, secretBase32: String) throws
    func removeEntry(id: String) throws
    func exportAptotp(passphrase: String) throws -> Data
    func importAptotp(data: Data, passphrase: String) throws -> APTotpImportSummary
    @discardableResult
    func exportAptotpFile(path: String, passphrase: String) throws -> Int
    func importAptotpFile(path: String, passphrase: String) throws -> APTotpImportSummary
    func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport
    func importMultiQr(frames: [String], qrKeyHex: String, pin6: String) throws -> APTotpImportSummary
    func resetMultiQrAssembler() throws
    func feedMultiQrFrame(_ frame: String) throws -> APTotpMultiQrProgress
    func finalizeMultiQrImport(qrKeyHex: String, pin6: String) throws -> APTotpImportSummary
    func generatePassphrase() throws -> String
    func exportEntryUri(id: String) throws -> String
    func backoffStatus() -> APTotpBackoffStatus
}

public extension TotpEnclavePort {
    var vaultExists: Bool { isUnlocked }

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

    @discardableResult
    func addUri(_ otpauthUri: String) throws -> String {
        let trimmed = otpauthUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              comps.scheme?.lowercased() == "otpauth",
              comps.host?.lowercased() == "totp",
              let secret = comps.queryItems?.first(where: { $0.name.lowercased() == "secret" })?.value,
              !secret.isEmpty else {
            throw APTotpUnlockError.biometryUnavailable
        }
        let queryIssuer = comps.queryItems?.first(where: { $0.name.lowercased() == "issuer" })?.value
        let rawPath = comps.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let parts = rawPath.split(separator: ":", maxSplits: 1).map(String.init)
        let issuer = (queryIssuer?.isEmpty == false ? queryIssuer! : nil)
            ?? (parts.count == 2 ? parts[0] : "TOTP")
        let label = parts.count == 2 ? parts[1] : (parts.first ?? "account")
        try addAccount(issuer: issuer, label: label, secretBase32: secret)
        return currentCodes(at: Date()).last?.id ?? ""
    }

    func exportAptotp(passphrase: String) throws -> Data {
        throw APTotpUnlockError.biometryUnavailable
    }

    func importAptotp(data: Data, passphrase: String) throws -> APTotpImportSummary {
        throw APTotpUnlockError.biometryUnavailable
    }

    @discardableResult
    func exportAptotpFile(path: String, passphrase: String) throws -> Int {
        let data = try exportAptotp(passphrase: passphrase)
        let url = URL(fileURLWithPath: path)
        try data.write(to: url, options: .atomic)
        _ = Darwin.chmod(url.path, S_IRUSR | S_IWUSR)
        return data.count
    }

    func importAptotpFile(path: String, passphrase: String) throws -> APTotpImportSummary {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        return try importAptotp(data: data, passphrase: passphrase)
    }

    func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport {
        throw APTotpUnlockError.biometryUnavailable
    }

    func importMultiQr(frames: [String], qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        throw APTotpUnlockError.biometryUnavailable
    }

    func resetMultiQrAssembler() throws {}

    func feedMultiQrFrame(_ frame: String) throws -> APTotpMultiQrProgress {
        throw APTotpUnlockError.biometryUnavailable
    }

    func finalizeMultiQrImport(qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        throw APTotpUnlockError.biometryUnavailable
    }

    func generatePassphrase() throws -> String {
        let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
        var rnd = [UInt8](repeating: 0, count: 24)
        defer { apTotpSecureZeroBytes(&rnd) }
        for idx in 0..<rnd.count {
            var val: UInt32 = 0
            arc4random_buf(&val, MemoryLayout<UInt32>.size)
            rnd[idx] = UInt8(val % UInt32(alphabet.count))
        }
        var groups: [String] = []
        groups.reserveCapacity(6)
        for g in 0..<6 {
            var chunk = ""
            for i in 0..<4 {
                chunk.append(alphabet[Int(rnd[g * 4 + i])])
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

// MARK: - Isolated TOTP ViewModel (Never touches APChatCorePort)

@MainActor
@Observable
public final class TotpVaultViewModel {
    private let enclave: TotpEnclavePort
    private let idleTimeout: Duration
    private var idleLockTask: Task<Void, Never>?

    public private(set) var isUnlocked: Bool = false
    public private(set) var accounts: [APTotpAccount] = []
    public var searchText: String = ""
    public var pinInput: String = ""
    public var errorMessage: String?
    public var statusNotice: String?
    public var copiedAccountId: String?
    public private(set) var lockoutUntilDate: Date?
    public private(set) var lastExportPassphrase: String?
    public private(set) var lastExportedUri: String?
    public private(set) var activeMultiQrExport: APTotpMultiQrExport?
    public private(set) var lastMultiQrImportSummary: APTotpImportSummary?
    public private(set) var multiQrScanProgress: APTotpMultiQrProgress?
    public private(set) var collectedMultiQrFrames: [String] = []

    public var vaultExists: Bool {
        enclave.vaultExists
    }

    public var filteredAccounts: [APTotpAccount] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return accounts }
        return accounts.filter {
            $0.issuer.lowercased().contains(q) || $0.label.lowercased().contains(q)
        }
    }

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

    /// Direct enclave handle for isolated wizard provisioning & wipe (NEVER passed to APCoreBridge).
    public var enclavePort: TotpEnclavePort {
        enclave
    }

    public func createNewVaultPin(_ pin: String, at date: Date = Date()) -> Bool {
        let trimmed = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 6 else {
            errorMessage = "PIN musí mít alespoň 6 číslic."
            return false
        }
        do {
            try enclave.createPin(trimmed)
            isUnlocked = enclave.isUnlocked
            pinInput = ""
            errorMessage = nil
            lockoutUntilDate = nil
            accounts = enclave.currentCodes(at: date)
            recordActivity()
            return true
        } catch {
            pinInput = ""
            errorMessage = "Nepodařilo se založit TOTP trezor: \(error.localizedDescription)"
            return false
        }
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

    public func clearPinDigits() {
        pinInput = ""
        errorMessage = nil
    }

    public func deletePinDigit() {
        guard !pinInput.isEmpty else { return }
        pinInput.removeLast()
        errorMessage = nil
    }

    public func submitPin(_ pin: String, at date: Date = Date()) {
        if !enclave.vaultExists {
            _ = createNewVaultPin(pin, at: date)
            return
        }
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
    public func lockImmediately() {
        idleLockTask?.cancel()
        idleLockTask = nil
        enclave.lock()
        isUnlocked = false
        accounts = []
        searchText = ""
        pinInput = ""
        copiedAccountId = nil
        lastExportPassphrase = nil
        lastExportedUri = nil
        activeMultiQrExport = nil
        lastMultiQrImportSummary = nil
        multiQrScanProgress = nil
        collectedMultiQrFrames = []
    }

    /// Adds a single `otpauth://totp/...` URI (e.g. from live camera QR scan) into the unlocked vault.
    @discardableResult
    public func addOtpAuthUri(_ uri: String, at date: Date = Date()) -> Bool {
        guard isUnlocked else {
            errorMessage = "Nejprve odemkněte TOTP trezor."
            return false
        }
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix("otpauth://totp/") else {
            errorMessage = "Naskenovaný QR kód není platný otpauth://totp/… URI."
            return false
        }
        do {
            _ = try enclave.addUri(trimmed)
            accounts = enclave.currentCodes(at: date)
            errorMessage = nil
            statusNotice = "TOTP klíč byl načten z QR kódu a uložen do trezoru."
            recordActivity()
            return true
        } catch {
            errorMessage = "Nepodařilo se uložit TOTP klíč z QR kódu."
            return false
        }
    }

    /// Adds an entry manually (issuer, account label, Base32 secret).
    @discardableResult
    public func addManualAccount(
        issuer: String,
        label: String,
        secretBase32: String,
        at date: Date = Date()
    ) -> Bool {
        guard isUnlocked else {
            errorMessage = "Nejprve odemkněte TOTP trezor."
            return false
        }
        let cleanIssuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSecret = secretBase32.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanSecret.isEmpty else {
            errorMessage = "Zadejte Base32 TOTP klíč."
            return false
        }
        do {
            try enclave.addAccount(
                issuer: cleanIssuer.isEmpty ? "TOTP" : cleanIssuer,
                label: cleanLabel.isEmpty ? "account" : cleanLabel,
                secretBase32: cleanSecret
            )
            accounts = enclave.currentCodes(at: date)
            errorMessage = nil
            statusNotice = "TOTP klíč přidán do trezoru."
            recordActivity()
            return true
        } catch {
            errorMessage = "Neplatný Base32 TOTP klíč."
            return false
        }
    }

    // MARK: - Continuous Multi-QR Scanning (1/N..N/N · M-38)

    public func resetMultiQrScanState() {
        collectedMultiQrFrames = []
        multiQrScanProgress = nil
        try? enclave.resetMultiQrAssembler()
    }

    /// Feeds one scanned Multi-QR Base45 frame while keeping the camera session open until `complete == true` (M-38).
    @discardableResult
    public func feedScannedMultiQrFrame(_ rawFrame: String) -> APTotpMultiQrProgress {
        let trimmed = rawFrame.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return multiQrScanProgress ?? APTotpMultiQrProgress(received: collectedMultiQrFrames.count, total: 0, complete: false)
        }
        recordActivity()

        if !collectedMultiQrFrames.contains(trimmed) {
            collectedMultiQrFrames.append(trimmed)
        }

        if let progress = try? enclave.feedMultiQrFrame(trimmed), progress.total > 0 {
            multiQrScanProgress = progress
            errorMessage = nil
            return progress
        }

        let fallback = APTotpMultiQrProgress(
            received: collectedMultiQrFrames.count,
            total: multiQrScanProgress?.total ?? 0,
            complete: false
        )
        multiQrScanProgress = fallback
        return fallback
    }

    @discardableResult
    public func finalizeScannedMultiQrImport(
        qrKeyHex: String,
        pin6: String,
        at date: Date = Date()
    ) -> APTotpImportSummary? {
        guard isUnlocked else { return nil }
        let cleanKey = qrKeyHex.replacingOccurrences(of: " ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPin = pin6.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleanKey.count == 64, cleanPin.count == 6 else {
            errorMessage = "Vyplňte 64zn. klíč K_qr i 6místný PIN."
            return nil
        }
        if let progress = multiQrScanProgress, progress.complete {
            do {
                let summary = try enclave.finalizeMultiQrImport(qrKeyHex: cleanKey, pin6: cleanPin)
                lastMultiQrImportSummary = summary
                accounts = enclave.currentCodes(at: date)
                resetMultiQrScanState()
                errorMessage = nil
                recordActivity()
                return summary
            } catch {
                // Fall through to batch import if assembler was not active
            }
        }
        let result = importMultiQrFrames(frames: collectedMultiQrFrames, qrKeyHex: cleanKey, pin6: cleanPin, at: date)
        if result != nil {
            resetMultiQrScanState()
        }
        return result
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
        let cleanKey = qrKeyHex.replacingOccurrences(of: " ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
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

    // MARK: - .aptotp Encrypted File Export / Import (H-19)

    public func exportAptotpEncryptedData(passphrase: String) throws -> Data {
        guard isUnlocked else {
            throw APTotpUnlockError.biometryUnavailable
        }
        let clean = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        let data = try enclave.exportAptotp(passphrase: clean)
        errorMessage = nil
        statusNotice = "Šifrovaná záloha .aptotp připravena (\(data.count) B)."
        recordActivity()
        return data
    }

    @discardableResult
    public func exportAptotpToPath(_ path: String, passphrase: String) -> Bool {
        guard isUnlocked else {
            errorMessage = "Nejprve odemkněte TOTP trezor pro export .aptotp."
            return false
        }
        do {
            let bytes = try enclave.exportAptotpFile(path: path, passphrase: passphrase)
            errorMessage = nil
            statusNotice = "Záloha .aptotp uložena (\(bytes) B)."
            recordActivity()
            return true
        } catch {
            errorMessage = "Export .aptotp selhal: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func importAptotpEncryptedData(_ data: Data, passphrase: String, at date: Date = Date()) -> APTotpImportSummary? {
        guard isUnlocked else {
            errorMessage = "Nejprve odemkněte TOTP trezor pro import .aptotp."
            return nil
        }
        do {
            let summary = try enclave.importAptotp(data: data, passphrase: passphrase)
            accounts = enclave.currentCodes(at: date)
            errorMessage = nil
            statusNotice = "Import .aptotp dokončen (přidáno: \(summary.added), duplicit: \(summary.skippedDuplicates))."
            recordActivity()
            return summary
        } catch {
            errorMessage = "Import .aptotp selhal (zkontrolujte heslovou frázi)."
            return nil
        }
    }

    @discardableResult
    public func importAptotpFromPath(_ path: String, passphrase: String, at date: Date = Date()) -> APTotpImportSummary? {
        guard isUnlocked else {
            errorMessage = "Nejprve odemkněte TOTP trezor pro import .aptotp."
            return nil
        }
        do {
            let summary = try enclave.importAptotpFile(path: path, passphrase: passphrase)
            accounts = enclave.currentCodes(at: date)
            errorMessage = nil
            statusNotice = "Import .aptotp dokončen (přidáno: \(summary.added), duplicit: \(summary.skippedDuplicates))."
            recordActivity()
            return summary
        } catch {
            errorMessage = "Import .aptotp selhal (zkontrolujte soubor a heslovou frázi)."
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
            errorMessage = "Export surového TOTP seedu není přes izolované IPC povolen."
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

    /// Resets the isolated TOTP vault via `TotpEnclavePort` (called during `wipeDevice()` — H-20).
    public func resetVaultForDeviceWipe() throws {
        idleLockTask?.cancel()
        idleLockTask = nil
        try enclave.resetVault()
        isUnlocked = false
        accounts = []
        pinInput = ""
        copiedAccountId = nil
        clearExportSecrets()
        resetMultiQrScanState()
    }
}
