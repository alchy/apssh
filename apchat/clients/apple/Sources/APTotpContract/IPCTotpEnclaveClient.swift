import Darwin
import Foundation

// MARK: - Out-of-Process Local JSON IPC Client for APChatTotpHelper (C-06 / Gate G4)
// Security invariants:
// - Lives in pure-Swift `APTotpContract` (ZERO `CAPChatTotp`, ZERO `libapchat_totp`, ZERO network).
// - Communicates with the air-gapped `APChatTotpHelper` process over anonymous POSIX pipes (`--ipc-stdio`).
// - NEVER exports raw TOTP seeds over IPC (`exportEntryUri` fails closed with `.rawSeedExportForbidden`).

public enum APTotpIPCError: LocalizedError, Sendable, Equatable {
    case helperBinaryNotFound(String)
    case helperLaunchFailed(String)
    case ipcChannelClosed(String)
    case malformedResponse(String)
    case remoteTotpError(code: Int32, message: String)
    case rawSeedExportForbidden
    case platformHelperUnavailable

    public var errorDescription: String? {
        switch self {
        case .helperBinaryNotFound(let detail):
            return "Nenalezena izolovaná binárka APChatTotpHelper: \(detail)"
        case .helperLaunchFailed(let detail):
            return "Nepodařilo se spustit izolovaný proces APChatTotpHelper: \(detail)"
        case .ipcChannelClosed(let detail):
            return "Lokální IPC spojení s APChatTotpHelper bylo ukončeno: \(detail)"
        case .malformedResponse(let detail):
            return "Neplatná JSON odpověď z APChatTotpHelper: \(detail)"
        case .remoteTotpError(let code, let message):
            return "Chyba izolované TOTP enklávy (\(code)): \(message)"
        case .rawSeedExportForbidden:
            return "Export surového TOTP seedu přes IPC je z bezpečnostních důvodů zakázán (C-06)."
        case .platformHelperUnavailable:
            return "Lokální XPC / IPC helper TOTP enklávy není v tomto prostředí dostupný."
        }
    }
}

public final class IPCTotpEnclaveClient: TotpEnclavePort, @unchecked Sendable {
    public typealias CustomLineTransport = @Sendable (Data) throws -> Data

    private let lockObj = NSLock()
    private let vaultPath: String
    private var nextRequestId: UInt64 = 1
    private var isClosed: Bool = false

    private let customTransport: CustomLineTransport?

    #if os(macOS)
    private var helperProcess: Process?
    private var stdinWriteFD: Int32 = -1
    private var stdoutReadFD: Int32 = -1
    private var readBuffer: [UInt8] = []
    private var stdinPipeRef: Pipe?
    private var stdoutPipeRef: Pipe?
    #endif

    public init(
        vaultPath: String,
        kdfIterations: UInt32 = 0,
        helperExecutableURL: URL? = nil,
        customTransport: CustomLineTransport? = nil
    ) throws {
        let canonicalURL = URL(fileURLWithPath: vaultPath).standardizedFileURL
        self.vaultPath = canonicalURL.path
        self.customTransport = customTransport

        let containerDir = canonicalURL.deletingLastPathComponent()
        try apTotpProtectVaultDirectory(containerDir)

        if customTransport != nil {
            // Verify status handshake over custom transport
            _ = try performRequest(["cmd": "status"])
            return
        }

        #if os(macOS)
        let resolvedExecutable = try Self.resolveHelperExecutable(explicit: helperExecutableURL)
        try launchHelperProcess(executableURL: resolvedExecutable, kdfIterations: kdfIterations)
        // Initial handshake verifying helper booted and opened the vault handle cleanly
        _ = try performRequest(["cmd": "status"])
        #else
        throw APTotpIPCError.platformHelperUnavailable
        #endif
    }

    deinit {
        shutdown()
    }

    public func shutdown() {
        lockObj.lock()
        guard !isClosed else {
            lockObj.unlock()
            return
        }
        isClosed = true
        #if os(macOS)
        let proc = helperProcess
        let inFD = stdinWriteFD
        helperProcess = nil
        stdinWriteFD = -1
        stdoutReadFD = -1
        apTotpSecureZeroBytes(&readBuffer)
        readBuffer.removeAll()
        #endif
        lockObj.unlock()

        #if os(macOS)
        if inFD >= 0, let proc, proc.isRunning {
            let shutdownLine = Array("{\"id\":0,\"cmd\":\"shutdown\"}\n".utf8)
            _ = shutdownLine.withUnsafeBytes { raw in
                Darwin.write(inFD, raw.baseAddress, raw.count)
            }
        }
        stdinPipeRef?.fileHandleForWriting.closeFile()
        stdoutPipeRef?.fileHandleForReading.closeFile()
        stdinPipeRef = nil
        stdoutPipeRef = nil
        if let proc, proc.isRunning {
            proc.terminate()
            proc.waitUntilExit()
        }
        #endif
    }

    #if os(macOS)
    public var helperProcessIdentifier: Int32? {
        lockObj.lock()
        defer { lockObj.unlock() }
        guard let proc = helperProcess, proc.isRunning else { return nil }
        return proc.processIdentifier
    }

    public static func resolveHelperExecutable(explicit: URL? = nil) throws -> URL {
        let fm = FileManager.default
        var candidates: [URL] = []

        if let explicit {
            candidates.append(explicit.standardizedFileURL)
        }
        if let envPath = ProcessInfo.processInfo.environment["APCHAT_TOTP_HELPER_PATH"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !envPath.isEmpty {
            candidates.append(URL(fileURLWithPath: envPath).standardizedFileURL)
        }
        if let mainExec = Bundle.main.executableURL {
            candidates.append(
                mainExec.deletingLastPathComponent()
                    .appendingPathComponent("APChatTotpHelper")
                    .standardizedFileURL
            )
        }
        if let arg0 = CommandLine.arguments.first, !arg0.isEmpty {
            let arg0Dir = URL(fileURLWithPath: arg0).standardizedFileURL.deletingLastPathComponent()
            candidates.append(arg0Dir.appendingPathComponent("APChatTotpHelper"))
        }

        for url in candidates where fm.isExecutableFile(atPath: url.path) {
            return url
        }

        let searched = candidates.map(\.path).joined(separator: ", ")
        throw APTotpIPCError.helperBinaryNotFound(searched)
    }

    private func launchHelperProcess(executableURL: URL, kdfIterations: UInt32) throws {
        let inPipe = Pipe()
        let outPipe = Pipe()
        let errPipe = Pipe()

        let proc = Process()
        proc.executableURL = executableURL
        proc.arguments = [
            "--ipc-stdio",
            "--vault-path", vaultPath,
            "--kdf-iterations", "\(kdfIterations)"
        ]
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        // Minimal, network-stripped environment preserving only OS user/Keychain paths.
        var cleanEnv: [String: String] = ["PATH": "/usr/bin:/bin"]
        let parentEnv = ProcessInfo.processInfo.environment
        for key in ["HOME", "TMPDIR", "USER", "LOGNAME", "__CF_USER_TEXT_ENCODING", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH"] {
            if let val = parentEnv[key] {
                cleanEnv[key] = val
            }
        }
        proc.environment = cleanEnv

        do {
            try proc.run()
        } catch {
            throw APTotpIPCError.helperLaunchFailed(error.localizedDescription)
        }

        self.helperProcess = proc
        self.stdinPipeRef = inPipe
        self.stdoutPipeRef = outPipe
        self.stdinWriteFD = inPipe.fileHandleForWriting.fileDescriptor
        self.stdoutReadFD = outPipe.fileHandleForReading.fileDescriptor
    }
    #endif

    // MARK: - TotpEnclavePort Conformance

    public var vaultExists: Bool {
        if let res = try? performRequest(["cmd": "status"]),
           let exists = res["vault_exists"] as? Bool {
            return exists
        }
        return FileManager.default.fileExists(atPath: vaultPath)
    }

    public var isUnlocked: Bool {
        guard let res = try? performRequest(["cmd": "status"]) else { return false }
        return (res["unlocked"] as? Bool) ?? false
    }

    public var failedPinAttempts: Int {
        guard let res = try? performRequest(["cmd": "status"]) else { return 0 }
        return (res["failed_attempts"] as? Int) ?? 0
    }

    public func createPin(_ pin: String) throws {
        _ = try performRequest(["cmd": "create_pin", "pin": pin])
    }

    public func resetVault() throws {
        _ = try performRequest(["cmd": "reset_vault"])
    }

    public func unlockWithBiometrics() throws {
        _ = try performRequest(["cmd": "unlock_biometrics"])
    }

    public func unlockWithBiometricsAsync() async throws {
        try await Task.detached(priority: .userInitiated) { [self] in
            try self.unlockWithBiometrics()
        }.value
    }

    public func unlockWithPin(_ pin: String) throws {
        _ = try performRequest(["cmd": "unlock_pin", "pin": pin])
    }

    public func unlockWithPinNow(_ pin: String) throws {
        _ = try performRequest(["cmd": "unlock_pin", "pin": pin])
    }

    public func lock() {
        _ = try? performRequest(["cmd": "lock"])
    }

    public func currentCodes(at date: Date) -> [APTotpAccount] {
        let nowSec = UInt64(max(0, Int64(date.timeIntervalSince1970)))
        guard let res = try? performRequest(["cmd": "list_codes", "now_sec": nowSec]) else {
            return []
        }
        return Self.parseAccounts(res)
    }

    public func listCodesNow() throws -> [APTotpAccount] {
        let res = try performRequest(["cmd": "list_codes"])
        return Self.parseAccounts(res)
    }

    public func verifyCurrentCode(entryIdHex: String?, code6: String) throws -> Bool {
        var payload: [String: Any] = [
            "cmd": "verify_current_code",
            "code6": code6
        ]
        if let entryIdHex, !entryIdHex.isEmpty {
            payload["entry_id"] = entryIdHex
        }
        let res = try performRequest(payload)
        return (res["matched"] as? Bool) ?? false
    }

    @discardableResult
    public func addUri(_ otpauthUri: String) throws -> String {
        let res = try performRequest(["cmd": "add_uri", "uri": otpauthUri])
        return (res["entry_id"] as? String) ?? ""
    }

    public func addAccount(issuer: String, label: String, secretBase32: String) throws {
        _ = try performRequest([
            "cmd": "add_account",
            "issuer": issuer,
            "label": label,
            "secret_base32": secretBase32
        ])
    }

    public func removeEntry(id: String) throws {
        _ = try performRequest(["cmd": "remove_entry", "entry_id": id])
    }

    public func exportAptotp(passphrase: String) throws -> Data {
        let res = try performRequest(["cmd": "export_aptotp", "passphrase": passphrase])
        guard let b64 = res["data_base64"] as? String,
              let decoded = Data(base64Encoded: b64) else {
            throw APTotpIPCError.malformedResponse("missing data_base64 in export_aptotp")
        }
        return decoded
    }

    public func importAptotp(data: Data, passphrase: String) throws -> APTotpImportSummary {
        let res = try performRequest([
            "cmd": "import_aptotp",
            "data_base64": data.base64EncodedString(),
            "passphrase": passphrase
        ])
        return Self.parseImportSummary(res)
    }

    @discardableResult
    public func exportAptotpFile(path: String, passphrase: String) throws -> Int {
        let res = try performRequest([
            "cmd": "export_aptotp_file",
            "path": path,
            "passphrase": passphrase
        ])
        return (res["bytes_written"] as? Int) ?? 0
    }

    public func importAptotpFile(path: String, passphrase: String) throws -> APTotpImportSummary {
        let res = try performRequest([
            "cmd": "import_aptotp_file",
            "path": path,
            "passphrase": passphrase
        ])
        return Self.parseImportSummary(res)
    }

    public func exportMultiQr(pin6: String) throws -> APTotpMultiQrExport {
        let res = try performRequest(["cmd": "export_multi_qr", "pin6": pin6])
        guard let transferId = res["transfer_id"] as? String,
              let qrKeyHex = res["qr_key_hex"] as? String,
              let frames = res["frames"] as? [String] else {
            throw APTotpIPCError.malformedResponse("invalid export_multi_qr response")
        }
        return APTotpMultiQrExport(transferId: transferId, qrKeyHex: qrKeyHex, frames: frames)
    }

    public func importMultiQr(frames: [String], qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        let res = try performRequest([
            "cmd": "import_multi_qr",
            "frames": frames,
            "qr_key_hex": qrKeyHex,
            "pin6": pin6
        ])
        return Self.parseImportSummary(res)
    }

    public func resetMultiQrAssembler() throws {
        _ = try performRequest(["cmd": "multi_qr_reset"])
    }

    public func feedMultiQrFrame(_ frame: String) throws -> APTotpMultiQrProgress {
        let res = try performRequest(["cmd": "multi_qr_feed", "frame": frame])
        return APTotpMultiQrProgress(
            received: (res["received"] as? Int) ?? 0,
            total: (res["total"] as? Int) ?? 0,
            complete: (res["complete"] as? Bool) ?? false
        )
    }

    public func finalizeMultiQrImport(qrKeyHex: String, pin6: String) throws -> APTotpImportSummary {
        let res = try performRequest([
            "cmd": "multi_qr_finalize",
            "qr_key_hex": qrKeyHex,
            "pin6": pin6
        ])
        return Self.parseImportSummary(res)
    }

    public func generatePassphrase() throws -> String {
        let res = try performRequest(["cmd": "generate_passphrase"])
        guard let phrase = res["passphrase"] as? String, !phrase.isEmpty else {
            throw APTotpIPCError.malformedResponse("missing passphrase")
        }
        return phrase
    }

    /// SECURITY INVARIANT (C-06): Raw TOTP seeds (`otpauth://...secret=...`) are NEVER exported over IPC!
    public func exportEntryUri(id: String) throws -> String {
        throw APTotpIPCError.rawSeedExportForbidden
    }

    public func backoffStatus() -> APTotpBackoffStatus {
        guard let res = try? performRequest(["cmd": "status"]) else {
            return APTotpBackoffStatus(failedAttempts: 0, lockoutUntilMs: 0)
        }
        let failed = (res["failed_attempts"] as? Int) ?? 0
        let untilMs = (res["lockout_until_ms"] as? NSNumber)?.uint64Value ?? 0
        return APTotpBackoffStatus(failedAttempts: failed, lockoutUntilMs: untilMs)
    }

    // MARK: - Synchronized Line-Delimited JSON IPC

    private func performRequest(_ fields: [String: Any]) throws -> [String: Any] {
        lockObj.lock()
        defer { lockObj.unlock() }

        guard !isClosed else {
            throw APTotpIPCError.ipcChannelClosed("client is closed")
        }

        let reqId = nextRequestId
        nextRequestId &+= 1

        var payload = fields
        payload["id"] = reqId

        var requestData = try JSONSerialization.data(withJSONObject: payload, options: [])
        requestData.append(0x0A) // '\n'
        defer { apTotpSecureZeroData(&requestData) }

        var responseData: Data
        if let customTransport {
            responseData = try customTransport(requestData)
        } else {
            #if os(macOS)
            try writeAllLocked(requestData)
            responseData = try readLineLocked()
            #else
            throw APTotpIPCError.platformHelperUnavailable
            #endif
        }
        defer { apTotpSecureZeroData(&responseData) }

        guard let top = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
            throw APTotpIPCError.malformedResponse("invalid JSON object")
        }

        let ok = (top["ok"] as? Bool) ?? false
        if ok {
            return (top["result"] as? [String: Any]) ?? [:]
        }

        let errorKind = (top["error_kind"] as? String) ?? "totp_error"
        switch errorKind {
        case "invalid_pin":
            let rem = (top["remaining_attempts"] as? Int) ?? 0
            throw APTotpUnlockError.invalidPin(remainingAttempts: rem)
        case "locked_out":
            let sec = (top["retry_after_sec"] as? Int) ?? 30
            throw APTotpUnlockError.lockedOut(retryAfterSeconds: max(1, sec))
        case "biometry_unavailable":
            throw APTotpUnlockError.biometryUnavailable
        case "raw_seed_forbidden":
            throw APTotpIPCError.rawSeedExportForbidden
        default:
            let code = Int32((top["code"] as? Int) ?? 10)
            let msg = (top["message"] as? String) ?? "TOTP IPC error"
            throw APTotpIPCError.remoteTotpError(code: code, message: msg)
        }
    }

    #if os(macOS)
    private func writeAllLocked(_ data: Data) throws {
        guard stdinWriteFD >= 0, let proc = helperProcess, proc.isRunning else {
            throw APTotpIPCError.ipcChannelClosed("helper process is not running")
        }
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < rawBuf.count {
                let written = Darwin.write(stdinWriteFD, base.advanced(by: offset), rawBuf.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw APTotpIPCError.ipcChannelClosed("write failed (errno \(errno))")
                }
                if written == 0 {
                    throw APTotpIPCError.ipcChannelClosed("write returned 0")
                }
                offset += written
            }
        }
    }

    private func readLineLocked() throws -> Data {
        guard stdoutReadFD >= 0 else {
            throw APTotpIPCError.ipcChannelClosed("stdout pipe closed")
        }
        var chunk = [UInt8](repeating: 0, count: 4096)
        defer { apTotpSecureZeroBytes(&chunk) }

        while true {
            if let newlineIdx = readBuffer.firstIndex(of: 0x0A) {
                let lineSlice = Array(readBuffer[..<newlineIdx])
                var consumedCount = newlineIdx + 1
                var tail = Array(readBuffer[consumedCount...])
                apTotpSecureZeroBytes(&readBuffer)
                readBuffer = tail
                consumedCount = 0
                _ = consumedCount
                tail = []
                _ = tail
                return Data(lineSlice)
            }

            let n = chunk.withUnsafeMutableBytes { raw in
                Darwin.read(stdoutReadFD, raw.baseAddress, raw.count)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw APTotpIPCError.ipcChannelClosed("read failed (errno \(errno))")
            }
            if n == 0 {
                throw APTotpIPCError.ipcChannelClosed("EOF from APChatTotpHelper")
            }
            readBuffer.append(contentsOf: chunk[..<n])
            if readBuffer.count > 4 * 1024 * 1024 {
                apTotpSecureZeroBytes(&readBuffer)
                readBuffer.removeAll()
                throw APTotpIPCError.malformedResponse("IPC response exceeded 4 MiB safety ceiling")
            }
        }
    }
    #endif

    // MARK: - Payload Parsers

    private static func parseAccounts(_ result: [String: Any]) -> [APTotpAccount] {
        guard let arr = result["accounts"] as? [[String: Any]] else { return [] }
        return arr.compactMap { item -> APTotpAccount? in
            guard let id = item["id"] as? String,
                  let code = item["code"] as? String else {
                return nil
            }
            return APTotpAccount(
                id: id,
                issuer: (item["issuer"] as? String) ?? "",
                label: (item["label"] as? String) ?? "",
                digits: (item["digits"] as? Int) ?? 6,
                period: (item["period"] as? Int) ?? 30,
                currentCode: code,
                secondsRemaining: (item["remaining_sec"] as? Int) ?? 0
            )
        }
    }

    private static func parseImportSummary(_ result: [String: Any]) -> APTotpImportSummary {
        APTotpImportSummary(
            added: (result["added"] as? Int) ?? 0,
            skippedDuplicates: (result["skipped_duplicates"] as? Int) ?? 0
        )
    }
}
