import Darwin
import Foundation
import APTotpContract
import APTotpBridge

// MARK: - APChatTotpHelper — Physically Isolated Air-Gapped TOTP Enclave Process (C-06 / Gate G4)
// Security invariants:
// - ZERO network / URLSession / Network.framework / socket symbols.
// - ZERO dependency on `libapchat_v2`, `CAPChatV2`, `APCoreBridge`, or SQLite.
// - Core dumps disabled (`RLIMIT_CORE = 0`).
// - Communicates with parent `APChatApp` strictly over `--ipc-stdio` JSON lines and NEVER exports raw TOTP seeds.

private func disableCoreDumps() {
    var zeroLimit = rlimit(rlim_cur: 0, rlim_max: 0)
    _ = setrlimit(RLIMIT_CORE, &zeroLimit)
}

private func writeStderr(_ message: String) {
    let bytes = Array((message + "\n").utf8)
    _ = bytes.withUnsafeBytes { raw in
        Darwin.write(STDERR_FILENO, raw.baseAddress, raw.count)
    }
}

private func writeStdoutLine(_ data: Data) -> Bool {
    var line = data
    line.append(0x0A)
    defer { apTotpSecureZeroData(&line) }

    return line.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return false }
        var offset = 0
        while offset < raw.count {
            let written = Darwin.write(STDOUT_FILENO, base.advanced(by: offset), raw.count - offset)
            if written < 0 {
                if errno == EINTR { continue }
                return false
            }
            if written == 0 {
                return false
            }
            offset += written
        }
        return true
    }
}

private func encodeResponse(
    id: UInt64,
    ok: Bool,
    result: [String: Any]? = nil,
    errorKind: String? = nil,
    code: Int32? = nil,
    remainingAttempts: Int? = nil,
    retryAfterSec: Int? = nil,
    message: String? = nil
) -> Data {
    var payload: [String: Any] = [
        "id": id,
        "ok": ok
    ]
    if let result {
        payload["result"] = result
    }
    if let errorKind {
        payload["error_kind"] = errorKind
    }
    if let code {
        payload["code"] = Int(code)
    }
    if let remainingAttempts {
        payload["remaining_attempts"] = remainingAttempts
    }
    if let retryAfterSec {
        payload["retry_after_sec"] = retryAfterSec
    }
    if let message {
        payload["message"] = message
    }
    return (try? JSONSerialization.data(withJSONObject: payload, options: []))
        ?? Data("{\"id\":\(id),\"ok\":false,\"error_kind\":\"totp_error\",\"message\":\"json_encode_failed\"}".utf8)
}

private func serializeAccounts(_ accounts: [APTotpAccount]) -> [[String: Any]] {
    accounts.map { acc in
        [
            "id": acc.id,
            "issuer": acc.issuer,
            "label": acc.label,
            "digits": acc.digits,
            "period": acc.period,
            "code": acc.currentCode,
            "remaining_sec": acc.secondsRemaining
        ]
    }
}

private func handleCommand(
    _ req: [String: Any],
    enclave: LiveTotpEnclaveAdapter,
    shouldExit: inout Bool
) -> Data {
    let reqId = (req["id"] as? NSNumber)?.uint64Value ?? 0
    guard let cmd = req["cmd"] as? String else {
        return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing cmd")
    }

    do {
        switch cmd {
        case "status":
            let backoff = enclave.backoffStatus()
            return encodeResponse(
                id: reqId,
                ok: true,
                result: [
                    "vault_exists": enclave.vaultExists,
                    "unlocked": enclave.isUnlocked,
                    "failed_attempts": backoff.failedAttempts,
                    "lockout_until_ms": backoff.lockoutUntilMs
                ]
            )

        case "create_pin":
            guard let pin = req["pin"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing pin")
            }
            try enclave.createPin(pin)
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "unlock_pin":
            guard let pin = req["pin"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing pin")
            }
            if let nowMs = (req["now_ms"] as? NSNumber)?.uint64Value {
                let refDate = Date(timeIntervalSince1970: Double(nowMs) / 1000.0)
                try enclave.unlockWithPin(pin, at: refDate)
            } else {
                try enclave.unlockWithPinNow(pin)
            }
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "unlock_biometrics":
            try enclave.unlockWithBiometrics()
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "enroll_biometrics":
            guard let pin = req["pin"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing pin")
            }
            let enrolled = enclave.enrollBiometricUnlock(pin: pin)
            return encodeResponse(id: reqId, ok: true, result: ["enrolled": enrolled])

        case "lock":
            enclave.lock()
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "reset_vault":
            try enclave.resetVault()
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "add_uri":
            guard let uri = req["uri"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing uri")
            }
            let entryId = try enclave.addUri(uri)
            return encodeResponse(id: reqId, ok: true, result: ["entry_id": entryId])

        case "add_account":
            guard let issuer = req["issuer"] as? String,
                  let label = req["label"] as? String,
                  let secretBase32 = req["secret_base32"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing account fields")
            }
            try enclave.addAccount(issuer: issuer, label: label, secretBase32: secretBase32)
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "remove_entry":
            guard let entryId = req["entry_id"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing entry_id")
            }
            try enclave.removeEntry(id: entryId)
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "list_codes":
            let accounts: [APTotpAccount]
            if let nowSec = (req["now_sec"] as? NSNumber)?.uint64Value {
                accounts = try enclave.listCodesOrThrow(at: Date(timeIntervalSince1970: Double(nowSec)))
            } else {
                accounts = try enclave.listCodesNow()
            }
            return encodeResponse(id: reqId, ok: true, result: ["accounts": serializeAccounts(accounts)])

        case "verify_current_code":
            guard let code6 = req["code6"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing code6")
            }
            let entryId = req["entry_id"] as? String
            let matched = try enclave.verifyCurrentCode(entryIdHex: entryId, code6: code6)
            return encodeResponse(id: reqId, ok: true, result: ["matched": matched])

        case "generate_passphrase":
            let phrase = try enclave.generatePassphrase()
            return encodeResponse(id: reqId, ok: true, result: ["passphrase": phrase])

        case "export_aptotp":
            guard let passphrase = req["passphrase"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing passphrase")
            }
            let encrypted = try enclave.exportAptotp(passphrase: passphrase)
            return encodeResponse(id: reqId, ok: true, result: ["data_base64": encrypted.base64EncodedString()])

        case "import_aptotp":
            guard let b64 = req["data_base64"] as? String,
                  let encrypted = Data(base64Encoded: b64),
                  let passphrase = req["passphrase"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "invalid import_aptotp arguments")
            }
            let summary = try enclave.importAptotp(data: encrypted, passphrase: passphrase)
            return encodeResponse(id: reqId, ok: true, result: [
                "added": summary.added,
                "skipped_duplicates": summary.skippedDuplicates
            ])

        case "export_aptotp_file":
            guard let path = req["path"] as? String,
                  let passphrase = req["passphrase"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing path or passphrase")
            }
            let written = try enclave.exportAptotpFile(path: path, passphrase: passphrase)
            return encodeResponse(id: reqId, ok: true, result: ["bytes_written": written])

        case "import_aptotp_file":
            guard let path = req["path"] as? String,
                  let passphrase = req["passphrase"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing path or passphrase")
            }
            let summary = try enclave.importAptotpFile(path: path, passphrase: passphrase)
            return encodeResponse(id: reqId, ok: true, result: [
                "added": summary.added,
                "skipped_duplicates": summary.skippedDuplicates
            ])

        case "export_multi_qr":
            guard let pin6 = req["pin6"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing pin6")
            }
            let exported = try enclave.exportMultiQr(pin6: pin6)
            return encodeResponse(id: reqId, ok: true, result: [
                "transfer_id": exported.transferId,
                "qr_key_hex": exported.qrKeyHex,
                "frames": exported.frames
            ])

        case "import_multi_qr":
            guard let frames = req["frames"] as? [String],
                  let qrKeyHex = req["qr_key_hex"] as? String,
                  let pin6 = req["pin6"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "invalid import_multi_qr arguments")
            }
            let summary = try enclave.importMultiQr(frames: frames, qrKeyHex: qrKeyHex, pin6: pin6)
            return encodeResponse(id: reqId, ok: true, result: [
                "added": summary.added,
                "skipped_duplicates": summary.skippedDuplicates
            ])

        case "multi_qr_reset":
            try enclave.resetMultiQrAssembler()
            return encodeResponse(id: reqId, ok: true, result: [:])

        case "multi_qr_feed":
            guard let frame = req["frame"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing frame")
            }
            let progress = try enclave.feedMultiQrFrame(frame)
            return encodeResponse(id: reqId, ok: true, result: [
                "received": progress.received,
                "total": progress.total,
                "complete": progress.complete
            ])

        case "multi_qr_finalize":
            guard let qrKeyHex = req["qr_key_hex"] as? String,
                  let pin6 = req["pin6"] as? String else {
                return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 1, message: "missing qr_key_hex or pin6")
            }
            let summary = try enclave.finalizeMultiQrImport(qrKeyHex: qrKeyHex, pin6: pin6)
            return encodeResponse(id: reqId, ok: true, result: [
                "added": summary.added,
                "skipped_duplicates": summary.skippedDuplicates
            ])

        case "export_entry_uri":
            // Strictly forbidden over IPC (C-06): raw TOTP seeds never cross process boundaries.
            return encodeResponse(
                id: reqId,
                ok: false,
                errorKind: "raw_seed_forbidden",
                code: 5,
                message: "raw TOTP seed export over IPC is forbidden"
            )

        case "shutdown":
            enclave.lock()
            shouldExit = true
            return encodeResponse(id: reqId, ok: true, result: [:])

        default:
            return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 5, message: "unknown cmd: \(cmd)")
        }
    } catch let err as APTotpUnlockError {
        switch err {
        case .invalidPin(let remaining):
            return encodeResponse(id: reqId, ok: false, errorKind: "invalid_pin", remainingAttempts: remaining, message: "invalid PIN")
        case .lockedOut(let retry):
            return encodeResponse(id: reqId, ok: false, errorKind: "locked_out", retryAfterSec: retry, message: "vault locked out")
        case .biometryUnavailable:
            return encodeResponse(id: reqId, ok: false, errorKind: "biometry_unavailable", message: "biometrics unavailable")
        }
    } catch let err as LiveTotpError {
        return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: err.code, message: err.message)
    } catch {
        return encodeResponse(id: reqId, ok: false, errorKind: "totp_error", code: 10, message: error.localizedDescription)
    }
}

private func runMain() -> Int32 {
    disableCoreDumps()

    var useStdioIpc = false
    var vaultPath: String?
    var kdfIterations: UInt32 = 0

    let args = Array(CommandLine.arguments.dropFirst())
    var idx = 0
    while idx < args.count {
        let arg = args[idx]
        switch arg {
        case "--ipc-stdio":
            useStdioIpc = true
            idx += 1
        case "--vault-path":
            guard idx + 1 < args.count else {
                writeStderr("APChatTotpHelper: --vault-path requires a path argument")
                return 2
            }
            vaultPath = args[idx + 1]
            idx += 2
        case "--kdf-iterations":
            guard idx + 1 < args.count, let parsed = UInt32(args[idx + 1]) else {
                writeStderr("APChatTotpHelper: --kdf-iterations requires an unsigned integer")
                return 2
            }
            kdfIterations = parsed
            idx += 2
        default:
            writeStderr("APChatTotpHelper: unrecognized argument \(arg)")
            return 2
        }
    }

    guard useStdioIpc, let vaultPath, !vaultPath.isEmpty else {
        writeStderr("Usage: APChatTotpHelper --ipc-stdio --vault-path <path> [--kdf-iterations <0|600000..2000000>]")
        return 2
    }

    let enclave: LiveTotpEnclaveAdapter
    do {
        enclave = try LiveTotpEnclaveAdapter(vaultPath: vaultPath, kdfIterations: kdfIterations)
    } catch {
        writeStderr("APChatTotpHelper failed to open vault: \(error)")
        return 1
    }
    defer {
        enclave.lock()
    }

    var buffer: [UInt8] = []
    var chunk = [UInt8](repeating: 0, count: 4096)
    defer {
        apTotpSecureZeroBytes(&buffer)
        apTotpSecureZeroBytes(&chunk)
    }

    var shouldExit = false
    while !shouldExit {
        while let newlineIdx = buffer.firstIndex(of: 0x0A) {
            var lineBytes = Array(buffer[..<newlineIdx])
            let tail = Array(buffer[(newlineIdx + 1)...])
            apTotpSecureZeroBytes(&buffer)
            buffer = tail

            if !lineBytes.isEmpty {
                var lineData = Data(lineBytes)
                apTotpSecureZeroBytes(&lineBytes)

                let response: Data
                if let reqObj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any] {
                    response = handleCommand(reqObj, enclave: enclave, shouldExit: &shouldExit)
                } else {
                    response = encodeResponse(id: 0, ok: false, errorKind: "totp_error", code: 4, message: "malformed JSON request")
                }
                apTotpSecureZeroData(&lineData)

                if !writeStdoutLine(response) {
                    return 0
                }
                if shouldExit {
                    return 0
                }
            }
        }

        let n = chunk.withUnsafeMutableBytes { raw in
            Darwin.read(STDIN_FILENO, raw.baseAddress, raw.count)
        }
        if n < 0 {
            if errno == EINTR { continue }
            break
        }
        if n == 0 {
            // Parent closed stdin -> lock vault and exit cleanly
            break
        }
        buffer.append(contentsOf: chunk[..<n])
        if buffer.count > 4 * 1024 * 1024 {
            apTotpSecureZeroBytes(&buffer)
            buffer.removeAll()
            let errResp = encodeResponse(id: 0, ok: false, errorKind: "totp_error", code: 1, message: "request line too large")
            _ = writeStdoutLine(errResp)
            return 1
        }
    }

    return 0
}

Darwin.exit(runMain())
