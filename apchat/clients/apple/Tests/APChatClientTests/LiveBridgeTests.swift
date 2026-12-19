import Foundation
import Testing
@testable import APCoreBridge
@testable import APTotpContract
@testable import APTotpBridge
@testable import APLayouts

private final class AtomicFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var count: Int = 0

    func signal() {
        lock.lock()
        count += 1
        lock.unlock()
    }

    var fireCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}

@Suite("Live C++20 Bridge & Secure Enclave")
struct LiveBridgeTests {

    @Test("LiveAPChatCoreAdapter: real 4 KiB AES-256-GCM VFS, sendText, wakeCallback, history, contact clear, background/foreground")
    func liveAPChatCoreAdapterEndToEnd() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apchat-v2-live-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        #expect(LiveAPChatCoreAdapter.apiVersion == 20_000)

        let masterKeyHex = String(repeating: "ab", count: 32) // 32 B AES-256 master key
        let config = LiveAPChatCoreConfig(
            storeDir: tempDir.path,
            masterKeyHex: masterKeyHex
        )
        let adapter = try LiveAPChatCoreAdapter(config: config)

        let wakeFlag = AtomicFlag()
        adapter.setWakeCallback {
            wakeFlag.signal()
        }
        // Repeated toggle nil -> non-nil must not release retainedWakePtr prematurely
        adapter.setWakeCallback(nil)
        adapter.setWakeCallback {
            wakeFlag.signal()
        }

        let convIdHex = "0123456789abcdef0123456789abcdef" // 16 B conversation ID
        let body = "Ahoj z nativního Apple klienta přes libapchat_v2!"
        let sent = adapter.sendMessage(conversationId: convIdHex, text: body, isQuickAck: false)
        #expect(sent.body == body)
        #expect(sent.conversationId == convIdHex)
        #expect(sent.isSignedVerified)
        #expect(adapter.lastError == nil)

        // Zero-polling wake callback MUST have fired on message_added
        #expect(wakeFlag.fireCount >= 1)

        // Drain events and confirm message event arrived
        let events = adapter.drainEvents()
        #expect(events.contains(where: {
            if case .messageReceived(let msg) = $0 {
                return msg.body == body && msg.conversationId == convIdHex
            }
            return false
        }))

        // Read message back from encrypted SQLite VFS via snapshot("history")
        let history = adapter.fetchMessages(conversationId: convIdHex)
        #expect(history.count == 1)
        #expect(history.first?.body == body)

        // Contact field clearing: setting company/email to "" must clear persisted values in C++ store
        let userFp = String(repeating: "cd", count: 32)
        var contact = APContact(
            id: userFp,
            firstName: "Klára",
            lastName: "Nováková",
            company: "Nordic Audio",
            nickname: "klara",
            email: "klara@example.com",
            primaryPhone: "+420123456789",
            secondaryPhone: "",
            customAttributes: [],
            visibility: .visible,
            presence: .available,
            onlineAlertEnabled: false,
            lastSeen: nil,
            safetyCode: "1234",
            userFingerprint: userFp
        )
        adapter.updateContact(contact)
        let loaded1 = try #require(adapter.fetchContacts().first(where: { $0.id == userFp }))
        #expect(loaded1.company == "Nordic Audio")
        #expect(loaded1.email == "klara@example.com")

        contact.company = ""
        contact.email = ""
        adapter.updateContact(contact)
        let loaded2 = try #require(adapter.fetchContacts().first(where: { $0.id == userFp }))
        #expect(loaded2.company.isEmpty)
        #expect(loaded2.email.isEmpty)

        // Mobile lifecycle hooks (background closes/suspends store cleanly, foreground reopens)
        try adapter.onBackgroundOrThrow()
        try adapter.onForegroundOrThrow()

        // Create group via real C ABI intent "create_group"
        let groupConv = adapter.createGroupConversation(title: "Studio Tým", memberCount: 2)
        #expect(!groupConv.id.isEmpty)
        #expect(groupConv.title == "Studio Tým")
        #expect(adapter.lastError == nil)

        // Verify persistence survived background -> foreground cycle
        let historyAfterResume = adapter.fetchMessages(conversationId: convIdHex)
        #expect(historyAfterResume.first?.body == body)

        // Clean shutdown
        try adapter.close()

        // Calling sendMessage after close must record error and not fabricate a verified message
        let failed = adapter.sendMessage(conversationId: convIdHex, text: "after close", isQuickAck: false)
        #expect(!failed.isSignedVerified)
        #expect(failed.id.isEmpty)
        #expect(adapter.lastError != nil)
    }

    @Test("LiveTotpEnclaveAdapter: real vault, PIN, URI injection protection, error distinction, lock rejects reads")
    @MainActor
    func liveTotpEnclaveAdapterEndToEnd() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apchat-totp-live-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        #expect(LiveTotpEnclaveAdapter.apiVersion == 20_000)

        // Unlocking a non-existent vault file MUST throw LiveTotpError (NOT invalidPin) and NOT bump failedPinAttempts
        let missingVaultPath = tempDir.appendingPathComponent("does-not-exist.vault").path
        let missingAdapter = try LiveTotpEnclaveAdapter(vaultPath: missingVaultPath, kdfIterations: 1000)
        #expect(throws: LiveTotpError.self) {
            try missingAdapter.unlockWithPin("246810")
        }
        #expect(missingAdapter.failedPinAttempts == 0)

        // Invalid Base32 secret MUST be rejected before touching C++
        #expect(throws: LiveTotpError.self) {
            _ = try LiveTotpEnclaveAdapter.buildValidatedOtpAuthUri(
                issuer: "APChat",
                label: "alice",
                secretBase32: "NOT-VALID!189&digits=8"
            )
        }

        // URI injection characters in issuer/label MUST be strictly percent-encoded
        let safeUri = try LiveTotpEnclaveAdapter.buildValidatedOtpAuthUri(
            issuer: "Org/A?x=1&b=2#c",
            label: "user+1@ex.com/path?foo=bar",
            secretBase32: "jbsw y3dp ehpk 3pxp"
        )
        let comps = try #require(URLComponents(string: safeUri))
        #expect(comps.scheme == "otpauth")
        #expect(comps.host == "totp")
        #expect(comps.queryItems?.count == 2)
        #expect(comps.queryItems?.first(where: { $0.name == "secret" })?.value == "JBSWY3DPEHPK3PXP")
        #expect(comps.queryItems?.first(where: { $0.name == "issuer" })?.value == "Org/A?x=1&b=2#c")

        let vaultPath = tempDir.appendingPathComponent("apchat.totp.vault").path
        let adapter = try LiveTotpEnclaveAdapter(vaultPath: vaultPath, kdfIterations: 1000)
        #expect(!adapter.isUnlocked)

        // Create PIN-protected vault
        try adapter.createWithPin("246810")
        #expect(adapter.isUnlocked)

        // Add real otpauth://totp/... URI (RFC 6238 standard Base32 secret)
        let uri = "otpauth://totp/APChat:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=APChat&digits=6&period=30"
        let entryId = try adapter.addUri(uri)
        #expect(entryId.count == 32)

        // Generate valid 6-digit TOTP code
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let codes = try adapter.listCodesOrThrow(at: now)
        #expect(codes.count == 1)
        let first = try #require(codes.first)
        #expect(first.id == entryId)
        #expect(first.issuer == "APChat")
        #expect(first.label == "alice@example.com")
        #expect(first.currentCode.count == 6)
        #expect(first.currentCode.allSatisfy { $0.isNumber })

        // Verify removeEntry deletes it from the vault
        try adapter.removeEntry(id: entryId)
        let afterRemove = try adapter.listCodesOrThrow(at: now)
        #expect(afterRemove.isEmpty)

        // Re-add via addAccount (validated URLComponents path), then lock via TotpVaultViewModel.lockImmediately()
        try adapter.addAccount(issuer: "APChat Studio", label: "bob@example.com", secretBase32: "JBSWY3DPEHPK3PXP")
        let totpVM = TotpVaultViewModel(enclave: adapter)
        #expect(totpVM.isUnlocked)
        #expect(totpVM.accounts.count == 1)

        totpVM.lockImmediately()
        #expect(!totpVM.isUnlocked)
        #expect(!adapter.isUnlocked)
        #expect(totpVM.accounts.isEmpty)
        #expect(adapter.currentCodes(at: now).isEmpty)

        // Locked vault MUST reject reading codes
        #expect(throws: LiveTotpError.self) {
            _ = try adapter.listCodesOrThrow(at: now)
        }
    }

    @Test("SecureEnclaveAdapter: fail-closed policy, canonical ASN.1 DER -> raw 64 B (r || s) validation & ECDH")
    func secureEnclaveDerToRaw64AndEcdh() throws {
        // Case 0: Default `.requireSecureEnclave` is fail-closed (never silently falls back to software)
        do {
            let strict = try SecureEnclaveAdapter()
            #expect(strict.isHardwareBacked)
        } catch let err as APSecureEnclaveError {
            if case .keyGenerationFailed(let msg) = err {
                #expect(!msg.isEmpty)
            } else {
                Issue.record("Unexpected error for requireSecureEnclave: \(err)")
            }
        }

        // Case 1: Valid canonical DER — 33-byte positive ASN.1 integer for r (leading 0x00 before MSB>=0x80)
        //         + 30-byte short integer for s (must be left-padded with two 0x00 bytes).
        let rExpected: [UInt8] = [0x80] + (1..<32).map { UInt8($0) }
        let sShort: [UInt8] = (1...30).map { UInt8($0 + 0x10) }
        let sExpected: [UInt8] = [0x00, 0x00] + sShort

        let rDer: [UInt8] = [0x02, 33, 0x00] + rExpected
        let sDer: [UInt8] = [0x02, 30] + sShort
        let validDer = Data([0x30, UInt8(rDer.count + sDer.count)] + rDer + sDer)

        let raw64 = try SecureEnclaveAdapter.derSignatureToRaw64(validDer)
        #expect(raw64.count == 64)
        #expect(Array(raw64.prefix(32)) == rExpected)
        #expect(Array(raw64.suffix(32)) == sExpected)

        let goodInt: [UInt8] = [0x02, 32] + [UInt8](repeating: 0x02, count: 32)

        // Case 2: Reject negative ASN.1 integer (high bit set without leading 0x00)
        let badNegR: [UInt8] = [0x02, 32, 0x80] + [UInt8](repeating: 0x01, count: 31)
        let badNegDer = Data([0x30, UInt8(badNegR.count + goodInt.count)] + badNegR + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(badNegDer)
        }

        // Case 3: Reject non-canonical long-form DER length (0x81)
        let longFormDer = Data([0x30, 0x81, UInt8(goodInt.count * 2)] + goodInt + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(longFormDer)
        }

        // Case 4: Reject non-canonical leading zero padding [0x00, 0x7F, ...]
        let nonCanonicalPadR: [UInt8] = [0x02, 32, 0x00, 0x7F] + [UInt8](repeating: 0x01, count: 30)
        let nonCanonicalDer = Data([0x30, UInt8(nonCanonicalPadR.count + goodInt.count)] + nonCanonicalPadR + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(nonCanonicalDer)
        }

        // Case 5: Reject r == 0 or s == 0
        let zeroInt: [UInt8] = [0x02, 1, 0x00]
        let zeroRDer = Data([0x30, UInt8(zeroInt.count + goodInt.count)] + zeroInt + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(zeroRDer)
        }
        let zeroSDer = Data([0x30, UInt8(goodInt.count + zeroInt.count)] + goodInt + zeroInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(zeroSDer)
        }

        // Case 6: Reject r == n (NIST P-256 curve order) and s > n
        let orderN = SecureEnclaveAdapter.p256CurveOrder
        let orderNDer: [UInt8] = [0x02, 33, 0x00] + orderN
        let rEqNDer = Data([0x30, UInt8(orderNDer.count + goodInt.count)] + orderNDer + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(rEqNDer)
        }
        var greaterThanN = orderN
        greaterThanN[31] = 0xFF
        let sGtNDerInt: [UInt8] = [0x02, 33, 0x00] + greaterThanN
        let sGtNDer = Data([0x30, UInt8(goodInt.count + sGtNDerInt.count)] + goodInt + sGtNDerInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(sGtNDer)
        }

        // Case 7: Real Security.framework P-256 sign (raw 64 B) + ECDH key agreement (explicit software fallback for CLI)
        let alice = try SecureEnclaveAdapter(storagePolicy: .allowSoftwareFallback)
        let bob = try SecureEnclaveAdapter(storagePolicy: .allowSoftwareFallback)

        let alicePub = try alice.publicKeyX963()
        let bobPub = try bob.publicKeyX963()
        #expect(alicePub.count == 65 && alicePub.first == 0x04)
        #expect(bobPub.count == 65 && bobPub.first == 0x04)

        let signature = try alice.signRawP256(message: Data("apchat-v2-envelope".utf8))
        #expect(signature.count == 64)

        let sharedAlice = try alice.keyAgreement(peerPublicKeyX963: bobPub)
        let sharedBob = try bob.keyAgreement(peerPublicKeyX963: alicePub)
        #expect(sharedAlice.count == 32)
        #expect(sharedAlice == sharedBob)
    }

    @Test("Variant 2 UX: tab order Kontakty·Chaty·Nastavení·TOTP and global visibility toggle")
    @MainActor
    func variant2TabOrderAndGlobalVisibilityToggle() {
        #expect(APAppTab.allCases == [.contacts, .chats, .settings, .totp])
        #expect(APAppTab.allCases.map(\.title) == ["Kontakty", "Chaty", "Nastavení", "TOTP"])

        let vm = AppViewModel(core: PreviewCoreAdapter())
        #expect(vm.myPresence == .available)

        vm.toggleGlobalVisibility()
        #expect(vm.myPresence == .unavailable)

        vm.toggleGlobalVisibility()
        #expect(vm.myPresence == .available)

        vm.toggleSleepMode()
        #expect(vm.myPresence == .sleep)

        vm.toggleSleepMode()
        #expect(vm.myPresence == .available)
    }

    @Test("6-state R1/R2 diagnostics: MITM pin mismatch cannot be ignored, TOTP lockout countdown, failover & structured error JSON")
    @MainActor
    func sixStateDiagnosticsAndStructuredErrors() throws {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        // 1. DNS / offline
        vm.applyStructuredError(
            APStructuredCoreError(code: "DNS_FAIL", category: "network", relayError: "NXDOMAIN"),
            now: t0
        )
        #expect(vm.diagnosticState == .dnsOffline(detail: "NXDOMAIN"))
        #expect(vm.dismissDiagnosticBanner() == true)
        #expect(vm.diagnosticState == nil)

        // 2. MITM pin mismatch — STRICTLY cannot be dismissed/ignored
        vm.applyStructuredError(
            APStructuredCoreError(code: "X25519_PIN_MISMATCH", category: "mitm", relayError: "pin mismatch"),
            relayAddress: "eu-relay.example:443",
            now: t0
        )
        if case .mitmPinMismatch(let addr, _) = vm.diagnosticState {
            #expect(addr == "eu-relay.example:443")
        } else {
            Issue.record("Expected mitmPinMismatch state")
        }
        #expect(vm.diagnosticState?.canDismissOrIgnore == false)
        #expect(vm.dismissDiagnosticBanner() == false)
        #expect(vm.diagnosticState != nil)

        // 3. TOTP lockout with live retry_after countdown
        vm.applyStructuredError(
            APStructuredCoreError(code: "TOTP_LOCKED", category: "totp_lockout", relayError: "backoff", retryAfterSec: 45),
            now: t0
        )
        #expect(vm.diagnosticLockoutRemainingSeconds(at: t0) == 45)
        #expect(vm.diagnosticLockoutRemainingSeconds(at: t0.addingTimeInterval(20)) == 25)
        #expect(vm.diagnosticLockoutRemainingSeconds(at: t0.addingTimeInterval(50)) == 0)

        // 4. Secondary relay failover
        vm.applyDiagnosticState(.secondaryRelayFailover(primaryRelay: "r1:443", secondaryRelay: "r2:443"), now: t0)
        #expect(vm.diagnosticState == .secondaryRelayFailover(primaryRelay: "r1:443", secondaryRelay: "r2:443"))

        // 5. Secure Enclave error
        vm.applyStructuredError(APStructuredCoreError(code: "SE_ERR", category: "keystore", relayError: "locked"), now: t0)
        #expect(vm.diagnosticState == .secureEnclaveError(detail: "locked"))

        // 6. Storage corrupt / disk full
        vm.applyStructuredError(APStructuredCoreError(code: "ENOSPC", category: "storage", relayError: "disk full"), now: t0)
        #expect(vm.diagnosticState == .storageCorruptOrFull(detail: "disk full"))

        // LiveAPChatCoreAdapter gatewayState() primary + secondary failover
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apchat-v2-gw-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let liveCore = try LiveAPChatCoreAdapter(
            config: LiveAPChatCoreConfig(storeDir: tempDir.path, masterKeyHex: String(repeating: "11", count: 32))
        )
        liveCore.configureRelays(primary: "primary.ap:443", secondary: "backup.ap:443", activeIsSecondary: false, latencyMs: 14)
        #expect(liveCore.gatewayState() == .connected(latencyMs: 14, relayName: "primary.ap:443"))

        liveCore.configureRelays(primary: "primary.ap:443", secondary: "backup.ap:443", activeIsSecondary: true, latencyMs: 39)
        #expect(liveCore.gatewayState() == .failover(latencyMs: 39, primaryRelay: "primary.ap:443", secondaryRelay: "backup.ap:443"))
        try liveCore.close()
        #expect(liveCore.gatewayState() == .offline)
    }

    @Test("QR generation, safetyCode mismatch reject (invite_reject), and manual 41-char Crockford Base32 fallback")
    @MainActor
    func pairingSafetyCodeRejectAndQR() throws {
        let preview = PreviewCoreAdapter()
        let vm = AppViewModel(core: preview)

        vm.startPairingSession()
        let session = try #require(vm.activePairingSession)
        #expect(session.safetyCode.count == 64)
        #expect(!session.manualCode.isEmpty)

        // CoreImage CIQRCodeGenerator produces a real CGImage
        let qrImage = APQRCodeImage.generateQRCodeCGImage(from: session.qrPayload)
        #expect(qrImage != nil)

        // Clicking "Kod nesouhlasi" triggers invite_reject and clears activePairingSession
        vm.rejectPairingSession()
        #expect(vm.activePairingSession == nil)
        #expect(preview.rejectedSessionIds.contains(session.id))
        #expect(vm.pairingRejectionNotice != nil)

        // Manual 41-char Crockford Base32 fallback verifies and opens session
        #expect(!vm.verifyManualInviteCode("short"))
        #expect(vm.verifyManualInviteCode("AP2-7K4M9Q2W-8X5N3P6R-4T7V2Y9Z-5C8D3F6H-2J4K9"))
        #expect(vm.activePairingSession != nil)
    }

    @Test("SecureEnclaveAdapter key separation (signing vs agreement) and deleteKey")
    func secureEnclaveKeySeparationAndDelete() throws {
        let baseTag = "com.ithaca.apchat.test.\(UUID().uuidString)"
        let pair = try SecureEnclaveKeyPair.loadOrCreate(
            baseTag: baseTag,
            storagePolicy: .allowSoftwareFallback
        )

        #expect(pair.signing.purpose == .signing)
        #expect(pair.agreement.purpose == .agreement)
        #expect(pair.signing.applicationTag == "\(baseTag).signing")
        #expect(pair.agreement.applicationTag == "\(baseTag).agreement")

        let sigPub = try pair.signing.publicKeyX963()
        let agrPub = try pair.agreement.publicKeyX963()
        #expect(sigPub != agrPub)

        // Signing key works for ECDSA signing, but MUST reject ECDH keyAgreement
        let sig = try pair.signing.signRawP256(message: Data("test-payload".utf8))
        #expect(sig.count == 64)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try pair.signing.keyAgreement(peerPublicKeyX963: agrPub)
        }

        // Agreement key works for ECDH keyAgreement, but MUST reject ECDSA signing
        let peer = try SecureEnclaveAdapter(purpose: .agreement, storagePolicy: .allowSoftwareFallback)
        let shared = try pair.agreement.keyAgreement(peerPublicKeyX963: try peer.publicKeyX963())
        #expect(shared.count == 32)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try pair.agreement.signRawP256(message: Data("forbidden".utf8))
        }

        // Canonical device_id is 64-char hex derived from signing key
        let deviceId = try pair.canonicalDeviceIdSha256()
        #expect(deviceId.count == 64)

        // deleteKey & deleteKeyPair succeed idempotently
        try SecureEnclaveKeyPair.deleteKeyPair(baseTag: baseTag)
        try SecureEnclaveAdapter.deleteKey(applicationTag: "\(baseTag).signing")
    }

    @Test("APTotpBridge: .aptotp export/import, multi-QR, generatePassphrase, exportEntryUri & biometric unlock")
    func liveTotpBridgeMultiQrPassphraseAndBiometrics() throws {
        struct MockBiometrics: TotpBiometricAuthorizer {
            let allow: Bool
            func authenticate(reason: String) -> Bool { allow }
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apchat-totp-w4a-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let vaultA = try LiveTotpEnclaveAdapter(
            vaultPath: tempDir.appendingPathComponent("vaultA.totp").path,
            kdfIterations: 1000,
            biometricAuthorizer: MockBiometrics(allow: true)
        )
        try vaultA.createPin("246810")
        vaultA.enrollBiometricUnlock(pin: "246810", allowMemoryFallbackForTests: true)

        let entryId = try vaultA.addUri("otpauth://totp/APChat:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=APChat")
        #expect(entryId.count == 32)

        // generatePassphrase returns 24 Crockford Base32 chars grouped by 4 with hyphens (29 chars total)
        let passphrase = try vaultA.generatePassphrase()
        #expect(passphrase.count == 29)
        #expect(passphrase.split(separator: "-").count == 6)

        // exportEntryUri exports valid otpauth://totp/... URI containing the secret
        let exportedUri = try vaultA.exportEntryUri(id: entryId)
        #expect(exportedUri.hasPrefix("otpauth://totp/"))
        #expect(exportedUri.contains("secret=JBSWY3DPEHPK3PXP"))

        // .aptotp export -> import into vault B
        let aptotpData = try vaultA.exportAptotp(passphrase: passphrase)
        #expect(!aptotpData.isEmpty)

        let vaultB = try LiveTotpEnclaveAdapter(
            vaultPath: tempDir.appendingPathComponent("vaultB.totp").path,
            kdfIterations: 1000
        )
        try vaultB.createPin("135790")
        let aptotpSummary = try vaultB.importAptotp(data: aptotpData, passphrase: passphrase)
        #expect(aptotpSummary.added == 1)
        #expect(aptotpSummary.skippedDuplicates == 0)

        // Multi-QR export -> import into vault C (both one-shot and incremental assembler)
        let multiQr = try vaultA.exportMultiQr(pin6: "654321")
        #expect(multiQr.qrKeyHex.count == 64)
        #expect(!multiQr.frames.isEmpty)

        let vaultC = try LiveTotpEnclaveAdapter(
            vaultPath: tempDir.appendingPathComponent("vaultC.totp").path,
            kdfIterations: 1000
        )
        try vaultC.createPin("112233")
        let qrSummary = try vaultC.importMultiQr(frames: multiQr.frames, qrKeyHex: multiQr.qrKeyHex, pin6: "654321")
        #expect(qrSummary.added == 1)
        #expect(qrSummary.skippedDuplicates == 0)

        // Incremental assembler deduplicates already imported entry
        let assembler = try LiveTotpMultiQrAssembler()
        var lastProgress = APTotpMultiQrProgress(received: 0, total: 0, complete: false)
        for frame in multiQr.frames {
            lastProgress = try assembler.feed(frame: frame)
        }
        #expect(lastProgress.complete)
        let dupSummary = try assembler.finalizeImport(into: vaultC, qrKeyHex: multiQr.qrKeyHex, pin6: "654321")
        #expect(dupSummary.added == 0)
        #expect(dupSummary.skippedDuplicates == 1)

        // Lock & biometric unlock
        vaultA.lock()
        #expect(!vaultA.isUnlocked)
        try vaultA.unlockWithBiometrics()
        #expect(vaultA.isUnlocked)
        #expect(vaultA.backoffStatus().failedAttempts == 0)
    }

    @Test("Zero-Brick Migration A -> B blocks wipeDevice() until 1st 6-digit TOTP code matches")
    @MainActor
    func zeroBrickMigrationRequiresFirstTotpCodeMatch() throws {
        let previewCore = PreviewCoreAdapter()
        let appVM = AppViewModel(core: previewCore)
        let enclave = PreviewTotpEnclaveAdapter(expectedPin: "123456")
        try enclave.unlockWithPin("123456")

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let expectedCode = try #require(enclave.currentCodes(at: now).first?.currentCode)

        let migration = APZeroBrickMigrationModel()
        #expect(migration.prepareAptotpBackup(using: enclave))
        #expect(migration.advanceFromStep1())
        migration.deviceBImportedConfirmed = true
        #expect(migration.advanceFromStep2(using: enclave, at: now))

        // Mismatched 6-digit TOTP code MUST block wipeDevice()
        migration.enteredDeviceBFirstTotpCode = "000000"
        if expectedCode == "000000" {
            migration.enteredDeviceBFirstTotpCode = "999999"
        }
        #expect(!migration.verifyFirstTotpCodeMatch())
        #expect(!migration.canExecuteWipe)
        #expect(!migration.executeSafeWipe(using: appVM))
        #expect(previewCore.wipeCount == 0)

        // Exact 6-digit TOTP code match unlocks step 4 & 5 and allows wipeDevice()
        migration.enteredDeviceBFirstTotpCode = expectedCode
        #expect(migration.verifyFirstTotpCodeMatch())
        #expect(migration.currentStep == 4)
        migration.wipeUnderstoodConfirmed = true
        #expect(migration.advanceFromStep4())
        #expect(migration.canExecuteWipe)
        #expect(migration.executeSafeWipe(using: appVM))
        #expect(previewCore.wipeCount == 1)
    }
}
