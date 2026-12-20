import Foundation
import Testing
@testable import APCoreBridge
@testable import APDesignSystem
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

    @Test("LiveAPChatCoreAdapter: real 4 KiB AES-256-GCM VFS, sendText, wakeCallback, full 64-hex safetyCode, C++ calls & reminders")
    func liveAPChatCoreAdapterEndToEnd() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apchat-v2-live-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        #expect(LiveAPChatCoreAdapter.apiVersion == 20_000)

        let masterKeyHex = String(repeating: "ab", count: 32)
        let config = LiveAPChatCoreConfig(
            storeDir: tempDir.path,
            masterKeyHex: masterKeyHex
        )
        let adapter = try LiveAPChatCoreAdapter(config: config)

        // New profile MUST report isDeviceRegistered == false (First-Run wizard must NOT be skipped!)
        #expect(!adapter.selfDeviceIdHex.isEmpty)
        #expect(adapter.isDeviceRegistered == false)

        let wakeFlag = AtomicFlag()
        adapter.setWakeCallback {
            wakeFlag.signal()
        }
        adapter.setWakeCallback(nil)
        adapter.setWakeCallback {
            wakeFlag.signal()
        }

        let convIdHex = "0123456789abcdef0123456789abcdef"
        let body = "Ahoj z nativního Apple klienta přes libapchat_v2!"
        let sent = adapter.sendMessage(conversationId: convIdHex, text: body, isQuickAck: false)
        #expect(sent.body == body)
        #expect(sent.conversationId == convIdHex)
        #expect(sent.isSignedVerified)
        #expect(adapter.lastError == nil)

        #expect(wakeFlag.fireCount >= 1)

        let events = adapter.drainEvents()
        #expect(events.contains(where: {
            if case .messageReceived(let msg) = $0 {
                return msg.body == body && msg.conversationId == convIdHex
            }
            return false
        }))

        let history = adapter.fetchMessages(conversationId: convIdHex)
        #expect(history.count == 1)
        #expect(history.first?.body == body)

        // Contact persistence + full 64-hex safetyCode (NEVER truncated to 16 chars!)
        let userFp = String(repeating: "cd", count: 32)
        let safety64 = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
        var contact = APContact(
            id: userFp,
            firstName: "Klára",
            lastName: "Nováková",
            company: "Nordic Audio",
            nickname: "klara",
            email: "klara@relay.example.test",
            primaryPhone: "+420123456789",
            secondaryPhone: "",
            customAttributes: [],
            visibility: .visible,
            presence: .available,
            onlineAlertEnabled: false,
            lastSeen: nil,
            safetyCode: safety64,
            userFingerprint: userFp
        )
        adapter.updateContact(contact)
        let loaded1 = try #require(adapter.fetchContacts().first(where: { $0.id == userFp }))
        #expect(loaded1.company == "Nordic Audio")
        #expect(loaded1.email == "klara@relay.example.test")
        #expect(loaded1.safetyCode == safety64)
        #expect(loaded1.safetyCode.count == 64)

        contact.company = ""
        contact.email = ""
        adapter.updateContact(contact)
        let loaded2 = try #require(adapter.fetchContacts().first(where: { $0.id == userFp }))
        #expect(loaded2.company.isEmpty)
        #expect(loaded2.email.isEmpty)
        #expect(loaded2.safetyCode.count == 64)

        // Real C++ call state machine (call_start -> snapshot("call_state") -> call_hangup)
        #expect(adapter.fetchActiveCall() == nil)
        let startedCall = adapter.startCall(conversationId: convIdHex, peerName: "Klára Nováková", kind: .voice)
        #expect(!startedCall.id.isEmpty)
        #expect(adapter.fetchActiveCall()?.id == startedCall.id)
        let mutedCall = adapter.toggleCallMute()
        #expect(mutedCall?.isMuted == true)
        adapter.endCall()
        #expect(adapter.fetchActiveCall() == nil)

        // Real C++ reminders (reminder_offer -> snapshot("reminders") -> reminder_cancel)
        let fireDate = Date().addingTimeInterval(3600)
        let offeredRem = adapter.sendReminder(
            conversationId: convIdHex,
            fireAt: fireDate,
            text: "Zvuková zkouška v sále",
            repeatWeekdaysMask: 0b0000101
        )
        #expect(offeredRem.id.count == 32)
        #expect(offeredRem.text == "Zvuková zkouška v sále")
        #expect(offeredRem.repeatWeekdaysMask == 0b0000101)
        let loadedRems = adapter.fetchReminders(conversationId: convIdHex)
        #expect(loadedRems.contains(where: { $0.id == offeredRem.id }))
        let cancelledRem = adapter.declineReminder(conversationId: convIdHex, reminderId: offeredRem.id)
        #expect(cancelledRem?.state == .declined)

        // Real C++ app_settings persistence for notification preferences
        _ = adapter.setLockScreenPrivacy(.hidden)
        _ = adapter.setNotificationSound(.silent, for: .directMessage)
        let persistedPrefs = adapter.fetchNotificationPreferences()
        #expect(persistedPrefs.lockScreenPrivacy == .hidden)
        #expect(persistedPrefs.sound(for: .directMessage) == .silent)

        // Mobile lifecycle hooks
        try adapter.onBackgroundOrThrow()
        try adapter.onForegroundOrThrow()

        // Create group via real C ABI intent "create_group"
        let groupConv = adapter.createGroupConversation(title: "Studio Tým", memberCount: 2)
        #expect(!groupConv.id.isEmpty)
        #expect(groupConv.title == "Studio Tým")
        #expect(adapter.lastError == nil)

        let historyAfterResume = adapter.fetchMessages(conversationId: convIdHex)
        #expect(historyAfterResume.first?.body == body)

        try adapter.close()

        let failed = adapter.sendMessage(conversationId: convIdHex, text: "after close", isQuickAck: false)
        #expect(!failed.isSignedVerified)
        #expect(failed.id.isEmpty)
        #expect(adapter.lastError != nil)
    }

    @Test("apchat_v2_open_with_keys: SecureEnclaveKeyPair callbacks, Unmanaged lifecycle, First-Run unregistered state, set_relay & encrypted backup")
    @MainActor
    func liveOpenWithHardwareKeysFirstRunAndBackup() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apchat-v2-hwkeys-\(UUID().uuidString)", isDirectory: true)
        let storeDir = tempDir.appendingPathComponent("store", isDirectory: true)
        let profileDir = tempDir.appendingPathComponent("profile", isDirectory: true)
        try FileManager.default.createDirectory(at: storeDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: profileDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let baseTag = "com.ithaca.apchat.test.hw.\(UUID().uuidString)"
        defer { try? SecureEnclaveKeyPair.deleteKeyPair(baseTag: baseTag) }

        let pair = try SecureEnclaveKeyPair.loadOrCreate(
            baseTag: baseTag,
            storagePolicy: .allowSoftwareFallback
        )
        let expectedDeviceId = try pair.canonicalDeviceIdSha256()

        // 1) Failed open_with_keys (invalid master_key_hex) MUST NOT call C++ destroy callback (no double-free / leak)
        let failedDestroyFlag = AtomicFlag()
        #expect(throws: LiveAPChatCoreError.self) {
            _ = try LiveAPChatCoreAdapter(
                config: LiveAPChatCoreConfig(
                    storeDir: storeDir.path,
                    masterKeyHex: "bad-key",
                    profileDir: profileDir.path,
                    deviceKeyPair: pair
                ),
                onHardwareKeysDestroyedForTests: {
                    failedDestroyFlag.signal()
                }
            )
        }
        #expect(failedDestroyFlag.fireCount == 0)

        // 2) Successful open_with_keys binds SecureEnclaveKeyPair to apchat_v2 + IthacaTransportAdapter
        let destroyFlag = AtomicFlag()
        let backupPath = tempDir.appendingPathComponent("studio.apbkp").path
        do {
            let adapter = try LiveAPChatCoreAdapter(
                config: LiveAPChatCoreConfig(
                    storeDir: storeDir.path,
                    masterKeyHex: String(repeating: "42", count: 32),
                    profileDir: profileDir.path,
                    deviceKeyPair: pair
                ),
                onHardwareKeysDestroyedForTests: {
                    destroyFlag.signal()
                }
            )

            // Hardware callback signing public key matches canonical SHA-256 device_id
            #expect(adapter.selfDeviceIdHex == expectedDeviceId)

            // First-Run check: new profile has selfDeviceIdHex, yet isDeviceRegistered MUST be false!
            #expect(adapter.isDeviceRegistered == false)
            let vm = AppViewModel(core: adapter)
            #expect(vm.isRegistered == false)

            let gw0 = adapter.fetchGatewaySnapshot()
            #expect(gw0.hasTransport == true)
            #expect(gw0.registered == false)
            #expect(gw0.selfDeviceId == expectedDeviceId)

            // Configure primary + secondary relay via C++ intent `set_relay` and `set_invisible`
            let gw1 = try adapter.setRelayConfiguration(
                primaryRelay: "relay.example.test:443",
                primaryServiceKeyHex: String(repeating: "22", count: 32),
                secondaryRelay: "relay2.example.test:443",
                secondaryServiceKeyHex: String(repeating: "33", count: 32)
            )
            #expect(gw1.relay == "relay.example.test:443")
            #expect(gw1.secondaryRelay == "relay2.example.test:443")

            adapter.setInvisible(true)
            #expect(adapter.fetchGatewaySnapshot().invisible == true)

            // Send a message and export encrypted C++ backup (`export_backup`)
            let convHex = "fedcba9876543210fedcba9876543210"
            _ = adapter.sendMessage(conversationId: convHex, text: "Zálohovaná zpráva v2", isQuickAck: false)
            try adapter.exportBackup(path: backupPath, passphrase: "correct-horse-battery-staple", includeBlobs: true)
            #expect(FileManager.default.fileExists(atPath: backupPath))

            // Restore into a second store via C++ intent `import_backup`
            let storeDir2 = tempDir.appendingPathComponent("store2", isDirectory: true)
            try FileManager.default.createDirectory(at: storeDir2, withIntermediateDirectories: true)
            let adapter2 = try LiveAPChatCoreAdapter(
                config: LiveAPChatCoreConfig(
                    storeDir: storeDir2.path,
                    masterKeyHex: String(repeating: "53", count: 32)
                )
            )
            let summary = try adapter2.importBackup(path: backupPath, passphrase: "correct-horse-battery-staple")
            #expect(summary.imported == true)
            #expect(summary.dbBytesRestored > 0)
            #expect(adapter2.fetchMessages(conversationId: convHex).first?.body == "Zálohovaná zpráva v2")
            try adapter2.close()

            try adapter.close()
        }
        // After adapter deinit (`apchat_v2_free`), C++ invoked `hw_keys->destroy` exactly once!
        #expect(destroyFlag.fireCount == 1)
    }

    @Test("LiveTotpEnclaveAdapter: open_with_key_port, OWASP 600k KDF validation, verifyCurrentCode, listCodesNow & resetVault")
    @MainActor
    func liveTotpEnclaveAdapterEndToEnd() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apchat-totp-live-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        #expect(LiveTotpEnclaveAdapter.apiVersion == 20_000)

        // Weak kdfIterations (< 600_000, e.g. 1000) MUST fail with AP_INVALID_ARGUMENT (code 1)
        // and MUST NOT call key_port->destroy!
        let badDestroyFlag = AtomicFlag()
        let badPort = TotpKeychainKeyPort(vaultPath: tempDir.appendingPathComponent("weak.vault").path)
        badPort.onDestroyForTests = { badDestroyFlag.signal() }
        #expect(throws: LiveTotpError.self) {
            _ = try LiveTotpEnclaveAdapter(
                vaultPath: tempDir.appendingPathComponent("weak.vault").path,
                kdfIterations: 1000,
                keyPort: badPort
            )
        }
        #expect(badDestroyFlag.fireCount == 0)

        // Unlocking a non-existent vault file MUST throw LiveTotpError (NOT invalidPin)
        let missingVaultPath = tempDir.appendingPathComponent("does-not-exist.vault").path
        let missingAdapter = try LiveTotpEnclaveAdapter(vaultPath: missingVaultPath, kdfIterations: 600_000)
        #expect(throws: LiveTotpError.self) {
            try missingAdapter.unlockWithPinNow("246810")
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
            label: "user+1@relay.example.test/path?foo=bar",
            secretBase32: "jbsw y3dp ehpk 3pxp"
        )
        let comps = try #require(URLComponents(string: safeUri))
        #expect(comps.scheme == "otpauth")
        #expect(comps.host == "totp")
        #expect(comps.queryItems?.count == 2)
        #expect(comps.queryItems?.first(where: { $0.name == "secret" })?.value == "JBSWY3DPEHPK3PXP")
        #expect(comps.queryItems?.first(where: { $0.name == "issuer" })?.value == "Org/A?x=1&b=2#c")

        let vaultPath = tempDir.appendingPathComponent("apchat.totp.vault").path
        let destroyFlag = AtomicFlag()
        do {
            let port = TotpKeychainKeyPort(vaultPath: vaultPath)
            port.onDestroyForTests = { destroyFlag.signal() }

            // Direct TotpKeychainKeyPort AES-256-GCM wrap/unwrap & monotonic epoch anti-rollback test
            let plainSecret = Data((0..<32).map { UInt8($0 + 1) })
            let wrappedSecret = try port.wrapKey(plainSecret)
            #expect(wrappedSecret.count == 60) // 12B nonce + 32B ciphertext + 16B GCM tag
            let unwrappedSecret = try port.unwrapKey(wrappedSecret)
            #expect(Data(unwrappedSecret) == plainSecret)

            let adapter = try LiveTotpEnclaveAdapter(vaultPath: vaultPath, kdfIterations: 0, keyPort: port)
            #expect(!adapter.isUnlocked)

            // Create PIN-protected vault (bumps monotonic epoch to 1)
            try adapter.createWithPin("246810")
            #expect(adapter.isUnlocked)
            let epochAfterCreate = try port.readEpoch()
            #expect(epochAfterCreate >= 1)

            // Monotonic epoch anti-rollback: writing a lower epoch MUST fail!
            #expect(throws: LiveTotpError.self) {
                try port.writeEpoch(epochAfterCreate - 1)
            }

            let uri = "otpauth://totp/APChat:alice@relay.example.test?secret=JBSWY3DPEHPK3PXP&issuer=APChat&digits=6&period=30"
            let entryId = try adapter.addUri(uri)
            #expect(entryId.count == 32)

            // Live listCodesNow() & constant-time verifyCurrentCode(entryIdHex:code6:)
            let liveCodes = try adapter.listCodesNow()
            #expect(liveCodes.count == 1)
            let liveFirst = try #require(liveCodes.first)
            #expect(liveFirst.id == entryId)
            #expect(liveFirst.currentCode.count == 6)

            #expect(try adapter.verifyCurrentCode(entryIdHex: entryId, code6: liveFirst.currentCode) == true)
            #expect(try adapter.verifyCurrentCode(entryIdHex: nil, code6: liveFirst.currentCode) == true)
            let wrongCode = (liveFirst.currentCode == "000000") ? "999999" : "000000"
            #expect(try adapter.verifyCurrentCode(entryIdHex: entryId, code6: wrongCode) == false)

            // Lock and unlock via unlockWithPinNow
            adapter.lock()
            #expect(!adapter.isUnlocked)
            try adapter.unlockWithPinNow("246810")
            #expect(adapter.isUnlocked)

            // resetVault() securely wipes vault file and locks memory, allowing a fresh PIN creation with monotonic epoch
            try adapter.resetVault()
            #expect(!adapter.isUnlocked)
            #expect(!FileManager.default.fileExists(atPath: vaultPath))

            try adapter.createWithPin("864209")
            #expect(adapter.isUnlocked)
            #expect(try port.readEpoch() > epochAfterCreate)

            try adapter.addAccount(issuer: "APChat Studio", label: "bob@relay.example.test", secretBase32: "JBSWY3DPEHPK3PXP")
            let totpVM = TotpVaultViewModel(enclave: adapter)
            #expect(totpVM.isUnlocked)
            #expect(totpVM.accounts.count == 1)

            totpVM.lockImmediately()
            #expect(!totpVM.isUnlocked)
            #expect(!adapter.isUnlocked)
            #expect(totpVM.accounts.isEmpty)

            #expect(throws: LiveTotpError.self) {
                _ = try adapter.listCodesNow()
            }
        }
        #expect(destroyFlag.fireCount == 1)
    }

    @Test("SecureEnclaveAdapter: fail-closed policy, Low-S canonicalization via apchat_v2_p256_der_to_raw64 & ECDH")
    func secureEnclaveDerToRaw64LowSAndEcdh() throws {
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

        // Case 1: Valid canonical DER already in Low-S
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
        #expect(SecureEnclaveAdapter.isLowSSignature(raw64))

        // Case 2: High-S canonicalization (`s = n - 1` > `n / 2` MUST be canonicalized to Low-S `n - s = 1`!)
        var highS = SecureEnclaveAdapter.p256CurveOrder
        highS[31] -= 1 // n - 1 (MSB is 0xFF, so canonical DER INTEGER requires 0x00 prefix -> length 33)
        let highSDerInt: [UInt8] = [0x02, 33, 0x00] + highS
        let highSDer = Data([0x30, UInt8(rDer.count + highSDerInt.count)] + rDer + highSDerInt)

        let canonicalLowS = try SecureEnclaveAdapter.derSignatureToRaw64(highSDer)
        #expect(canonicalLowS.count == 64)
        #expect(Array(canonicalLowS.prefix(32)) == rExpected)
        let expectedOne: [UInt8] = [UInt8](repeating: 0, count: 31) + [0x01]
        #expect(Array(canonicalLowS.suffix(32)) == expectedOne)
        #expect(SecureEnclaveAdapter.isLowSSignature(canonicalLowS))

        let goodInt: [UInt8] = [0x02, 32] + [UInt8](repeating: 0x02, count: 32)

        // Case 3: Reject negative ASN.1 integer
        let badNegR: [UInt8] = [0x02, 32, 0x80] + [UInt8](repeating: 0x01, count: 31)
        let badNegDer = Data([0x30, UInt8(badNegR.count + goodInt.count)] + badNegR + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(badNegDer)
        }

        // Case 4: Reject non-canonical long-form DER length (0x81)
        let longFormDer = Data([0x30, 0x81, UInt8(goodInt.count * 2)] + goodInt + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(longFormDer)
        }

        // Case 5: Reject non-canonical leading zero padding [0x00, 0x7F, ...]
        let nonCanonicalPadR: [UInt8] = [0x02, 32, 0x00, 0x7F] + [UInt8](repeating: 0x01, count: 30)
        let nonCanonicalDer = Data([0x30, UInt8(nonCanonicalPadR.count + goodInt.count)] + nonCanonicalPadR + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(nonCanonicalDer)
        }

        // Case 6: Reject r == 0 or s == 0
        let zeroInt: [UInt8] = [0x02, 1, 0x00]
        let zeroRDer = Data([0x30, UInt8(zeroInt.count + goodInt.count)] + zeroInt + goodInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(zeroRDer)
        }
        let zeroSDer = Data([0x30, UInt8(goodInt.count + zeroInt.count)] + goodInt + zeroInt)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try SecureEnclaveAdapter.derSignatureToRaw64(zeroSDer)
        }

        // Case 7: Reject r == n and s > n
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

        // Case 8: Real Security.framework P-256 signatures (16 rounds — every signature MUST be Low-S!) + ECDH
        let alice = try SecureEnclaveAdapter(storagePolicy: .allowSoftwareFallback)
        let bob = try SecureEnclaveAdapter(storagePolicy: .allowSoftwareFallback)

        let alicePub = try alice.publicKeyX963()
        let bobPub = try bob.publicKeyX963()
        #expect(alicePub.count == 65 && alicePub.first == 0x04)
        #expect(bobPub.count == 65 && bobPub.first == 0x04)

        for idx in 0..<16 {
            let signature = try alice.signRawP256(message: Data("apchat-v2-envelope-\(idx)".utf8))
            #expect(signature.count == 64)
            #expect(SecureEnclaveAdapter.isLowSSignature(signature))
        }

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
            relayAddress: "relay.example.test:443",
            now: t0
        )
        if case .mitmPinMismatch(let addr, _) = vm.diagnosticState {
            #expect(addr == "relay.example.test:443")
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
        vm.applyDiagnosticState(
            .secondaryRelayFailover(primaryRelay: "relay.example.test:443", secondaryRelay: "relay2.example.test:443"),
            now: t0
        )
        #expect(
            vm.diagnosticState == .secondaryRelayFailover(
                primaryRelay: "relay.example.test:443",
                secondaryRelay: "relay2.example.test:443"
            )
        )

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
        liveCore.configureRelays(
            primary: "relay.example.test:443",
            secondary: "relay2.example.test:443",
            activeIsSecondary: false,
            latencyMs: 14
        )
        #expect(liveCore.gatewayState() == .connected(latencyMs: 14, relayName: "relay.example.test:443"))

        liveCore.configureRelays(
            primary: "relay.example.test:443",
            secondary: "relay2.example.test:443",
            activeIsSecondary: true,
            latencyMs: 39
        )
        #expect(
            liveCore.gatewayState() == .failover(
                latencyMs: 39,
                primaryRelay: "relay.example.test:443",
                secondaryRelay: "relay2.example.test:443"
            )
        )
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

        let qrImage = APQRCodeImage.generateQRCodeCGImage(from: session.qrPayload)
        #expect(qrImage != nil)

        vm.rejectPairingSession()
        #expect(vm.activePairingSession == nil)
        #expect(preview.rejectedSessionIds.contains(session.id))
        #expect(vm.pairingRejectionNotice != nil)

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

        let sig = try pair.signing.signRawP256(message: Data("test-payload".utf8))
        #expect(sig.count == 64)
        #expect(SecureEnclaveAdapter.isLowSSignature(sig))
        #expect(throws: APSecureEnclaveError.self) {
            _ = try pair.signing.keyAgreement(peerPublicKeyX963: agrPub)
        }

        let peer = try SecureEnclaveAdapter(purpose: .agreement, storagePolicy: .allowSoftwareFallback)
        let shared = try pair.agreement.keyAgreement(peerPublicKeyX963: try peer.publicKeyX963())
        #expect(shared.count == 32)
        #expect(throws: APSecureEnclaveError.self) {
            _ = try pair.agreement.signRawP256(message: Data("forbidden".utf8))
        }

        let deviceId = try pair.canonicalDeviceIdSha256()
        #expect(deviceId.count == 64)

        try SecureEnclaveKeyPair.deleteKeyPair(baseTag: baseTag)
        try SecureEnclaveAdapter.deleteKey(applicationTag: "\(baseTag).signing")
    }

    @Test("APTotpBridge: .aptotp export/import, multi-QR, generatePassphrase, exportEntryUri & non-blocking async biometric unlock")
    func liveTotpBridgeMultiQrPassphraseAndBiometrics() async throws {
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
            kdfIterations: 600_000,
            biometricAuthorizer: MockBiometrics(allow: true)
        )
        try vaultA.createPin("246810")
        let enrolled = vaultA.enrollBiometricUnlock(pin: "246810", allowMemoryFallbackForTests: true)
        #expect(enrolled)

        let entryId = try vaultA.addUri("otpauth://totp/APChat:alice@relay.example.test?secret=JBSWY3DPEHPK3PXP&issuer=APChat")
        #expect(entryId.count == 32)

        let passphrase = try vaultA.generatePassphrase()
        #expect(passphrase.count == 29)
        #expect(passphrase.split(separator: "-").count == 6)

        let exportedUri = try vaultA.exportEntryUri(id: entryId)
        #expect(exportedUri.hasPrefix("otpauth://totp/"))
        #expect(exportedUri.contains("secret=JBSWY3DPEHPK3PXP"))

        let aptotpData = try vaultA.exportAptotp(passphrase: passphrase)
        #expect(!aptotpData.isEmpty)

        let vaultB = try LiveTotpEnclaveAdapter(
            vaultPath: tempDir.appendingPathComponent("vaultB.totp").path,
            kdfIterations: 600_000
        )
        try vaultB.createPin("135790")
        let aptotpSummary = try vaultB.importAptotp(data: aptotpData, passphrase: passphrase)
        #expect(aptotpSummary.added == 1)
        #expect(aptotpSummary.skippedDuplicates == 0)

        let multiQr = try vaultA.exportMultiQr(pin6: "654321")
        #expect(multiQr.qrKeyHex.count == 64)
        #expect(!multiQr.frames.isEmpty)

        let vaultC = try LiveTotpEnclaveAdapter(
            vaultPath: tempDir.appendingPathComponent("vaultC.totp").path,
            kdfIterations: 600_000
        )
        try vaultC.createPin("112233")
        let qrSummary = try vaultC.importMultiQr(frames: multiQr.frames, qrKeyHex: multiQr.qrKeyHex, pin6: "654321")
        #expect(qrSummary.added == 1)
        #expect(qrSummary.skippedDuplicates == 0)

        let assembler = try LiveTotpMultiQrAssembler()
        var lastProgress = APTotpMultiQrProgress(received: 0, total: 0, complete: false)
        for frame in multiQr.frames {
            lastProgress = try assembler.feed(frame: frame)
        }
        #expect(lastProgress.complete)
        let dupSummary = try assembler.finalizeImport(into: vaultC, qrKeyHex: multiQr.qrKeyHex, pin6: "654321")
        #expect(dupSummary.added == 0)
        #expect(dupSummary.skippedDuplicates == 1)

        // Lock & non-blocking async biometric unlock (zero DispatchSemaphore)
        vaultA.lock()
        #expect(!vaultA.isUnlocked)
        try await vaultA.unlockWithBiometricsAsync()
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

        migration.enteredDeviceBFirstTotpCode = (expectedCode == "000000") ? "999999" : "000000"
        #expect(!migration.verifyFirstTotpCodeMatch())
        #expect(!migration.canExecuteWipe)
        #expect(!migration.executeSafeWipe(using: appVM))
        #expect(previewCore.wipeCount == 0)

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
