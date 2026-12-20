import APSSHCoreBridge
import APSSHDesignSystem
import APSSHLayouts
import CAPSSH
import CryptoKit
import Foundation
import SwiftUI
import Testing

@Suite("Live CAPSSH C-ABI, Secure Enclave P-256 & LiveAPSSHAdapter Tests")
struct LiveCAPSSHBridgeTests {

    @Test("Live CAPSSH C ABI symbols: ap_api_version and apssh_access_available")
    func liveCABIVersionAndSSHAccessAvailable() {
        let cVersion = ap_api_version()
        #expect(cVersion >= UInt32(AP_API_VERSION))
        #expect(LiveAPSSHAdapter.apiVersion == cVersion)
        #expect(APSSHCABIHelpers.apiVersion == cVersion)

        // Overeni, ze libapssh.dylib je prelozena s podporou vzdaleneho SSH pristupu
        #expect(apssh_access_available() == 1)
        #expect(LiveAPSSHAdapter.isSSHRemoteAccessAvailable == true)
        #expect(APSSHCABIHelpers.isRemoteAccessAvailable == true)
    }

    @Test("APSSHSecureEnclaveKeys (.allowSoftwareFallback): separate P-256 keys, Low-S DER conversion via ap_p256_der_to_raw64, ECDH and ap_device_keys_from_callbacks")
    func secureEnclaveKeysCallbacksAndLowSVerification() throws {
        let tagA = "com.ithaca.apssh.test.\(UUID().uuidString)"
        let tagB = "com.ithaca.apssh.test.\(UUID().uuidString)"
        defer {
            try? APSSHSecureEnclaveKeys.deleteKeyPair(baseTag: tagA)
            try? APSSHSecureEnclaveKeys.deleteKeyPair(baseTag: tagB)
        }

        let alice = try APSSHSecureEnclaveKeys.loadOrCreate(baseTag: tagA, storagePolicy: .allowSoftwareFallback)
        let bob = try APSSHSecureEnclaveKeys.loadOrCreate(baseTag: tagB, storagePolicy: .allowSoftwareFallback)

        // Oddelene klice pro podpis (.signing) a dohodu (.agreement)
        let aliceSignPub = try alice.signingPublicKeyX963()
        let aliceAgreePub = try alice.agreementPublicKeyX963()
        #expect(aliceSignPub.count == 65)
        #expect(aliceAgreePub.count == 65)
        #expect(aliceSignPub != aliceAgreePub)

        // Striktni oddeleni ucelu klicu
        #expect(throws: APSSHSecureEnclaveError.self) {
            _ = try alice.signingKey.agreeSharedSecret32(peerPublicKeyX963: try bob.agreementPublicKeyX963())
        }
        #expect(throws: APSSHSecureEnclaveError.self) {
            _ = try alice.agreementKey.signCanonicalRaw64(message: Data("test".utf8))
        }

        // Overeni 16 podpisu pres ap_p256_der_to_raw64: vzdy 64B kanonicke Low-S a platne v CryptoKit
        let cryptoKitVerifyKey = try P256.Signing.PublicKey(x963Representation: aliceSignPub)
        for idx in 0..<16 {
            let payload = Data("apssh-low-s-message-\(idx)".utf8)
            let raw64 = try alice.sign(message: payload)
            #expect(raw64.count == 64)
            #expect(APSSHSecureEnclaveKeys.isLowSSignature(raw64) == true)
            let ckSig = try P256.Signing.ECDSASignature(rawRepresentation: raw64)
            #expect(cryptoKitVerifyKey.isValidSignature(ckSig, for: payload) == true)
        }

        // Explicitni test High-S -> Low-S normalizace primo v C ABI ap_p256_der_to_raw64
        let sampleSig = try alice.sign(message: Data("high-s-normalization-check".utf8))
        let rPart = [UInt8](sampleSig[0..<32])
        let sLow = [UInt8](sampleSig[32..<64])
        let sHigh = Self.subtractBigEndian32(APSSHSecureEnclaveKeys.p256CurveOrder, minus: sLow)
        let highSDer = Self.encodeASN1DERSignature(r: rPart, s: sHigh)

        let normalizedRaw64 = try APSSHSecureEnclaveKeys.derToRaw64LowS(highSDer)
        #expect(normalizedRaw64 == sampleSig)
        #expect(APSSHSecureEnclaveKeys.isLowSSignature(normalizedRaw64) == true)

        // Vadny ASN.1 DER musi ap_p256_der_to_raw64 odmitnout
        #expect(throws: APSSHSecureEnclaveError.self) {
            _ = try APSSHSecureEnclaveKeys.derToRaw64LowS(Data([0x30, 0x04, 0x02, 0x00, 0x02, 0x00]))
        }

        // Obousmerna ECDH shoda (32 B)
        let sharedAB = try alice.agree(peerPublicKeyX963: try bob.agreementPublicKeyX963())
        let sharedBA = try bob.agree(peerPublicKeyX963: aliceAgreePub)
        #expect(sharedAB.count == 32)
        #expect(sharedAB == sharedBA)
        #expect(sharedAB.contains(where: { $0 != 0 }))

        // Napojeni do C ABI ap_device_keys_from_callbacks a ap_device_keys_describe
        let cKeys = try alice.makeCDeviceKeys()
        defer { cKeys.close() }
        let desc = try cKeys.describeJSON()
        let cDeviceId = try cKeys.deviceIdHex()
        let swiftDeviceId = try alice.canonicalDeviceIdHex()
        #expect(cDeviceId == swiftDeviceId)
        #expect((desc["signing_key"] as? String) == APSSHCABIHelpers.encodeHex(aliceSignPub))
        #expect((desc["key_agreement_key"] as? String) == APSSHCABIHelpers.encodeHex(aliceAgreePub))
        if let kaSigHex = desc["key_agreement_signature"] as? String,
           let kaSigData = APSSHCABIHelpers.decodeHex(kaSigHex, expectedByteCount: 64) {
            #expect(APSSHSecureEnclaveKeys.isLowSSignature(kaSigData) == true)
        } else {
            Issue.record("Missing key_agreement_signature in ap_device_keys_describe")
        }
    }

    @Test("LiveAPSSHAdapter over temporary profile: open, 6-state gateway, profile lock, relay pins, password zeroing (memset_s) & sticky MITM")
    @MainActor
    func liveAdapterLifecycleMitmAndPasswordZeroing() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apssh-live-test-\(UUID().uuidString)", isDirectory: true)
        let baseTag = "com.ithaca.apssh.test.live.\(UUID().uuidString)"
        defer {
            try? FileManager.default.removeItem(at: tempDir)
            try? APSSHSecureEnclaveKeys.deleteKeyPair(baseTag: baseTag)
        }

        let adapter = try LiveAPSSHAdapter(
            config: LiveAPSSHConfig(
                profileDirectory: tempDir.path,
                realm: "apssh",
                role: "client",
                deviceName: "Apple-Test-Client",
                keyStoragePolicy: .allowSoftwareFallback,
                keychainBaseTag: baseTag,
                requireServiceKeyPin: true,
                logToProfile: false
            )
        )
        defer { adapter.close() }

        // 1. Overeni C++ stavu profilu (realm, role client, device_class, unconfigured brana, shodne device_id)
        let rawStatus = try adapter.rawStatusJSON()
        let settings = (rawStatus["settings"] as? [String: Any]) ?? [:]
        #expect((settings["realm"] as? String) == "apssh")
        #expect((settings["role"] as? String) == "client")
        #expect((settings["device_class"] as? String) == LiveAPSSHConfig.defaultDeviceClass)
        #expect((rawStatus["gateway_state"] as? String) == "unconfigured")

        let gwInitial = await adapter.fetchGatewayState()
        #expect(gwInitial.gatewayStatus == .unconfigured)
        #expect(gwInitial.isConnected == false)
        #expect(gwInitial.deviceIdHex == (try adapter.enclaveKeys.canonicalDeviceIdHex()))

        // 2. Zamek profilu (druhy LiveAPSSHAdapter nad stejnou slozkou musi fail-closed selhat s AP_BUSY)
        do {
            let duplicate = try LiveAPSSHAdapter(
                config: LiveAPSSHConfig(
                    profileDirectory: tempDir.path,
                    realm: "apssh",
                    role: "client",
                    keyStoragePolicy: .allowSoftwareFallback,
                    keychainBaseTag: baseTag + ".dup",
                    logToProfile: false
                )
            )
            duplicate.close()
            Issue.record("Expected AP_BUSY when opening an already locked profile")
        } catch let err as LiveAPSSHCoreError {
            #expect(err.code == AP_BUSY)
        }

        // 3. Produkcni ViewModel nad zivym adapterem NEMA zadna falesna demo zarizeni!
        let vm = APSSHAppViewModel(core: adapter)
        await vm.loadInitialState()
        #expect(vm.devices.isEmpty == true)
        #expect(vm.lastExecResult == nil)
        #expect(vm.authorizedDevices.count == 1)
        #expect(vm.authorizedDevices.first?.isCurrent == true)

        // 4. Primarni a sekundarni X25519 relay piny (odmitnuti shodneho klice, prijeti nezavisleho klice)
        let primaryKey = Data((1...32).map { UInt8($0) })
        let secondaryKey = Data((33...64).map { UInt8($0) })

        let afterPrimary = try await adapter.setPrimaryRelayPin(
            relayAddress: "relay.example.test:443",
            serviceKeyPin: primaryKey
        )
        #expect(afterPrimary.address == "relay.example.test:443")

        do {
            _ = try await adapter.setSecondaryRelay(
                relayAddress: "relay-backup.example.test:443",
                serviceKeyPin: primaryKey
            )
            Issue.record("Expected C++ core to reject identical X25519 service_key for secondary relay")
        } catch let err as LiveAPSSHCoreError {
            #expect(err.code == AP_VERIFICATION_FAILED)
        }

        let afterSecondary = try await adapter.setSecondaryRelay(
            relayAddress: "relay-backup.example.test:443",
            serviceKeyPin: secondaryKey
        )
        #expect(afterSecondary.secondaryRelayAddress == "relay-backup.example.test:443")

        // 5. Okamzite nulovani bajtu hesla pres memset_s pri apssh_device_exec!
        let dummyPeerHex = String(repeating: "ab", count: 32)
        var passwordBytes: [UInt8]? = Array("TajneHesloOperacnihoSystemu42!".utf8)
        #expect(passwordBytes?.contains(where: { $0 != 0 }) == true)

        let execRes = await adapter.execRemoteCommand(
            "uname -a",
            on: dummyPeerHex,
            passwordBytes: &passwordBytes,
            timeoutMs: 2_000,
            connectTimeoutMs: 2_000
        )
        // Hned po navratu z execRemoteCommand MUSI byt buffer hesla vynulovany na same nuly!
        #expect(passwordBytes != nil)
        #expect(passwordBytes?.allSatisfy({ $0 == 0 }) == true)
        #expect(execRes.exitCode == -1)

        // 6. Sticky pin_mismatch_mitm a nezaviratelny MITM banner
        adapter.latchPinMismatchMitm(
            relayAddress: "relay.example.test:443",
            detail: "X25519 service_key mismatch"
        )
        let mitmGw = await adapter.fetchGatewayState()
        #expect(mitmGw.gatewayStatus == .pinMismatchMitm)
        #expect(mitmGw.gatewayStatus.isStickyMitm == true)
        #expect(mitmGw.isConnected == false)

        await vm.loadInitialState()
        #expect(vm.gwState.gatewayStatus == .pinMismatchMitm)
        #expect(vm.diagnosticState?.canDismissOrIgnore == false)
        #expect(vm.dismissDiagnosticBanner() == false)

        // Explicitni prenastaveni primarniho X25519 pinu uvolni sticky MITM
        _ = try await adapter.setPrimaryRelayPin(
            relayAddress: "relay.example.test:443",
            serviceKeyPin: primaryKey
        )
        vm.clearStickyMitmDiagnosticForPinReset()
        let recoveredGw = await adapter.fetchGatewayState()
        #expect(recoveredGw.gatewayStatus != .pinMismatchMitm)
    }

    @Test("LiveAPSSHAdapter R1/R2/Approver, direct policy persistence, revoke & endRemoteAccess C ABI validation")
    @MainActor
    func liveAdapterEnrollmentApproverAndEndAccess() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apssh-live-r1r2-\(UUID().uuidString)", isDirectory: true)
        let baseTag = "com.ithaca.apssh.test.r1r2.\(UUID().uuidString)"
        defer {
            try? FileManager.default.removeItem(at: tempDir)
            try? APSSHSecureEnclaveKeys.deleteKeyPair(baseTag: baseTag)
        }

        let adapter = try LiveAPSSHAdapter(
            config: LiveAPSSHConfig(
                profileDirectory: tempDir.path,
                realm: "apssh",
                role: "client",
                keyStoragePolicy: .allowSoftwareFallback,
                keychainBaseTag: baseTag,
                logToProfile: false
            )
        )
        defer { adapter.close() }

        // Nastaveni politiky Direct P2P se propise primo do C++ profilu (settings["direct"] = "off" / "auto")
        _ = await adapter.setDirectPolicy(DirectP2PPolicy(allowDirectP2P: false))
        let statusAfterOff = try adapter.rawStatusJSON()
        let settingsOff = (statusAfterOff["settings"] as? [String: Any]) ?? [:]
        #expect((settingsOff["direct"] as? String) == "off")

        _ = await adapter.setDirectPolicy(DirectP2PPolicy(allowDirectP2P: true))
        let statusAfterAuto = try adapter.rawStatusJSON()
        let settingsAuto = (statusAfterAuto["settings"] as? [String: Any]) ?? [:]
        #expect((settingsAuto["direct"] as? String) == "auto")

        // Prazdny seznam cekajicich R2 zadosti na novem offline profilu
        let pending = await adapter.fetchPendingRequests()
        #expect(pending.isEmpty)

        // Validace R2 schvalovatele: neplatne pairing_id (< 16 B) vraci AP_INVALID_ARGUMENT, 16B pairing_id bez spojeni selze v C++ fasade
        do {
            _ = try await adapter.approveDeviceAdd(pairingIdHex: "abcd")
            Issue.record("Expected AP_INVALID_ARGUMENT for short pairing_id")
        } catch let err as LiveAPSSHCoreError {
            #expect(err.code == AP_INVALID_ARGUMENT)
        }

        let validPairingIdHex = String(repeating: "1a", count: 16)
        let full64PairingCode = String(repeating: "c3", count: 32)
        let sampleReq = PendingDeviceAddRequest(
            pairingIdHex: validPairingIdHex,
            deviceName: "iPhone-Klient",
            deviceClass: "phone",
            newDeviceIdHex: String(repeating: "9f", count: 32),
            clientAddress: "198.51.100.12",
            expiresAt: 1_900_000_000,
            pairingCodeHex: full64PairingCode,
            pairingCodeDisplay: "c3c3-c3c3-c3c3-c3c3"
        )
        #expect(sampleReq.pairingCodeHex.count == 64)
        #expect(!sampleReq.pairingCodeDisplay.isEmpty)

        do {
            _ = try await adapter.rejectDeviceAdd(pairingIdHex: validPairingIdHex)
            Issue.record("Expected C++ core error when rejecting unknown pairing_id offline")
        } catch let err as LiveAPSSHCoreError {
            #expect(err.code != AP_OK)
        }

        // Validace R1/R2 volani bez otevreneho spojeni (musi selhat v C++ jadru s AP_IO / AP_INVALID_ARGUMENT, ne spadnout)
        do {
            _ = try await adapter.registerAccount(email: "ops@example.test")
            Issue.record("Expected offline registerAccount to throw LiveAPSSHCoreError")
        } catch let err as LiveAPSSHCoreError {
            #expect(err.code != AP_OK)
        }

        do {
            _ = try await adapter.requestDeviceAdd(email: "ops@example.test")
            Issue.record("Expected offline requestDeviceAdd to throw LiveAPSSHCoreError")
        } catch let err as LiveAPSSHCoreError {
            #expect(err.code != AP_OK)
        }

        // Validace apssh_device_end_access (neplatne vs. 32B device_id)
        do {
            try await adapter.endRemoteAccess(on: "deadbeef")
            Issue.record("Expected AP_INVALID_ARGUMENT for short device_id in endRemoteAccess")
        } catch let err as LiveAPSSHCoreError {
            #expect(err.code == AP_INVALID_ARGUMENT)
        }

        let peer32Hex = String(repeating: "4e", count: 32)
        do {
            try await adapter.endRemoteAccess(on: peer32Hex, timeoutMs: 1_000)
        } catch let err as LiveAPSSHCoreError {
            // Na offline neotevrenem zarizeni vraci C++ fasada chybovy kod spojeni ( != AP_OK ), bez padu
            #expect(err.code != AP_OK)
        }
    }

    @Test("iOS privacy overlay rule and light theme ceiling <= #EEEEEE across all tokens")
    func privacyOverlayAndLightCeilingInvariants() {
        // iOS privacy overlay aktivni kdykoliv scenePhase != .active
        #expect(APSSHPrivacyOverlayView.shouldShowPrivacyOverlay(for: .active, isIOS: true) == false)
        #expect(APSSHPrivacyOverlayView.shouldShowPrivacyOverlay(for: .inactive, isIOS: true) == true)
        #expect(APSSHPrivacyOverlayView.shouldShowPrivacyOverlay(for: .background, isIOS: true) == true)
        #expect(APSSHPrivacyOverlayView.shouldShowPrivacyOverlay(for: .background, isIOS: false) == false)

        // Vsechny 4 svetle palety maji jas kazdeho RGB kanalu <= 0xEE (#EEEEEE) a nula #FFFFFF
        for palette in APSSHColorPalette.allCases {
            let lightTheme = APSSHTheme(palette: palette, isDark: false)
            for hex in lightTheme.hexPalette.allHexValues {
                #expect(hex != 0xFFFFFF)
                let r = (hex >> 16) & 0xFF
                let g = (hex >> 8) & 0xFF
                let b = hex & 0xFF
                #expect(r <= 0xEE && g <= 0xEE && b <= 0xEE)
            }
        }
    }

    // MARK: - Pomocne funkce pro konstrukci testovaciho High-S DER podpisu (n - s)

    private static func subtractBigEndian32(_ a: [UInt8], minus b: [UInt8]) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: 32)
        var borrow: Int = 0
        for idx in stride(from: 31, through: 0, by: -1) {
            let diff = Int(a[idx]) - Int(b[idx]) - borrow
            if diff < 0 {
                result[idx] = UInt8(diff + 256)
                borrow = 1
            } else {
                result[idx] = UInt8(diff)
                borrow = 0
            }
        }
        return result
    }

    private static func encodeASN1DERInteger(_ raw32: [UInt8]) -> [UInt8] {
        var trimmed = Array(raw32.drop(while: { $0 == 0 }))
        if trimmed.isEmpty {
            trimmed = [0]
        }
        if (trimmed[0] & 0x80) != 0 {
            trimmed.insert(0x00, at: 0)
        }
        return [0x02, UInt8(trimmed.count)] + trimmed
    }

    private static func encodeASN1DERSignature(r: [UInt8], s: [UInt8]) -> Data {
        let rDer = encodeASN1DERInteger(r)
        let sDer = encodeASN1DERInteger(s)
        let body = rDer + sDer
        return Data([0x30, UInt8(body.count)] + body)
    }
}
