import CAPSSH
import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Bezpecne nulovani citlivych bajtu v pameti (memset_s)

/// Okamzite vynuluje obsah pole bajtu pres `Darwin.memset_s` (optimalizator volani neodstrani).
public func apsshSecureZeroBytes(_ bytes: inout [UInt8]) {
    guard !bytes.isEmpty else { return }
    let count = bytes.count
    bytes.withUnsafeMutableBytes { rawBuffer in
        if let base = rawBuffer.baseAddress {
            _ = Darwin.memset_s(base, count, 0, count)
        }
    }
}

/// Okamzite vynuluje obsah `Data` bufferu pres `Darwin.memset_s`.
public func apsshSecureZeroData(_ data: inout Data) {
    let count = data.count
    guard count > 0 else { return }
    data.withUnsafeMutableBytes { rawBuffer in
        if let base = rawBuffer.baseAddress {
            _ = Darwin.memset_s(base, count, 0, count)
        }
    }
}

// MARK: - Politika uloziste klicu a chyby Secure Enclave

public enum APSSHKeyStoragePolicy: Sendable, Equatable {
    /// Produkcni fail-closed politika: vyzaduje hardwarovy klic v Apple Secure Enclave.
    case requireSecureEnclave
    /// Explicitni softwarovy fallback pro nepodepsane CLI `swift test` prostredi bez SE entitlements.
    case allowSoftwareFallback
}

public enum APSSHKeyPurpose: String, Sendable, Equatable {
    /// Klic urceny vyhradne pro ECDSA-P256-SHA256 podpisy.
    case signing
    /// Klic urceny vyhradne pro ECDH-P256 dohodu sdileneho tajemstvi.
    case agreement
}

public enum APSSHSecureEnclaveError: Error, Sendable, Equatable, CustomStringConvertible {
    case keyGenerationFailed(String)
    case keyDeletionFailed(String)
    case keyPurposeMismatch(String)
    case publicKeyExportFailed(String)
    case signingFailed(String)
    case derConversionFailed(code: Int32, detail: String)
    case keyAgreementFailed(String)
    case invalidPeerPublicKey(String)
    case cBridgeFailed(code: Int32, detail: String)

    public var description: String {
        switch self {
        case .keyGenerationFailed(let detail):
            return "Key generation failed: \(detail)"
        case .keyDeletionFailed(let detail):
            return "Key deletion failed: \(detail)"
        case .keyPurposeMismatch(let detail):
            return "Key purpose mismatch: \(detail)"
        case .publicKeyExportFailed(let detail):
            return "Public key export failed: \(detail)"
        case .signingFailed(let detail):
            return "ECDSA P-256 signing failed: \(detail)"
        case .derConversionFailed(let code, let detail):
            return "ASN.1 DER to raw64 Low-S conversion failed (\(code)): \(detail)"
        case .keyAgreementFailed(let detail):
            return "ECDH P-256 key agreement failed: \(detail)"
        case .invalidPeerPublicKey(let detail):
            return "Invalid peer P-256 public key: \(detail)"
        case .cBridgeFailed(let code, let detail):
            return "C ABI device keys bridge failed (\(code)): \(detail)"
        }
    }
}

// MARK: - Jednotlivy EC P-256 klic nad Apple Security.framework

public final class APSSHSecureEnclaveSingleKey: @unchecked Sendable {
    private let privateKey: SecKey
    public let purpose: APSSHKeyPurpose
    public let isHardwareBacked: Bool
    public let applicationTag: String?

    private init(
        privateKey: SecKey,
        purpose: APSSHKeyPurpose,
        isHardwareBacked: Bool,
        applicationTag: String?
    ) {
        self.privateKey = privateKey
        self.purpose = purpose
        self.isHardwareBacked = isHardwareBacked
        self.applicationTag = applicationTag
    }

    /// Nacte existujici perzistentni Secure Enclave P-256 klic dle `applicationTag`, nebo vytvori novy.
    public static func loadOrCreate(
        applicationTag: String,
        purpose: APSSHKeyPurpose,
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) throws -> APSSHSecureEnclaveSingleKey {
        guard !applicationTag.isEmpty, let tagData = applicationTag.data(using: .utf8) else {
            throw APSSHSecureEnclaveError.keyGenerationFailed("applicationTag must be non-empty UTF-8")
        }

        let lookupQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: tagData,
            kSecReturnRef as String: true
        ]

        var existingItem: CFTypeRef?
        let lookupStatus = SecItemCopyMatching(lookupQuery as CFDictionary, &existingItem)
        if lookupStatus == errSecSuccess,
           let existingRef = existingItem,
           CFGetTypeID(existingRef) == SecKeyGetTypeID() {
            let existingKey = unsafeDowncast(existingRef, to: SecKey.self)
            return APSSHSecureEnclaveSingleKey(
                privateKey: existingKey,
                purpose: purpose,
                isHardwareBacked: true,
                applicationTag: applicationTag
            )
        }

        if lookupStatus != errSecItemNotFound && storagePolicy == .requireSecureEnclave {
            throw APSSHSecureEnclaveError.keyGenerationFailed(
                "SecItemCopyMatching failed for tag '\(applicationTag)' (OSStatus \(lookupStatus)); refusing duplicate key creation"
            )
        }

        switch tryGenerateSecureEnclaveKey(applicationTag: applicationTag) {
        case .success(let hardwareKey):
            return APSSHSecureEnclaveSingleKey(
                privateKey: hardwareKey,
                purpose: purpose,
                isHardwareBacked: true,
                applicationTag: applicationTag
            )
        case .failure(let enclaveError):
            if storagePolicy == .requireSecureEnclave {
                throw enclaveError
            }
        }

        // Explicitni softwarovy fallback (pouze pri .allowSoftwareFallback v nepodepsanem CLI testu).
        let fallbackAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false
            ]
        ]
        var cfError: Unmanaged<CFError>?
        guard let softwareKey = SecKeyCreateRandomKey(fallbackAttributes as CFDictionary, &cfError) else {
            let message = consumeCFError(cfError, fallback: "SecKeyCreateRandomKey software fallback failed")
            throw APSSHSecureEnclaveError.keyGenerationFailed(message)
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }

        return APSSHSecureEnclaveSingleKey(
            privateKey: softwareKey,
            purpose: purpose,
            isHardwareBacked: false,
            applicationTag: applicationTag
        )
    }

    /// Smaze P-256 klic dle `applicationTag` (idempotentni pri `errSecItemNotFound`).
    public static func deleteKey(applicationTag: String) throws {
        guard !applicationTag.isEmpty, let tagData = applicationTag.data(using: .utf8) else {
            throw APSSHSecureEnclaveError.keyDeletionFailed("applicationTag must be non-empty UTF-8")
        }

        let enclaveQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: tagData
        ]
        let enclaveStatus = SecItemDelete(enclaveQuery as CFDictionary)
        if enclaveStatus != errSecSuccess && enclaveStatus != errSecItemNotFound {
            let genericQuery: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrApplicationTag as String: tagData
            ]
            let genericStatus = SecItemDelete(genericQuery as CFDictionary)
            if genericStatus != errSecSuccess && genericStatus != errSecItemNotFound {
                throw APSSHSecureEnclaveError.keyDeletionFailed(
                    "SecItemDelete failed for tag '\(applicationTag)' (SE: \(enclaveStatus), Keychain: \(genericStatus))"
                )
            }
        }
    }

    /// Exportuje 65B nekomprimovany SEC1 / X9.63 verejny klic (`0x04 || X || Y`).
    public func publicKeyX963() throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw APSSHSecureEnclaveError.publicKeyExportFailed("SecKeyCopyPublicKey returned nil")
        }
        var cfError: Unmanaged<CFError>?
        guard let rawData = SecKeyCopyExternalRepresentation(publicKey, &cfError) as Data? else {
            let message = Self.consumeCFError(cfError, fallback: "SecKeyCopyExternalRepresentation failed")
            throw APSSHSecureEnclaveError.publicKeyExportFailed(message)
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }
        guard rawData.count == 65, rawData.first == 0x04 else {
            throw APSSHSecureEnclaveError.publicKeyExportFailed("Expected 65-byte SEC1 public key, got \(rawData.count) bytes")
        }
        return rawData
    }

    /// Podepise zpravu ECDSA-P256-SHA256 a prevede ASN.1 DER podpis na kanonicky 64B Low-S podpis pres `ap_p256_der_to_raw64`.
    public func signCanonicalRaw64(message: Data) throws -> Data {
        guard purpose == .signing else {
            throw APSSHSecureEnclaveError.keyPurposeMismatch("Only signing key can create ECDSA signatures")
        }
        var cfError: Unmanaged<CFError>?
        guard var derSignature = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            message as CFData,
            &cfError
        ) as Data? else {
            let detail = Self.consumeCFError(cfError, fallback: "SecKeyCreateSignature failed")
            throw APSSHSecureEnclaveError.signingFailed(detail)
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }
        defer { apsshSecureZeroData(&derSignature) }
        return try APSSHSecureEnclaveKeys.derToRaw64LowS(derSignature)
    }

    /// Provede ECDH-P256 vymenu klicu pres `SecKeyCopyKeyExchangeResult(..., .ecdhKeyExchangeStandard, ...)` (32 B).
    public func agreeSharedSecret32(peerPublicKeyX963: Data) throws -> Data {
        guard purpose == .agreement else {
            throw APSSHSecureEnclaveError.keyPurposeMismatch("Only agreement key can perform ECDH key agreement")
        }
        guard peerPublicKeyX963.count == 65, peerPublicKeyX963.first == 0x04 else {
            throw APSSHSecureEnclaveError.invalidPeerPublicKey("Expected 65-byte uncompressed SEC1 key starting with 0x04")
        }

        let peerAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256
        ]
        var importError: Unmanaged<CFError>?
        guard let peerKey = SecKeyCreateWithData(
            peerPublicKeyX963 as CFData,
            peerAttributes as CFDictionary,
            &importError
        ) else {
            let detail = Self.consumeCFError(importError, fallback: "SecKeyCreateWithData failed")
            throw APSSHSecureEnclaveError.invalidPeerPublicKey(detail)
        }
        if let importError {
            _ = importError.takeRetainedValue()
        }

        var exchangeError: Unmanaged<CFError>?
        guard let sharedSecret = SecKeyCopyKeyExchangeResult(
            privateKey,
            .ecdhKeyExchangeStandard,
            peerKey,
            [:] as CFDictionary,
            &exchangeError
        ) as Data? else {
            let detail = Self.consumeCFError(exchangeError, fallback: "SecKeyCopyKeyExchangeResult failed")
            throw APSSHSecureEnclaveError.keyAgreementFailed(detail)
        }
        if let exchangeError {
            _ = exchangeError.takeRetainedValue()
        }
        guard sharedSecret.count == 32, sharedSecret.contains(where: { $0 != 0 }) else {
            throw APSSHSecureEnclaveError.keyAgreementFailed("Invalid ECDH output length or all-zero shared secret")
        }
        return sharedSecret
    }

    private static func tryGenerateSecureEnclaveKey(
        applicationTag: String
    ) -> Result<SecKey, APSSHSecureEnclaveError> {
        guard let tagData = applicationTag.data(using: .utf8) else {
            return .failure(.keyGenerationFailed("Invalid UTF-8 applicationTag"))
        }
        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            .privateKeyUsage,
            &accessError
        ) else {
            let detail = consumeCFError(accessError, fallback: "SecAccessControlCreateWithFlags failed")
            return .failure(.keyGenerationFailed(detail))
        }
        if let accessError {
            _ = accessError.takeRetainedValue()
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessControl as String: accessControl
            ]
        ]

        var cfError: Unmanaged<CFError>?
        guard let generatedKey = SecKeyCreateRandomKey(attributes as CFDictionary, &cfError) else {
            let detail = consumeCFError(cfError, fallback: "Secure Enclave SecKeyCreateRandomKey failed")
            return .failure(.keyGenerationFailed(detail))
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }
        return .success(generatedKey)
    }

    private static func consumeCFError(_ cfError: Unmanaged<CFError>?, fallback: String) -> String {
        guard let cfError else { return fallback }
        let err = cfError.takeRetainedValue()
        return (err as Error).localizedDescription
    }
}

// MARK: - RAII obalka nad C ABI handle `ap_device_keys*`

public final class APSSHCDeviceKeys: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?

    internal init(handle: OpaquePointer) {
        self.handle = handle
    }

    deinit {
        close()
    }

    public func close() {
        lock.lock()
        let current = handle
        handle = nil
        lock.unlock()
        if let current {
            ap_device_keys_free(current)
        }
    }

    internal var rawHandle: OpaquePointer? {
        lock.lock()
        defer { lock.unlock() }
        return handle
    }

    /// Vrati JSON popis klicu (`signing_key`, `key_agreement_key`, `key_agreement_signature`, `device_id`).
    public func describeJSON() throws -> [String: Any] {
        lock.lock()
        guard let current = handle else {
            lock.unlock()
            throw APSSHSecureEnclaveError.cBridgeFailed(code: AP_INVALID_ARGUMENT, detail: "ap_device_keys handle is closed")
        }
        var outBuffer = ap_buffer(data: nil, size: 0)
        defer { ap_buffer_free(&outBuffer) }
        let rc = ap_device_keys_describe(current, &outBuffer)
        lock.unlock()

        guard rc == AP_OK, let ptr = outBuffer.data else {
            throw APSSHSecureEnclaveError.cBridgeFailed(code: rc, detail: APSSHCABIHelpers.lastErrorMessage())
        }
        let jsonData = Data(bytes: ptr, count: outBuffer.size)
        guard let parsed = try JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            throw APSSHSecureEnclaveError.cBridgeFailed(code: AP_FORMAT, detail: "Invalid JSON from ap_device_keys_describe")
        }
        return parsed
    }

    public func deviceIdHex() throws -> String {
        let info = try describeJSON()
        guard let deviceId = info["device_id"] as? String, deviceId.count == 64 else {
            throw APSSHSecureEnclaveError.cBridgeFailed(code: AP_FORMAT, detail: "Missing 64-hex device_id in ap_device_keys_describe")
        }
        return deviceId
    }

    public func deleteHardwareKeys() throws {
        lock.lock()
        guard let current = handle else {
            lock.unlock()
            throw APSSHSecureEnclaveError.cBridgeFailed(code: AP_INVALID_ARGUMENT, detail: "ap_device_keys handle is closed")
        }
        let rc = ap_device_keys_delete_hardware(current)
        lock.unlock()
        guard rc == AP_OK else {
            throw APSSHSecureEnclaveError.cBridgeFailed(code: rc, detail: APSSHCABIHelpers.lastErrorMessage())
        }
    }
}

// MARK: - Dvojice oddelenych P-256 klicu (.signing + .agreement) a C ABI vtable `ap_device_keys_callbacks`

public final class APSSHSecureEnclaveKeys: @unchecked Sendable {
    /// Nist P-256 rad krivky `n` (32 B big-endian) a polovina radu `n / 2` pro kontrolu Low-S v testech.
    public static let p256CurveOrder: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ]

    public static let p256HalfCurveOrder: [UInt8] = [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
        0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8
    ]

    public let baseTag: String
    public let signingKey: APSSHSecureEnclaveSingleKey
    public let agreementKey: APSSHSecureEnclaveSingleKey

    public var isHardwareBacked: Bool {
        signingKey.isHardwareBacked && agreementKey.isHardwareBacked
    }

    public init(
        baseTag: String,
        signingKey: APSSHSecureEnclaveSingleKey,
        agreementKey: APSSHSecureEnclaveSingleKey
    ) {
        self.baseTag = baseTag
        self.signingKey = signingKey
        self.agreementKey = agreementKey
    }

    public static func defaultBaseTag(forRealm realm: String = "apssh") -> String {
        "com.ithaca.apssh.realm.\(realm).device.p256"
    }

    public static func signingTag(for baseTag: String) -> String {
        "\(baseTag).signing"
    }

    public static func agreementTag(for baseTag: String) -> String {
        "\(baseTag).agreement"
    }

    /// Nacte nebo vygeneruje dva oddelene EC P-256 klice (.signing a .agreement).
    public static func loadOrCreate(
        baseTag: String = defaultBaseTag(forRealm: "apssh"),
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) throws -> APSSHSecureEnclaveKeys {
        guard !baseTag.isEmpty else {
            throw APSSHSecureEnclaveError.keyGenerationFailed("baseTag must be non-empty")
        }
        let signing = try APSSHSecureEnclaveSingleKey.loadOrCreate(
            applicationTag: signingTag(for: baseTag),
            purpose: .signing,
            storagePolicy: storagePolicy
        )
        let agreement = try APSSHSecureEnclaveSingleKey.loadOrCreate(
            applicationTag: agreementTag(for: baseTag),
            purpose: .agreement,
            storagePolicy: storagePolicy
        )
        return APSSHSecureEnclaveKeys(baseTag: baseTag, signingKey: signing, agreementKey: agreement)
    }

    /// Smaze oba ulozene klice (.signing i .agreement) z Keychain / Secure Enclave.
    public static func deleteKeyPair(baseTag: String) throws {
        try APSSHSecureEnclaveSingleKey.deleteKey(applicationTag: signingTag(for: baseTag))
        try APSSHSecureEnclaveSingleKey.deleteKey(applicationTag: agreementTag(for: baseTag))
    }

    public func deleteStoredKeys() throws {
        try Self.deleteKeyPair(baseTag: baseTag)
    }

    public func signingPublicKeyX963() throws -> Data {
        try signingKey.publicKeyX963()
    }

    public func agreementPublicKeyX963() throws -> Data {
        try agreementKey.publicKeyX963()
    }

    public func sign(message: Data) throws -> Data {
        try signingKey.signCanonicalRaw64(message: message)
    }

    public func agree(peerPublicKeyX963: Data) throws -> Data {
        try agreementKey.agreeSharedSecret32(peerPublicKeyX963: peerPublicKeyX963)
    }

    /// Vypocita kanonicky 64-hex `device_id` z 65B podpisoveho verejneho klice (`SHA-256("ap-device/1\0" || 65B SEC1)`).
    public static func canonicalDeviceIdSha256(publicKeyX963: Data) throws -> String {
        guard publicKeyX963.count == 65, publicKeyX963.first == 0x04 else {
            throw APSSHSecureEnclaveError.publicKeyExportFailed(
                "Expected 65-byte uncompressed SEC1 public key (0x04||X||Y), got \(publicKeyX963.count) bytes"
            )
        }
        var preimage = Data(capacity: 12 + 65)
        preimage.append(contentsOf: "ap-device/1".utf8)
        preimage.append(0x00)
        preimage.append(publicKeyX963)
        let digest = SHA256.hash(data: preimage)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public func canonicalDeviceIdHex() throws -> String {
        let pubKey = try signingPublicKeyX963()
        return try Self.canonicalDeviceIdSha256(publicKeyX963: pubKey)
    }

    /// Prisny prevod ASN.1 DER podpisu z `SecKeyCreateSignature` na kanonicky 64B Low-S podpis pres C ABI `ap_p256_der_to_raw64`.
    public static func derToRaw64LowS(_ derSignature: Data) throws -> Data {
        guard !derSignature.isEmpty else {
            throw APSSHSecureEnclaveError.derConversionFailed(code: AP_INVALID_ARGUMENT, detail: "DER signature is empty")
        }
        var rawBuffer = ap_buffer(data: nil, size: 0)
        defer { ap_buffer_free(&rawBuffer) }

        let rc: Int32 = derSignature.withUnsafeBytes { rawBytes in
            guard let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return AP_INVALID_ARGUMENT
            }
            return ap_p256_der_to_raw64(ptr, rawBytes.count, &rawBuffer)
        }
        guard rc == AP_OK, let dataPtr = rawBuffer.data, rawBuffer.size == 64 else {
            let detail = APSSHCABIHelpers.lastErrorMessage()
            throw APSSHSecureEnclaveError.derConversionFailed(code: rc, detail: detail)
        }
        return Data(bytes: dataPtr, count: 64)
    }

    /// Overi, ze 64B surovy podpis `r || s` ma kanonickou Low-S slozku (`1 <= s <= n / 2`).
    public static func isLowSSignature(_ raw64: Data) -> Bool {
        guard raw64.count == 64 else { return false }
        let sBytes = [UInt8](raw64[32..<64])
        guard sBytes.contains(where: { $0 != 0 }) else { return false }
        for idx in 0..<32 {
            if sBytes[idx] < p256HalfCurveOrder[idx] { return true }
            if sBytes[idx] > p256HalfCurveOrder[idx] { return false }
        }
        return true
    }

    // MARK: - Napojeni na `ap_device_keys_callbacks` -> `ap_device_keys_from_callbacks` / `ap_device_open_with_keys`

    /// Vytvori C ABI objekt `ap_device_keys` nad callback vtable `ap_device_keys_callbacks`.
    public func makeCDeviceKeys() throws -> APSSHCDeviceKeys {
        var retained = makeRetainedCallbacks()
        var outKeys: OpaquePointer?
        let rc = ap_device_keys_from_callbacks(&retained.callbacks, &outKeys)
        guard rc == AP_OK, let created = outKeys else {
            // Pri selhani vytvoreni C jadro nevola destroy(user_data), proto uvolnime kontext zde.
            retained.releaseOnFailure()
            throw APSSHSecureEnclaveError.cBridgeFailed(code: rc, detail: APSSHCABIHelpers.lastErrorMessage())
        }
        return APSSHCDeviceKeys(handle: created)
    }

    /// Otevre `ap_device*` primo pres `ap_device_open_with_keys` s touto dvojici P-256 klicu.
    internal func openCDevice(optionsJSON: Data) throws -> OpaquePointer {
        var retained = makeRetainedCallbacks()
        var outDevice: OpaquePointer?
        let rc: Int32 = optionsJSON.withUnsafeBytes { rawBytes in
            let ptr = rawBytes.baseAddress?.assumingMemoryBound(to: UInt8.self)
            return ap_device_open_with_keys(ptr, rawBytes.count, &retained.callbacks, &outDevice)
        }
        guard rc == AP_OK, let opened = outDevice else {
            retained.releaseOnFailure()
            throw APSSHCABIHelpers.makeCoreError(code: rc)
        }
        return opened
    }

    internal func makeRetainedCallbacks() -> (callbacks: ap_device_keys_callbacks, releaseOnFailure: () -> Void) {
        let context = APSSHKeysCallbackContext(keys: self)
        let opaqueUserData = Unmanaged.passRetained(context).toOpaque()

        let callbacks = ap_device_keys_callbacks(
            signing_public_key: apsshCallbackSigningPublicKey,
            agreement_public_key: apsshCallbackAgreementPublicKey,
            sign: apsshCallbackSign,
            agree: apsshCallbackAgree,
            key_store_name: apsshCallbackKeyStoreName,
            user_data: opaqueUserData,
            destroy: apsshCallbackDestroy,
            delete_keys: apsshCallbackDeleteKeys
        )

        let cleanup = {
            Unmanaged<APSSHKeysCallbackContext>.fromOpaque(opaqueUserData).release()
        }
        return (callbacks, cleanup)
    }
}

// MARK: - C Function Pointer Trampolines pro `ap_device_keys_callbacks`

private final class APSSHKeysCallbackContext: @unchecked Sendable {
    let keys: APSSHSecureEnclaveKeys

    init(keys: APSSHSecureEnclaveKeys) {
        self.keys = keys
    }
}

private let kKeyStoreNameSecureEnclave: StaticString = "secure_enclave"
private let kKeyStoreNameSoftwareFallback: StaticString = "apple_software_fallback"

private func apsshCallbackSigningPublicKey(
    _ userData: UnsafeMutableRawPointer?,
    _ outKey: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let outKey, outCapacity >= 65 else {
        return AP_INVALID_ARGUMENT
    }
    let ctx = Unmanaged<APSSHKeysCallbackContext>.fromOpaque(userData).takeUnretainedValue()
    do {
        let pub = try ctx.keys.signingPublicKeyX963()
        guard pub.count == 65 else { return AP_DEVICE }
        pub.copyBytes(to: outKey, count: 65)
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

private func apsshCallbackAgreementPublicKey(
    _ userData: UnsafeMutableRawPointer?,
    _ outKey: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let outKey, outCapacity >= 65 else {
        return AP_INVALID_ARGUMENT
    }
    let ctx = Unmanaged<APSSHKeysCallbackContext>.fromOpaque(userData).takeUnretainedValue()
    do {
        let pub = try ctx.keys.agreementPublicKeyX963()
        guard pub.count == 65 else { return AP_DEVICE }
        pub.copyBytes(to: outKey, count: 65)
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

private func apsshCallbackSign(
    _ userData: UnsafeMutableRawPointer?,
    _ message: UnsafePointer<UInt8>?,
    _ messageSize: Int,
    _ outSig: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let outSig, outCapacity >= 64, messageSize >= 0 else {
        return AP_INVALID_ARGUMENT
    }
    if message == nil && messageSize > 0 {
        return AP_INVALID_ARGUMENT
    }
    let ctx = Unmanaged<APSSHKeysCallbackContext>.fromOpaque(userData).takeUnretainedValue()
    let messageData: Data
    if let message, messageSize > 0 {
        messageData = Data(bytes: message, count: messageSize)
    } else {
        messageData = Data()
    }
    do {
        var signature = try ctx.keys.sign(message: messageData)
        defer { apsshSecureZeroData(&signature) }
        guard signature.count == 64 else { return AP_DEVICE }
        signature.copyBytes(to: outSig, count: 64)
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

private func apsshCallbackAgree(
    _ userData: UnsafeMutableRawPointer?,
    _ peerPublicKey: UnsafePointer<UInt8>?,
    _ peerKeySize: Int,
    _ outSecret: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int32 {
    guard let userData, let peerPublicKey, peerKeySize == 65, let outSecret, outCapacity >= 32 else {
        return AP_INVALID_ARGUMENT
    }
    let ctx = Unmanaged<APSSHKeysCallbackContext>.fromOpaque(userData).takeUnretainedValue()
    let peerData = Data(bytes: peerPublicKey, count: 65)
    do {
        var secret = try ctx.keys.agree(peerPublicKeyX963: peerData)
        defer { apsshSecureZeroData(&secret) }
        guard secret.count == 32 else { return AP_DEVICE }
        secret.copyBytes(to: outSecret, count: 32)
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

private func apsshCallbackKeyStoreName(
    _ userData: UnsafeMutableRawPointer?
) -> UnsafePointer<CChar>? {
    guard let userData else { return nil }
    let ctx = Unmanaged<APSSHKeysCallbackContext>.fromOpaque(userData).takeUnretainedValue()
    if ctx.keys.isHardwareBacked {
        return UnsafeRawPointer(kKeyStoreNameSecureEnclave.utf8Start).assumingMemoryBound(to: CChar.self)
    } else {
        return UnsafeRawPointer(kKeyStoreNameSoftwareFallback.utf8Start).assumingMemoryBound(to: CChar.self)
    }
}

private func apsshCallbackDestroy(_ userData: UnsafeMutableRawPointer?) {
    guard let userData else { return }
    Unmanaged<APSSHKeysCallbackContext>.fromOpaque(userData).release()
}

private func apsshCallbackDeleteKeys(_ userData: UnsafeMutableRawPointer?) -> Int32 {
    guard let userData else { return AP_INVALID_ARGUMENT }
    let ctx = Unmanaged<APSSHKeysCallbackContext>.fromOpaque(userData).takeUnretainedValue()
    do {
        try ctx.keys.deleteStoredKeys()
        return AP_OK
    } catch {
        return AP_DEVICE
    }
}

// MARK: - Spolecne pomocne funkce pro C ABI chyby a hex kodovani

public struct LiveAPSSHCoreError: Error, Sendable, Equatable, CustomStringConvertible {
    public let code: Int32
    public let errorName: String
    public let category: String
    public let message: String

    public init(code: Int32, errorName: String = "", category: String = "", message: String) {
        self.code = code
        self.errorName = errorName
        self.category = category
        self.message = message
    }

    public var description: String {
        let label = errorName.isEmpty ? "APError(\(code))" : "\(errorName)(\(code))"
        return "\(label): \(message)"
    }
}

public enum APSSHCABIHelpers {
    public static var apiVersion: UInt32 {
        ap_api_version()
    }

    public static var isRemoteAccessAvailable: Bool {
        apssh_access_available() != 0
    }

    public static func lastErrorMessage() -> String {
        var buffer = ap_buffer(data: nil, size: 0)
        defer { ap_buffer_free(&buffer) }
        guard ap_last_error(&buffer) == AP_OK, let ptr = buffer.data, buffer.size > 0 else {
            return ""
        }
        return String(decoding: UnsafeBufferPointer(start: ptr, count: buffer.size), as: UTF8.self)
    }

    public static func makeCoreError(code: Int32, fallbackMessage: String? = nil) -> LiveAPSSHCoreError {
        var jsonBuf = ap_buffer(data: nil, size: 0)
        defer { ap_buffer_free(&jsonBuf) }
        if ap_last_error_json(&jsonBuf) == AP_OK,
           let ptr = jsonBuf.data,
           jsonBuf.size > 0,
           let obj = try? JSONSerialization.jsonObject(with: Data(bytes: ptr, count: jsonBuf.size)) as? [String: Any] {
            let errName = (obj["error_name"] as? String) ?? errorNameString(code)
            let category = (obj["category"] as? String) ?? ""
            let detail = (obj["detail"] as? String) ?? lastErrorMessage()
            return LiveAPSSHCoreError(
                code: code,
                errorName: errName,
                category: category,
                message: detail.isEmpty ? (fallbackMessage ?? errName) : detail
            )
        }
        let name = errorNameString(code)
        let detail = lastErrorMessage()
        return LiveAPSSHCoreError(
            code: code,
            errorName: name,
            category: "",
            message: detail.isEmpty ? (fallbackMessage ?? name) : detail
        )
    }

    public static func errorNameString(_ code: Int32) -> String {
        guard let cStr = ap_error_name(code) else { return "Unknown" }
        return String(cString: cStr)
    }

    public static func decodeHex(_ hex: String, expectedByteCount: Int? = nil) -> Data? {
        let trimmed = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count % 2 == 0 else { return nil }
        if let expectedByteCount, trimmed.count != expectedByteCount * 2 {
            return nil
        }
        var output = Data(capacity: trimmed.count / 2)
        var index = trimmed.startIndex
        while index < trimmed.endIndex {
            let nextIndex = trimmed.index(index, offsetBy: 2)
            guard let byte = UInt8(trimmed[index..<nextIndex], radix: 16) else {
                return nil
            }
            output.append(byte)
            index = nextIndex
        }
        return output
    }

    public static func encodeHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
