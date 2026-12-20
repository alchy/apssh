import CAPChatV2
import CryptoKit
import Foundation
import Security

// MARK: - Secure Enclave Adapter Errors & Storage Policy

public enum APSecureEnclaveError: Error, Sendable, Equatable, CustomStringConvertible {
    case keyGenerationFailed(String)
    case keyDeletionFailed(String)
    case keyPurposeMismatch(String)
    case publicKeyExportFailed(String)
    case signingFailed(String)
    case keyAgreementFailed(String)
    case invalidPeerPublicKey(String)
    case invalidDerSignature(String)

    public var description: String {
        switch self {
        case .keyGenerationFailed(let msg): return "Key generation failed: \(msg)"
        case .keyDeletionFailed(let msg): return "Key deletion failed: \(msg)"
        case .keyPurposeMismatch(let msg): return "Key purpose mismatch: \(msg)"
        case .publicKeyExportFailed(let msg): return "Public key export failed: \(msg)"
        case .signingFailed(let msg): return "Signing failed: \(msg)"
        case .keyAgreementFailed(let msg): return "ECDH key agreement failed: \(msg)"
        case .invalidPeerPublicKey(let msg): return "Invalid peer P-256 X9.63 public key: \(msg)"
        case .invalidDerSignature(let msg): return "Invalid ASN.1 DER ECDSA signature: \(msg)"
        }
    }
}

public enum APKeyPurpose: String, Sendable, Equatable {
    /// Klic urceny vyhradne pro ECDSA P-256 podpisy.
    case signing
    /// Klic urceny vyhradne pro ECDH P-256 vymenu klicu.
    case agreement
    /// Zpetna kompatibilita pro obecne testy.
    case general
}

/// Oddeleny par hardwarovych P-256 klicu (signing + agreement) pod spolecnym zakladnim tagem.
public struct SecureEnclaveKeyPair: Sendable, Equatable {
    public let baseTag: String
    public let signing: SecureEnclaveAdapter
    public let agreement: SecureEnclaveAdapter

    public static func == (lhs: SecureEnclaveKeyPair, rhs: SecureEnclaveKeyPair) -> Bool {
        lhs.baseTag == rhs.baseTag && lhs.signing === rhs.signing && lhs.agreement === rhs.agreement
    }

    public static func signingTag(for baseTag: String) -> String {
        "\(baseTag).signing"
    }

    public static func agreementTag(for baseTag: String) -> String {
        "\(baseTag).agreement"
    }

    public static func loadOrCreate(
        baseTag: String,
        storagePolicy: KeyStoragePolicy = .requireSecureEnclave
    ) throws -> SecureEnclaveKeyPair {
        guard !baseTag.isEmpty else {
            throw APSecureEnclaveError.keyGenerationFailed("baseTag must be non-empty")
        }
        let signingKey = try SecureEnclaveAdapter.loadOrCreate(
            applicationTag: signingTag(for: baseTag),
            purpose: .signing,
            storagePolicy: storagePolicy
        )
        let agreementKey = try SecureEnclaveAdapter.loadOrCreate(
            applicationTag: agreementTag(for: baseTag),
            purpose: .agreement,
            storagePolicy: storagePolicy
        )
        return SecureEnclaveKeyPair(baseTag: baseTag, signing: signingKey, agreement: agreementKey)
    }

    public static func deleteKeyPair(baseTag: String) throws {
        try SecureEnclaveAdapter.deleteKey(applicationTag: signingTag(for: baseTag))
        try SecureEnclaveAdapter.deleteKey(applicationTag: agreementTag(for: baseTag))
    }

    public func canonicalDeviceIdSha256() throws -> String {
        try signing.canonicalDeviceIdSha256()
    }
}

public enum KeyStoragePolicy: Sendable, Equatable {
    /// Fail-closed production policy: requires hardware Secure Enclave (`kSecAttrTokenIDSecureEnclave`).
    case requireSecureEnclave
    /// Explicit fallback to ephemeral software `SecKey` for unsigned CLI/test environments.
    case allowSoftwareFallback
}

// MARK: - Apple Secure Enclave P-256 Adapter

/// Native Apple `Security.framework` P-256 adapter:
/// - Defaults to fail-closed `.requireSecureEnclave`; software fallback requires explicit `.allowSoftwareFallback`.
/// - Signs with ECDSA P-256 SHA-256 and strictly converts canonical ASN.1 DER output to raw 64-byte `r || s`.
/// - Performs ECDH P-256 key agreement via `SecKeyCopyKeyExchangeResult`.
public final class SecureEnclaveAdapter: @unchecked Sendable {
    private let privateKey: SecKey
    public let isHardwareBacked: Bool
    public let purpose: APKeyPurpose
    public let applicationTag: String?

    /// NIST P-256 curve order `n` (big-endian, 32 bytes):
    /// `FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551`
    public static let p256CurveOrder: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ]

    /// Polovina radu krivky NIST P-256 `n / 2` (big-endian, 32 B) pro kontrolu Low-S (`s <= n / 2`):
    /// `7FFFFFFF 80000000 7FFFFFFF FFFFFFFF DE737D56 D38BCF42 79DCE561 7E3192A8`
    public static let p256HalfCurveOrder: [UInt8] = [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
        0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8
    ]

    /// Creates a new P-256 key pair under `storagePolicy` (default: `.requireSecureEnclave`, fail-closed).
    public init(
        applicationTag: String? = nil,
        purpose: APKeyPurpose = .general,
        storagePolicy: KeyStoragePolicy = .requireSecureEnclave
    ) throws {
        self.purpose = purpose
        self.applicationTag = applicationTag
        switch Self.tryGenerateSecureEnclaveKey(applicationTag: applicationTag) {
        case .success(let seKey):
            self.privateKey = seKey
            self.isHardwareBacked = true
            return
        case .failure(let seError):
            if storagePolicy == .requireSecureEnclave {
                throw seError
            }
        }

        // Explicit `.allowSoftwareFallback` (e.g. CLI test environments without SE/Keychain entitlements)
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false
            ]
        ]
        var cfError: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError) else {
            let msg = Self.consumeCFError(cfError, fallback: "SecKeyCreateRandomKey failed")
            throw APSecureEnclaveError.keyGenerationFailed(msg)
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }
        self.privateKey = key
        self.isHardwareBacked = false
    }

    private init(privateKey: SecKey, isHardwareBacked: Bool, purpose: APKeyPurpose, applicationTag: String?) {
        self.privateKey = privateKey
        self.isHardwareBacked = isHardwareBacked
        self.purpose = purpose
        self.applicationTag = applicationTag
    }

    /// Loads an existing persistent Secure Enclave P-256 key identified by `applicationTag` via `SecItemCopyMatching`,
    /// or creates a new one ONLY on `errSecItemNotFound` (no duplicates, no ephemeral discarded keys).
    public static func loadOrCreate(
        applicationTag: String,
        purpose: APKeyPurpose = .general,
        storagePolicy: KeyStoragePolicy = .requireSecureEnclave
    ) throws -> SecureEnclaveAdapter {
        guard !applicationTag.isEmpty, let tagData = applicationTag.data(using: .utf8) else {
            throw APSecureEnclaveError.keyGenerationFailed("applicationTag must be non-empty UTF-8")
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: tagData,
            kSecReturnRef as String: true
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let existingRef = item, CFGetTypeID(existingRef) == SecKeyGetTypeID() {
            // swiftlint:disable:next force_cast
            let existingKey = existingRef as! SecKey
            return SecureEnclaveAdapter(
                privateKey: existingKey,
                isHardwareBacked: true,
                purpose: purpose,
                applicationTag: applicationTag
            )
        }

        if status != errSecItemNotFound && storagePolicy == .requireSecureEnclave {
            throw APSecureEnclaveError.keyGenerationFailed(
                "SecItemCopyMatching failed for tag '\(applicationTag)' (OSStatus \(status)); refusing to create duplicate key"
            )
        }

        return try SecureEnclaveAdapter(
            applicationTag: applicationTag,
            purpose: purpose,
            storagePolicy: storagePolicy
        )
    }

    /// Smaze perzistentni P-256 klic z Keychain / Secure Enclave dle `applicationTag`.
    /// Uspeje jak pri `errSecSuccess`, tak pri `errSecItemNotFound` (idempotentni wipe).
    public static func deleteKey(applicationTag: String) throws {
        guard !applicationTag.isEmpty, let tagData = applicationTag.data(using: .utf8) else {
            throw APSecureEnclaveError.keyDeletionFailed("applicationTag must be non-empty UTF-8")
        }

        let seQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: tagData
        ]
        let seStatus = SecItemDelete(seQuery as CFDictionary)
        if seStatus != errSecSuccess && seStatus != errSecItemNotFound {
            // Pokud Secure Enclave neni v danem prostredi dostupna, zkusime obecny klic bez tokenID
            let genericQuery: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrApplicationTag as String: tagData
            ]
            let genStatus = SecItemDelete(genericQuery as CFDictionary)
            if genStatus != errSecSuccess && genStatus != errSecItemNotFound {
                throw APSecureEnclaveError.keyDeletionFailed(
                    "SecItemDelete failed for tag '\(applicationTag)' (SE: \(seStatus), Keychain: \(genStatus))"
                )
            }
        }
    }

    /// Computes canonical `device_id` matching `ithaca::ap::secure::deviceIdOf`:
    /// `SHA-256("ap-device/1\0" || 65B uncompressed SEC1 0x04||X||Y)` as 64-char lowercase hex.
    public static func canonicalDeviceIdSha256(publicKeyX963: Data) throws -> String {
        guard publicKeyX963.count == 65, publicKeyX963.first == 0x04 else {
            throw APSecureEnclaveError.publicKeyExportFailed(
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

    /// Exports the public key and computes the canonical `device_id` (`SHA-256("ap-device/1\0" || 65B SEC1)`).
    public func canonicalDeviceIdSha256() throws -> String {
        let pubX963 = try publicKeyX963()
        return try Self.canonicalDeviceIdSha256(publicKeyX963: pubX963)
    }

    private static func tryGenerateSecureEnclaveKey(
        applicationTag: String?
    ) -> Result<SecKey, APSecureEnclaveError> {
        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            .privateKeyUsage,
            &accessError
        ) else {
            let msg = consumeCFError(accessError, fallback: "SecAccessControlCreateWithFlags failed")
            return .failure(.keyGenerationFailed(msg))
        }
        if let accessError {
            _ = accessError.takeRetainedValue()
        }

        var privateKeyAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: applicationTag != nil,
            kSecAttrAccessControl as String: accessControl
        ]
        if let tag = applicationTag, let tagData = tag.data(using: .utf8) {
            privateKeyAttrs[kSecAttrApplicationTag as String] = tagData
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateKeyAttrs
        ]

        var cfError: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &cfError) else {
            let msg = consumeCFError(cfError, fallback: "Secure Enclave SecKeyCreateRandomKey failed")
            return .failure(.keyGenerationFailed(msg))
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }
        return .success(key)
    }

    /// Exports the 65-byte uncompressed SEC1 / X9.63 public key (`0x04 || X (32 B) || Y (32 B)`).
    public func publicKeyX963() throws -> Data {
        guard let pubKey = SecKeyCopyPublicKey(privateKey) else {
            throw APSecureEnclaveError.publicKeyExportFailed("SecKeyCopyPublicKey returned nil")
        }
        var cfError: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(pubKey, &cfError) as Data? else {
            let msg = Self.consumeCFError(cfError, fallback: "SecKeyCopyExternalRepresentation failed")
            throw APSecureEnclaveError.publicKeyExportFailed(msg)
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }
        guard data.count == 65, data.first == 0x04 else {
            throw APSecureEnclaveError.publicKeyExportFailed("Unexpected public key length: \(data.count)")
        }
        return data
    }

    /// Signs `message` using ECDSA P-256 (SHA-256) and returns the raw 64-byte `r || s` signature.
    public func signRawP256(message: Data) throws -> Data {
        guard purpose != .agreement else {
            throw APSecureEnclaveError.keyPurposeMismatch("Agreement-only key cannot be used for ECDSA signing")
        }
        var cfError: Unmanaged<CFError>?
        guard let derSig = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            message as CFData,
            &cfError
        ) as Data? else {
            let msg = Self.consumeCFError(cfError, fallback: "SecKeyCreateSignature failed")
            throw APSecureEnclaveError.signingFailed(msg)
        }
        if let cfError {
            _ = cfError.takeRetainedValue()
        }
        return try Self.derSignatureToRaw64(derSig)
    }

    /// Computes a 32-byte ECDH P-256 shared secret with a peer's 65-byte uncompressed X9.63 public key.
    public func keyAgreement(peerPublicKeyX963: Data) throws -> Data {
        guard purpose != .signing else {
            throw APSecureEnclaveError.keyPurposeMismatch("Signing-only key cannot be used for ECDH key agreement")
        }
        guard peerPublicKeyX963.count == 65, peerPublicKeyX963.first == 0x04 else {
            throw APSecureEnclaveError.invalidPeerPublicKey("expected 65 bytes starting with 0x04")
        }
        let peerAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256
        ]
        var importError: Unmanaged<CFError>?
        guard let peerKey = SecKeyCreateWithData(peerPublicKeyX963 as CFData, peerAttrs as CFDictionary, &importError) else {
            let msg = Self.consumeCFError(importError, fallback: "SecKeyCreateWithData failed")
            throw APSecureEnclaveError.invalidPeerPublicKey(msg)
        }
        if let importError {
            _ = importError.takeRetainedValue()
        }

        var exchangeError: Unmanaged<CFError>?
        guard let shared = SecKeyCopyKeyExchangeResult(
            privateKey,
            .ecdhKeyExchangeStandard,
            peerKey,
            [:] as CFDictionary,
            &exchangeError
        ) as Data? else {
            let msg = Self.consumeCFError(exchangeError, fallback: "SecKeyCopyKeyExchangeResult failed")
            throw APSecureEnclaveError.keyAgreementFailed(msg)
        }
        if let exchangeError {
            _ = exchangeError.takeRetainedValue()
        }
        return shared
    }

    private static func consumeCFError(_ cfError: Unmanaged<CFError>?, fallback: String) -> String {
        guard let cfError else { return fallback }
        let error = cfError.takeRetainedValue()
        return (error as Error).localizedDescription
    }

    // MARK: - Canonical ASN.1 DER -> Raw 64 B (r || s, Low-S) ECDSA P-256 Converter

    /// Prevede kanonicky ASN.1 DER podpis ECDSA-P256 na surovych 64 B `r || s` s vynucenou kanonizaci Low-S (`s <= n/2`)
    /// primo pres C ABI funkci `apchat_v2_p256_der_to_raw64` a bezpecne uvolni vystupni buffer pres `apchat_v2_buffer_free`.
    public static func derSignatureToRaw64(_ der: Data) throws -> Data {
        guard !der.isEmpty else {
            throw APSecureEnclaveError.invalidDerSignature("empty DER signature")
        }
        var outBuf = ap_buffer(data: nil, size: 0)
        defer { apchat_v2_buffer_free(&outBuf) }

        let rc: Int32 = der.withUnsafeBytes { rawBuf in
            let ptr = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self)
            return apchat_v2_p256_der_to_raw64(ptr, rawBuf.count, &outBuf)
        }
        guard rc == AP_OK, let dataPtr = outBuf.data, outBuf.size == 64 else {
            throw APSecureEnclaveError.invalidDerSignature(
                "apchat_v2_p256_der_to_raw64 rejected DER signature (code \(rc))"
            )
        }
        return Data(bytes: dataPtr, count: 64)
    }

    /// Overi, ze 64bajtovy surovy podpis `r || s` ma nenulove `r < n` a kanonicke Low-S (`1 <= s <= n / 2`).
    public static func isLowSSignature(_ raw64: Data) -> Bool {
        guard raw64.count == 64 else { return false }
        let r = Array(raw64.prefix(32))
        let s = Array(raw64.suffix(32))
        guard r.contains(where: { $0 != 0 }), s.contains(where: { $0 != 0 }) else {
            return false
        }
        guard compareBigEndian32(r, p256CurveOrder) < 0 else {
            return false
        }
        return compareBigEndian32(s, p256HalfCurveOrder) <= 0
    }

    private static func compareBigEndian32(_ lhs: [UInt8], _ rhs: [UInt8]) -> Int {
        for i in 0..<32 {
            if lhs[i] < rhs[i] { return -1 }
            if lhs[i] > rhs[i] { return 1 }
        }
        return 0
    }
}
