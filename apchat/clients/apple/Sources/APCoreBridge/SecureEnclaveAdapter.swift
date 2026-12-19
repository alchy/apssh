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
public struct SecureEnclaveKeyPair: Sendable {
    public let baseTag: String
    public let signing: SecureEnclaveAdapter
    public let agreement: SecureEnclaveAdapter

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

    // MARK: - Canonical ASN.1 DER -> Raw 64 B (r || s) ECDSA P-256 Converter

    /// Converts a canonical ASN.1 DER-encoded ECDSA P-256 signature (`SEQUENCE { INTEGER r, INTEGER s }`)
    /// into a fixed-length 64-byte raw signature (`r (32 B big-endian) || s (32 B big-endian)`).
    ///
    /// Strict canonical DER rules enforced:
    /// - Short-form lengths only (`(lenByte & 0x80) == 0`; max P-256 SEQUENCE payload is 70 B).
    /// - Leading `0x00` padding on INTEGER is permitted ONLY when the following byte has MSB set (`>= 0x80`).
    /// - Rejects negative integers, integers > 32 bytes, trailing bytes, `r == 0`, `s == 0`, `r >= n`, and `s >= n`.
    public static func derSignatureToRaw64(_ der: Data) throws -> Data {
        let bytes = [UInt8](der)
        var offset = 0

        guard offset < bytes.count, bytes[offset] == 0x30 else {
            throw APSecureEnclaveError.invalidDerSignature("expected SEQUENCE tag 0x30")
        }
        offset += 1

        let seqLen = try readShortDerLength(bytes, offset: &offset)
        guard offset + seqLen == bytes.count else {
            throw APSecureEnclaveError.invalidDerSignature("SEQUENCE length mismatch or trailing bytes")
        }

        let rRaw = try readCanonicalDerInteger32(bytes, offset: &offset)
        let sRaw = try readCanonicalDerInteger32(bytes, offset: &offset)

        guard offset == bytes.count else {
            throw APSecureEnclaveError.invalidDerSignature("unexpected trailing data after s integer")
        }

        var raw = Data(capacity: 64)
        raw.append(contentsOf: rRaw)
        raw.append(contentsOf: sRaw)
        return raw
    }

    private static func readShortDerLength(_ bytes: [UInt8], offset: inout Int) throws -> Int {
        guard offset < bytes.count else {
            throw APSecureEnclaveError.invalidDerSignature("truncated length")
        }
        let first = bytes[offset]
        offset += 1

        // Canonical DER for P-256 ECDSA (max SEQUENCE body = 70 bytes) MUST use short-form length.
        guard (first & 0x80) == 0 else {
            throw APSecureEnclaveError.invalidDerSignature("non-canonical long-form DER length rejected")
        }
        return Int(first)
    }

    private static func readCanonicalDerInteger32(_ bytes: [UInt8], offset: inout Int) throws -> [UInt8] {
        guard offset < bytes.count, bytes[offset] == 0x02 else {
            throw APSecureEnclaveError.invalidDerSignature("expected INTEGER tag 0x02")
        }
        offset += 1

        let intLen = try readShortDerLength(bytes, offset: &offset)
        guard intLen > 0, offset + intLen <= bytes.count else {
            throw APSecureEnclaveError.invalidDerSignature("empty or truncated INTEGER")
        }

        var slice = ArraySlice(bytes[offset..<(offset + intLen)])
        offset += intLen

        // Negative ASN.1 INTEGER (MSB set without leading 0x00) is invalid for ECDSA (r, s > 0).
        if let first = slice.first, (first & 0x80) != 0 {
            throw APSecureEnclaveError.invalidDerSignature("negative INTEGER in ECDSA signature")
        }

        // Canonical DER: a leading 0x00 byte is allowed ONLY to prevent a positive integer with MSB>=0x80
        // from being interpreted as negative. Non-canonical leading zeros like [0x00, 0x7F] are rejected.
        if slice.first == 0x00 && slice.count > 1 {
            let second = slice[slice.startIndex + 1]
            guard (second & 0x80) != 0 else {
                throw APSecureEnclaveError.invalidDerSignature("non-canonical leading zero padding in INTEGER")
            }
            slice = slice.dropFirst()
        }

        guard slice.count <= 32 else {
            throw APSecureEnclaveError.invalidDerSignature("INTEGER exceeds 32 bytes (\(slice.count) B)")
        }

        var fixed = [UInt8](repeating: 0, count: 32)
        let padCount = 32 - slice.count
        for (i, byte) in slice.enumerated() {
            fixed[padCount + i] = byte
        }

        // Reject r == 0 / s == 0
        guard fixed.contains(where: { $0 != 0 }) else {
            throw APSecureEnclaveError.invalidDerSignature("zero ECDSA component (r or s == 0)")
        }

        // Reject r >= n / s >= n (where n is NIST P-256 curve order)
        guard isStrictlyLessThanP256Order(fixed) else {
            throw APSecureEnclaveError.invalidDerSignature("ECDSA component >= P-256 curve order n")
        }

        return fixed
    }

    private static func isStrictlyLessThanP256Order(_ value: [UInt8]) -> Bool {
        for i in 0..<32 {
            if value[i] < p256CurveOrder[i] { return true }
            if value[i] > p256CurveOrder[i] { return false }
        }
        return false // equal to n
    }
}
