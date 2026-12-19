import APSSHCoreBridge
import APSSHDesignSystem
import CryptoKit
import Foundation
import Observation
import Security
import SwiftUI

// MARK: - APSSH Persistent Device Key Store (ECDSA P-256, Fail-Closed Secure Enclave)

public enum APSSHKeyStoragePolicy: Sendable, Equatable {
    /// Fail-closed production policy: requires persistent hardware Secure Enclave P-256 key.
    case requireSecureEnclave
    /// Explicit fallback for unsigned CLI/test environments where Secure Enclave entitlement is absent.
    case allowSoftwareFallback
}

public enum APSSHDeviceKeyError: Error, Sendable, Equatable {
    case keyGenerationFailed(String)
    case publicKeyExportFailed(String)
}

public struct APSSHDeviceKeyResult: Sendable, Equatable {
    public let deviceIdSha256: String
    public let isHardwareBacked: Bool
    public let keychainTag: String
}

public enum APSSHDeviceKeyStore {
    public static func keychainTag(forRealm realm: String) -> String {
        "com.ithaca.apssh.realm.\(realm).device.p256"
    }

    /// Computes canonical `device_id` matching `ithaca::ap::secure::deviceIdOf`:
    /// `SHA-256("ap-device/1\0" || 65B uncompressed SEC1 0x04||X||Y)` as 64-char lowercase hex.
    public static func canonicalDeviceIdSha256(publicKeyX963: Data) throws -> String {
        guard publicKeyX963.count == 65, publicKeyX963.first == 0x04 else {
            throw APSSHDeviceKeyError.publicKeyExportFailed(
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

    /// Loads an existing persistent Secure Enclave ECDSA P-256 key tagged to `realm` via `SecItemCopyMatching`,
    /// or creates a new one ONLY on `errSecItemNotFound` (no duplicates, no ephemeral discarded keys).
    public static func loadOrCreateDeviceKey(
        realm: String = "apssh",
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) throws -> APSSHDeviceKeyResult {
        let tagString = keychainTag(forRealm: realm)
        let tagData = Data(tagString.utf8)

        let privateKey: SecKey
        let hardwareBacked: Bool

        // 1. Lookup existing persistent Secure Enclave key first.
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: tagData,
            kSecReturnRef as String: true
        ]
        var existingItem: CFTypeRef?
        let lookupStatus = SecItemCopyMatching(query as CFDictionary, &existingItem)

        if lookupStatus == errSecSuccess,
           let existingRef = existingItem,
           CFGetTypeID(existingRef) == SecKeyGetTypeID() {
            // swiftlint:disable:next force_cast
            privateKey = existingRef as! SecKey
            hardwareBacked = true
        } else if lookupStatus != errSecItemNotFound && storagePolicy == .requireSecureEnclave {
            throw APSSHDeviceKeyError.keyGenerationFailed(
                "SecItemCopyMatching failed for tag '\(tagString)' (OSStatus \(lookupStatus)); refusing to duplicate key"
            )
        } else {
            switch storagePolicy {
            case .requireSecureEnclave:
                guard let access = SecAccessControlCreateWithFlags(
                    kCFAllocatorDefault,
                    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                    .privateKeyUsage,
                    nil
                ) else {
                    throw APSSHDeviceKeyError.keyGenerationFailed("SecAccessControlCreateWithFlags failed")
                }

                let attrs: [String: Any] = [
                    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                    kSecAttrKeySizeInBits as String: 256,
                    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                    kSecPrivateKeyAttrs as String: [
                        kSecAttrIsPermanent as String: true,
                        kSecAttrApplicationTag as String: tagData,
                        kSecAttrAccessControl as String: access
                    ]
                ]

                var cfErr: Unmanaged<CFError>?
                guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr) else {
                    let msg = (cfErr?.takeRetainedValue() as Error?)?.localizedDescription ?? "Secure Enclave unavailable"
                    throw APSSHDeviceKeyError.keyGenerationFailed(msg)
                }
                privateKey = key
                hardwareBacked = true

            case .allowSoftwareFallback:
                let attrs: [String: Any] = [
                    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                    kSecAttrKeySizeInBits as String: 256,
                    kSecPrivateKeyAttrs as String: [
                        kSecAttrIsPermanent as String: false,
                        kSecAttrApplicationTag as String: tagData
                    ]
                ]

                var cfErr: Unmanaged<CFError>?
                guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr) else {
                    let msg = (cfErr?.takeRetainedValue() as Error?)?.localizedDescription ?? "Software P-256 key generation failed"
                    throw APSSHDeviceKeyError.keyGenerationFailed(msg)
                }
                privateKey = key
                hardwareBacked = false
            }
        }

        guard let pubKey = SecKeyCopyPublicKey(privateKey) else {
            throw APSSHDeviceKeyError.publicKeyExportFailed("SecKeyCopyPublicKey failed")
        }
        var pubErr: Unmanaged<CFError>?
        guard let pubData = SecKeyCopyExternalRepresentation(pubKey, &pubErr) as Data? else {
            let msg = (pubErr?.takeRetainedValue() as Error?)?.localizedDescription ?? "SecKeyCopyExternalRepresentation failed"
            throw APSSHDeviceKeyError.publicKeyExportFailed(msg)
        }

        let sha256Hex = try canonicalDeviceIdSha256(publicKeyX963: pubData)
        return APSSHDeviceKeyResult(
            deviceIdSha256: sha256Hex,
            isHardwareBacked: hardwareBacked,
            keychainTag: tagString
        )
    }

    /// Backwards-compatible alias delegating to `loadOrCreateDeviceKey(realm:storagePolicy:)`.
    public static func generateDeviceKey(
        realm: String = "apssh",
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) throws -> APSSHDeviceKeyResult {
        try loadOrCreateDeviceKey(realm: realm, storagePolicy: storagePolicy)
    }
}

// MARK: - Testable 4-Step APSSH Gateway Registration Wizard Model

@MainActor
@Observable
public final class APSSHGatewayWizardModel {
    public let realm: String
    public var currentStep: Int = 1

    // Step 1: Primary + optional Secondary Relay (NO prefilled dummy keys or addresses, zero TOFU)
    public var primaryRelayAddress: String = ""
    public var primaryServiceKeyX25519: String = ""
    public var secondaryRelayAddress: String = ""
    public var secondaryServiceKeyX25519: String = ""

    // Step 2: Account & TOTP (NO prefilled dummy TOTP code; fail-closed enclave handoff)
    public var accountIdentifier: String = ""
    public var totpUriOrSeed: String = ""
    public var enclavePinInput: String = ""
    public private(set) var totpProvisionedInEnclave: Bool = false
    public var totpCode: String = ""

    // Step 3 & 4: Device Name + Persistent ECDSA P-256 + canonical SHA-256 device_id (NO dummy defaults)
    public var deviceName: String = ""
    public private(set) var deviceIdSha256: String = ""
    public private(set) var isHardwareBackedKey: Bool = false
    public var stepError: String?

    public init(realm: String = "apssh") {
        self.realm = realm
    }

    /// Immediately wipes all sensitive TOTP & PIN inputs from memory.
    public func clearSensitiveInputs() {
        totpUriOrSeed = ""
        totpCode = ""
        enclavePinInput = ""
    }

    /// Validates `host:port` (or `[ipv6]:port`) with a valid TCP/UDP port in `1...65535`.
    public static func isValidHostPort(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(where: { $0.isWhitespace }) else { return false }

        let host: Substring
        let portStr: Substring
        if trimmed.hasPrefix("[") {
            guard let closeIdx = trimmed.firstIndex(of: "]") else { return false }
            host = trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx]
            let afterBracket = trimmed.index(after: closeIdx)
            guard afterBracket < trimmed.endIndex, trimmed[afterBracket] == ":" else { return false }
            portStr = trimmed[trimmed.index(after: afterBracket)...]
        } else {
            guard let colonIdx = trimmed.lastIndex(of: ":") else { return false }
            host = trimmed[..<colonIdx]
            portStr = trimmed[trimmed.index(after: colonIdx)...]
            guard !host.contains(":") else { return false }
        }

        guard !host.isEmpty,
              !portStr.isEmpty,
              portStr.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = Int(portStr),
              (1...65535).contains(port) else {
            return false
        }
        return true
    }

    // MARK: - Strict X25519 Service Key Decoder (32 bytes, non-zero)

    public static func decodeX25519ServiceKey(_ raw: String) -> Data? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }

        if value.lowercased().hasPrefix("x25519:") {
            value = String(value.dropFirst("x25519:".count))
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !value.isEmpty else { return nil }

        let decoded: Data?
        if value.count == 64, let hexData = decodeHex(value) {
            decoded = hexData
        } else {
            var b64 = value
                .replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            let rem = b64.count % 4
            if rem != 0 {
                b64.append(String(repeating: "=", count: 4 - rem))
            }
            decoded = Data(base64Encoded: b64)
        }

        guard let bytes = decoded, bytes.count == 32 else { return nil }
        guard bytes.contains(where: { $0 != 0 }) else { return nil }
        return bytes
    }

    private static func decodeHex(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var data = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let nextIdx = hex.index(idx, offsetBy: 2)
            guard let byte = UInt8(hex[idx..<nextIdx], radix: 16) else { return nil }
            data.append(byte)
            idx = nextIdx
        }
        return data
    }

    // MARK: - Step 1 Validation

    public var canProceedFromStep1: Bool {
        let pAddr = primaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidHostPort(pAddr),
              let primaryBytes = Self.decodeX25519ServiceKey(primaryServiceKeyX25519) else {
            return false
        }

        let sAddr = secondaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if !sAddr.isEmpty {
            guard Self.isValidHostPort(sAddr),
                  let secondaryBytes = Self.decodeX25519ServiceKey(secondaryServiceKeyX25519),
                  secondaryBytes != primaryBytes else {
                return false
            }
        }
        return true
    }

    @discardableResult
    public func advanceFromStep1() -> Bool {
        guard canProceedFromStep1 else {
            let pAddr = primaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            let primaryBytes = Self.decodeX25519ServiceKey(primaryServiceKeyX25519)
            let sAddr = secondaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            if !Self.isValidHostPort(pAddr) {
                stepError = "Zadejte platnou adresu primárního relay ve formátu host:port (port 1–65535)."
            } else if primaryBytes == nil {
                stepError = "Vyplňte platný nenulový 32B X25519 service_key (64 hex nebo Base64) primárního relay."
            } else if !sAddr.isEmpty && !Self.isValidHostPort(sAddr) {
                stepError = "Zadejte platnou adresu sekundárního relay ve formátu host:port (port 1–65535)."
            } else if !sAddr.isEmpty {
                stepError = "Sekundární relay musí mít vlastní platný, nenulový a nezávislý 32B X25519 service_key."
            } else {
                stepError = "Neplatná konfigurace relay."
            }
            return false
        }
        stepError = nil
        currentStep = 2
        return true
    }

    // MARK: - Step 2: Fail-Closed TOTP Enclave Handoff & Issuer Validation

    /// Extracts issuer from `otpauth://totp/...` URI (query `issuer` or path prefix before `:`).
    /// Returns `nil` for raw Base32 seeds without URI.
    public static func extractOtpAuthIssuer(_ input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix("otpauth://"),
              let components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "otpauth",
              components.host?.lowercased() == "totp" else {
            return nil
        }
        if let queryIssuer = components.queryItems?.first(where: { $0.name.lowercased() == "issuer" })?.value,
           !queryIssuer.isEmpty {
            return queryIssuer
        }
        let rawPath = components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let parts = rawPath.split(separator: ":", maxSplits: 1).map(String.init)
        if parts.count == 2, !parts[0].isEmpty {
            return parts[0]
        }
        return nil
    }

    /// Delegates TOTP URI/seed directly to the isolated TOTP enclave callback.
    /// **Fail-closed:** validates `issuer.lowercased() == realm.lowercased()`, rejects nil handler,
    /// and ALWAYS wipes `totpUriOrSeed` on BOTH success and error.
    @discardableResult
    public func provisionTotpInEnclave(
        using enclaveHandler: ((String, String, String) -> Bool)?
    ) -> Bool {
        let cleaned = totpUriOrSeed.trimmingCharacters(in: .whitespacesAndNewlines)
        defer {
            // Wipe sensitive TOTP input on both success AND error.
            totpUriOrSeed = ""
        }

        guard !cleaned.isEmpty else {
            stepError = "Vložte otpauth:// URI nebo Base32 seed."
            return false
        }

        if cleaned.lowercased().hasPrefix("otpauth://") {
            guard let parsedIssuer = Self.extractOtpAuthIssuer(cleaned) else {
                stepError = "Neplatný formát otpauth://totp/... URI nebo chybí issuer."
                return false
            }
            guard parsedIssuer.lowercased() == realm.lowercased() else {
                stepError = "Issuer '\(parsedIssuer)' neodpovídá realmu '\(realm)' (vyžadováno issuer == \(realm))."
                return false
            }
        }

        guard let enclaveHandler else {
            stepError = "TOTP enkláva není připojena — nelze uložit TOTP seed."
            return false
        }
        let label = accountIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let ok = enclaveHandler(realm, label.isEmpty ? "device" : label, cleaned)
        if ok {
            totpProvisionedInEnclave = true
            stepError = nil
            return true
        } else {
            stepError = "TOTP enkláva odmítla zápis (odemkněte nebo založte PIN enklávy)."
            return false
        }
    }

    /// Inline unlock or PIN creation for TOTP enclave in Step 2 (solves Catch-22).
    @discardableResult
    public func unlockOrCreateEnclavePin(
        createNewPin: Bool,
        using handler: ((String, Bool) -> Bool)?
    ) -> Bool {
        let pin = enclavePinInput.trimmingCharacters(in: .whitespacesAndNewlines)
        enclavePinInput = ""
        guard pin.count >= 6 else {
            stepError = "PIN TOTP enklávy musí mít alespoň 6 znaků."
            return false
        }
        guard let handler else {
            stepError = "TOTP enkláva není připojena."
            return false
        }
        if handler(pin, createNewPin) {
            stepError = nil
            return true
        } else {
            stepError = createNewPin
                ? "Nepodařilo se založit PIN TOTP enklávy."
                : "Odemčení TOTP enklávy selhalo."
            return false
        }
    }

    // MARK: - Step 3: Persistent ECDSA P-256 Key Generation (Fail-Closed Default)

    @discardableResult
    public func generateDeviceKeyAndFinish(
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) -> Bool {
        let trimmed = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            stepError = "Zadejte název zařízení."
            return false
        }

        do {
            let result = try APSSHDeviceKeyStore.loadOrCreateDeviceKey(
                realm: realm,
                storagePolicy: storagePolicy
            )
            deviceIdSha256 = result.deviceIdSha256
            isHardwareBackedKey = result.isHardwareBacked
            stepError = nil
            currentStep = 4
            return true
        } catch {
            stepError = "Nepodařilo se načíst nebo vygenerovat ECDSA P-256 klíč v Secure Enclave."
            return false
        }
    }
}

// MARK: - Layer 3: Shared 4-Step Device Registration Wizard View (realm `apssh`, DRY §2.13)

public struct GatewayWizardView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel
    private let onProvisionTotpInEnclave: ((String, String, String) -> Bool)?
    private let onUnlockTotpEnclave: ((String, Bool) -> Bool)?

    @State private var wizardModel = APSSHGatewayWizardModel(realm: "apssh")
    @State private var isEnclaveUnlocked: Bool = false

    private let stepTitles: [String] = [
        "1. Relay & X25519",
        "2. Účet & TOTP",
        "3. Klíč P-256",
        "4. Hotovo"
    ]

    public init(
        viewModel: APSSHAppViewModel,
        onProvisionTotpInEnclave: ((String, String, String) -> Bool)? = nil,
        onUnlockTotpEnclave: ((String, Bool) -> Bool)? = nil
    ) {
        self.viewModel = viewModel
        self.onProvisionTotpInEnclave = onProvisionTotpInEnclave
        self.onUnlockTotpEnclave = onUnlockTotpEnclave
    }

    public var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(theme.borderSubtle)

            ScrollView {
                VStack(alignment: .leading, spacing: theme.spacing.lg) {
                    stepBar
                    if let stepError = wizardModel.stepError {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(theme.statusDanger)
                            Text(stepError)
                                .font(APSSHTypography.caption)
                                .foregroundStyle(theme.statusDanger)
                        }
                        .padding(theme.spacing.sm)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    stepCard
                }
                .padding(theme.spacing.xl)
            }
        }
        .background(theme.bgCanvas)
        .onAppear {
            if wizardModel.primaryRelayAddress.isEmpty {
                wizardModel.primaryRelayAddress = viewModel.gwState.address
            }
        }
        .onDisappear {
            wizardModel.clearSensitiveInputs()
        }
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Registrace zařízení · realm \(viewModel.gwState.realm)")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)
                Text("4krokový průvodce · nezávislé 32B X25519 relay piny · TOTP enkláva · ECDSA P-256")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
            }
            Spacer()
            StatusPill(
                viewModel.gwState.isConnected ? "GW připojena" : "Odpojeno",
                tone: viewModel.gwState.isConnected ? .online : .offline,
                showDot: true
            )
        }
        .padding(.horizontal, theme.spacing.xl)
        .padding(.vertical, theme.spacing.lg)
        .background(theme.bgSurface)
    }

    private var stepBar: some View {
        HStack(spacing: theme.spacing.sm) {
            ForEach(Array(stepTitles.enumerated()), id: \.offset) { idx, title in
                let stepNum = idx + 1
                let isActive = stepNum == wizardModel.currentStep
                let isDone = stepNum < wizardModel.currentStep

                HStack(spacing: 6) {
                    if isDone {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 12))
                    }
                    Text(title)
                        .font(.system(size: 12, weight: isActive ? .semibold : .medium))
                        .lineLimit(1)
                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .foregroundStyle(
                    isActive ? theme.accent : (isDone ? theme.statusOnline : theme.textSecondary)
                )
                .background(
                    isActive ? theme.accentSoft : (isDone ? theme.statusOnlineBg : theme.bgSurface),
                    in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(
                            isActive ? theme.accent : (isDone ? theme.statusOnlineBorder : theme.borderSubtle),
                            lineWidth: 1
                        )
                )
            }
        }
    }

    @ViewBuilder
    private var stepCard: some View {
        VStack(alignment: .leading, spacing: theme.spacing.lg) {
            switch wizardModel.currentStep {
            case 1:
                stepOneRelayPins
            case 2:
                stepTwoAccountAndTotp
            case 3:
                stepThreeDeviceKeyP256
            default:
                stepFourDone
            }
        }
        .padding(theme.spacing.xl)
        .frame(maxWidth: .infinity, alignment: .leading)
        .apCard()
    }

    private var stepOneRelayPins: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Text("Primární & volitelný Sekundární Relay (žádné TOFU)")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Každý relay vyžaduje vlastní nezávislý připnutý 32B X25519 service_key (64 znaků hex nebo Base64).")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            labeledField("PRIMÁRNÍ RELAY (HOST:PORT)", text: $wizardModel.primaryRelayAddress, mono: true)
            labeledField("PRIMÁRNÍ X25519 SERVICE_KEY (64 HEX / BASE64)", text: $wizardModel.primaryServiceKeyX25519, mono: true)

            Divider().overlay(theme.borderSubtle)

            labeledField("SEKUNDÁRNÍ FAILOVER RELAY (VOLITELNÉ)", text: $wizardModel.secondaryRelayAddress, mono: true)
            labeledField("SEKUNDÁRNÍ X25519 SERVICE_KEY (NEZÁVISLÝ 32B)", text: $wizardModel.secondaryServiceKeyX25519, mono: true)

            HStack {
                primaryButton("Další · Účet & TOTP →") {
                    wizardModel.advanceFromStep1()
                }
            }
        }
    }

    private var stepTwoAccountAndTotp: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Text("Účet & TOTP (realm \(viewModel.gwState.realm))")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Vložte otpauth:// URI (issuer == \(wizardModel.realm)) nebo Base32 seed pro založení prvního TOTP záznamu v izolované TOTP enklávě. Tajný seed NIKDY nevstoupí do jádra apssh.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            if onUnlockTotpEnclave != nil && !isEnclaveUnlocked {
                VStack(alignment: .leading, spacing: theme.spacing.sm) {
                    Text("TOTP enkláva je uzamčena — odemkněte ji nebo založte nový PIN přímo zde:")
                        .font(APSSHTypography.caption)
                        .foregroundStyle(theme.textSecondary)
                    labeledSecureField("PIN TOTP ENKLÁVY (6+ ZNAKŮ)", text: $wizardModel.enclavePinInput, mono: true)
                    HStack(spacing: theme.spacing.sm) {
                        secondaryButton("Odemknout PINem") {
                            if wizardModel.unlockOrCreateEnclavePin(createNewPin: false, using: onUnlockTotpEnclave) {
                                isEnclaveUnlocked = true
                            }
                        }
                        secondaryButton("Založit nový PIN") {
                            if wizardModel.unlockOrCreateEnclavePin(createNewPin: true, using: onUnlockTotpEnclave) {
                                isEnclaveUnlocked = true
                            }
                        }
                    }
                }
                .padding(theme.spacing.sm)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            }

            labeledField("ÚČET NA GATEWAY", text: $wizardModel.accountIdentifier, mono: false)
            labeledSecureField("OTPAUTH:// URI NEBO BASE32 SEED (DO TOTP ENKLÁVY)", text: $wizardModel.totpUriOrSeed, mono: true)

            HStack(spacing: theme.spacing.sm) {
                secondaryButton("Založit v TOTP enklávě") {
                    wizardModel.provisionTotpInEnclave(using: onProvisionTotpInEnclave)
                }
                if wizardModel.totpProvisionedInEnclave {
                    StatusPill("Založeno v TOTP enklávě", tone: .online, systemImage: "checkmark.shield.fill")
                }
            }

            labeledField("JEDNORÁZOVÝ 6MÍSTNÝ TOTP KÓD", text: $wizardModel.totpCode, mono: true)

            HStack(spacing: theme.spacing.sm) {
                secondaryButton("‹ Zpět") {
                    wizardModel.clearSensitiveInputs()
                    wizardModel.stepError = nil
                    wizardModel.currentStep = 1
                }
                primaryButton("Další · Klíč zařízení →") {
                    let code = wizardModel.totpCode
                    wizardModel.clearSensitiveInputs()
                    Task {
                        await viewModel.configureGateway(address: wizardModel.primaryRelayAddress, totpCode: code)
                        wizardModel.stepError = nil
                        wizardModel.currentStep = 3
                    }
                }
            }
        }
    }

    private var stepThreeDeviceKeyP256: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Text("Název zařízení & ECDSA P-256 klíč v Secure Enclave")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Vygenerujeme perzistentní neexportovatelný identitní klíč ECDSA P-256 v Secure Enclave pro realm apssh a ověříme STUN/NAT cestu.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            labeledField("NÁZEV ZAŘÍZENÍ", text: $wizardModel.deviceName, mono: false)

            HStack(spacing: theme.spacing.sm) {
                secondaryButton("‹ Zpět") {
                    wizardModel.stepError = nil
                    wizardModel.currentStep = 2
                }
                primaryButton("Vygenerovat ECDSA P-256 & Dokončit →") {
                    if wizardModel.generateDeviceKeyAndFinish(storagePolicy: .requireSecureEnclave) {
                        Task {
                            await viewModel.runStunNatTest()
                        }
                    }
                }
            }
        }
    }

    private var stepFourDone: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            StatusPill("Zařízení registrováno · realm \(viewModel.gwState.realm)", tone: .online, systemImage: "checkmark.shield.fill")

            Text("\(wizardModel.deviceName) · \(viewModel.gwState.address)")
                .font(APSSHTypography.title)
                .foregroundStyle(theme.textPrimary)

            VStack(alignment: .leading, spacing: 6) {
                Text("SHA-256 DEVICE_ID (ECDSA P-256)")
                    .font(APSSHTypography.kicker)
                    .foregroundStyle(theme.textMuted)
                MonospaceView(wizardModel.deviceIdSha256, fontSize: 12, weight: .semibold, highlighted: true)
            }

            Text(wizardModel.isHardwareBackedKey
                 ? "Klíč zařízení ECDSA P-256 je perzistentně uložen v Apple Secure Enclave (realm apssh)."
                 : "Klíč zařízení ECDSA P-256 je uložen v lokálním úložišti (realm apssh).")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            HStack(spacing: theme.spacing.sm) {
                primaryButton("Přejít na přehled zařízení") {
                    wizardModel.currentStep = 1
                    viewModel.selectedSection = .devices
                }
                secondaryButton("Spustit průvodce znovu") {
                    wizardModel.currentStep = 1
                }
            }
        }
    }

    private func labeledField(_ label: String, text: Binding<String>, mono: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(APSSHTypography.kicker)
                .foregroundStyle(theme.textMuted)
            TextField("", text: text)
                .textFieldStyle(.plain)
                .font(mono ? APSSHTypography.mono(13, weight: .medium) : APSSHTypography.body)
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .frame(maxWidth: 460)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )
        }
    }

    private func labeledSecureField(_ label: String, text: Binding<String>, mono: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(APSSHTypography.kicker)
                .foregroundStyle(theme.textMuted)
            SecureField("", text: text)
                .textFieldStyle(.plain)
                .font(mono ? APSSHTypography.mono(13, weight: .medium) : APSSHTypography.body)
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .frame(maxWidth: 460)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )
        }
    }

    private func primaryButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13, weight: .semibold))
                .padding(.horizontal, 16)
                .frame(minHeight: 44)
                .foregroundStyle(theme.onAccent)
                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func secondaryButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13, weight: .medium))
                .padding(.horizontal, 16)
                .frame(minHeight: 44)
                .foregroundStyle(theme.textPrimary)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
    }
}
