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

    /// Creates a persistent Secure Enclave ECDSA P-256 key tagged strictly to `realm` (`apssh`).
    /// Under `.requireSecureEnclave` (default), fails closed if hardware Secure Enclave is unavailable.
    public static func generateDeviceKey(
        realm: String = "apssh",
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) throws -> APSSHDeviceKeyResult {
        let tagString = keychainTag(forRealm: realm)
        let tagData = Data(tagString.utf8)

        let privateKey: SecKey
        let hardwareBacked: Bool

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

        guard let pubKey = SecKeyCopyPublicKey(privateKey) else {
            throw APSSHDeviceKeyError.publicKeyExportFailed("SecKeyCopyPublicKey failed")
        }
        var pubErr: Unmanaged<CFError>?
        guard let pubData = SecKeyCopyExternalRepresentation(pubKey, &pubErr) as Data? else {
            let msg = (pubErr?.takeRetainedValue() as Error?)?.localizedDescription ?? "SecKeyCopyExternalRepresentation failed"
            throw APSSHDeviceKeyError.publicKeyExportFailed(msg)
        }

        let digest = SHA256.hash(data: pubData)
        let sha256Hex = digest.map { String(format: "%02x", $0) }.joined()
        return APSSHDeviceKeyResult(
            deviceIdSha256: sha256Hex,
            isHardwareBacked: hardwareBacked,
            keychainTag: tagString
        )
    }
}

// MARK: - Testable 4-Step APSSH Gateway Registration Wizard Model

@MainActor
@Observable
public final class APSSHGatewayWizardModel {
    public let realm: String
    public var currentStep: Int = 1

    // Step 1: Primary + optional Secondary Relay (NO prefilled dummy keys, zero TOFU)
    public var primaryRelayAddress: String = "eu-central.ap.local:443"
    public var primaryServiceKeyX25519: String = ""
    public var secondaryRelayAddress: String = ""
    public var secondaryServiceKeyX25519: String = ""

    // Step 2: Account & TOTP (NO prefilled dummy TOTP code; fail-closed enclave handoff)
    public var accountIdentifier: String = ""
    public var totpUriOrSeed: String = ""
    public private(set) var totpProvisionedInEnclave: Bool = false
    public var totpCode: String = ""

    // Step 3 & 4: Device Name + Persistent ECDSA P-256 + SHA-256 device_id
    public var deviceName: String = "MacBook Pro 16\""
    public private(set) var deviceIdSha256: String = ""
    public private(set) var isHardwareBackedKey: Bool = false
    public var stepError: String?

    public init(realm: String = "apssh") {
        self.realm = realm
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
        guard !pAddr.isEmpty,
              let primaryBytes = Self.decodeX25519ServiceKey(primaryServiceKeyX25519) else {
            return false
        }

        let sAddr = secondaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if !sAddr.isEmpty {
            guard let secondaryBytes = Self.decodeX25519ServiceKey(secondaryServiceKeyX25519),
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
            if pAddr.isEmpty || primaryBytes == nil {
                stepError = "Vyplňte adresu i platný nenulový 32B X25519 service_key (64 hex nebo Base64) primárního relay."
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

    // MARK: - Step 2: Fail-Closed TOTP Enclave Handoff

    /// Delegates TOTP URI/seed directly to the isolated TOTP enclave callback.
    /// **Fail-closed:** if `enclaveHandler` is `nil` or returns `false`, reports an error
    /// and NEVER pretends success or silently discards the seed.
    @discardableResult
    public func provisionTotpInEnclave(
        using enclaveHandler: ((String, String, String) -> Bool)?
    ) -> Bool {
        let cleaned = totpUriOrSeed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            stepError = "Vložte otpauth:// URI nebo Base32 seed."
            return false
        }
        guard let enclaveHandler else {
            stepError = "TOTP enkláva není připojena — nelze uložit TOTP seed."
            return false
        }
        let label = accountIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let ok = enclaveHandler("AP \(realm.uppercased())", label.isEmpty ? "device" : label, cleaned)
        if ok {
            totpProvisionedInEnclave = true
            totpUriOrSeed = "" // Wipe sensitive input only AFTER confirmed handoff
            stepError = nil
            return true
        } else {
            stepError = "TOTP enkláva odmítla zápis (odemkněte nejprve TOTP trezor)."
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
            let result = try APSSHDeviceKeyStore.generateDeviceKey(
                realm: realm,
                storagePolicy: storagePolicy
            )
            deviceIdSha256 = result.deviceIdSha256
            isHardwareBackedKey = result.isHardwareBacked
            stepError = nil
            currentStep = 4
            return true
        } catch {
            stepError = "Nepodařilo se vygenerovat ECDSA P-256 klíč v Secure Enclave."
            return false
        }
    }
}

// MARK: - Layer 3: Shared 4-Step Device Registration Wizard View (realm `apssh`, DRY §2.13)

public struct GatewayWizardView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel
    private let onProvisionTotpInEnclave: ((String, String, String) -> Bool)?

    @State private var wizardModel = APSSHGatewayWizardModel(realm: "apssh")

    private let stepTitles: [String] = [
        "1. Relay & X25519",
        "2. Účet & TOTP",
        "3. Klíč P-256",
        "4. Hotovo"
    ]

    public init(
        viewModel: APSSHAppViewModel,
        onProvisionTotpInEnclave: ((String, String, String) -> Bool)? = nil
    ) {
        self.viewModel = viewModel
        self.onProvisionTotpInEnclave = onProvisionTotpInEnclave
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
            wizardModel.primaryRelayAddress = viewModel.gwState.address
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

            Text("Vložte otpauth:// URI nebo Base32 seed pro založení prvního TOTP záznamu v izolované TOTP enklávě. Tajný seed NIKDY nevstoupí do jádra apssh.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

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
                    wizardModel.stepError = nil
                    wizardModel.currentStep = 1
                }
                primaryButton("Další · Klíč zařízení →") {
                    Task {
                        await viewModel.configureGateway(address: wizardModel.primaryRelayAddress, totpCode: wizardModel.totpCode)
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
