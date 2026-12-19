import CryptoKit
import Foundation
import Observation
import SwiftUI
import APDesignSystem
import APCoreBridge
import APTotpContract

// MARK: - Shared 4-Step Device Registration Wizard Model (DRY §2.13)
// Security invariants:
// - Strictly separated realms (`apchat` vs `apssh`).
// - Primary + optional Secondary Relay each require their OWN independent X25519 `service_key` (no TOFU).
// - Step 2 delegates `otpauth://` URI or Base32 seed DIRECTLY to `TotpEnclavePort`
//   (secret seed NEVER enters `APCoreBridge` or `apchat_core`!).
// - Step 3 generates an ECDSA P-256 key in Secure Enclave and derives SHA-256 `device_id`.

@MainActor
@Observable
public final class APDeviceRegistrationWizardModel {
    public let realm: String
    public var currentStep: Int = 1

    // Step 1: Primary + optional Secondary Relay with independent X25519 service_key pins
    public var primaryRelayAddress: String = "relay-eu-1.apchat.example:443"
    public var primaryServiceKeyX25519: String = ""
    public var secondaryRelayAddress: String = ""
    public var secondaryServiceKeyX25519: String = ""

    // Step 2: Account & TOTP (delegated directly to isolated TotpEnclavePort)
    public var accountIdentifier: String = ""
    public var totpSecretOrUriInput: String = ""
    public var oneTimeTotpCode: String = ""
    public private(set) var totpProvisioned: Bool = false
    public private(set) var totpProvisionedIssuer: String = ""
    public private(set) var totpProvisionedLabel: String = ""
    public var stepError: String?

    // Step 3 & 4: Device Name + ECDSA P-256 Secure Enclave key + SHA-256 device_id
    public var deviceName: String = "Apple Studio"
    public private(set) var deviceIdSha256: String = ""
    public private(set) var isHardwareBackedKey: Bool = false

    public init(realm: String = "apchat") {
        self.realm = realm
    }

    // MARK: - Strict X25519 Service Key Decoder (32 bytes, non-zero)

    /// Decodes a pinned X25519 `service_key` from either 64-char hex (with optional `x25519:` prefix)
    /// or standard/URL-safe Base64. Returns `nil` unless the decoded key is **exactly 32 bytes**
    /// and **non-zero** (not all `0x00`).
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
            // Try Base64 (standard or URL-safe, normalizing missing '=' padding)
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

    // MARK: - Step 1 Validation (Zero TOFU, Independent 32B Non-Zero X25519 Pins)

    public var canProceedFromStep1: Bool {
        let pAddr = primaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pAddr.isEmpty,
              let primaryBytes = Self.decodeX25519ServiceKey(primaryServiceKeyX25519) else {
            return false
        }

        let sAddr = secondaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if !sAddr.isEmpty {
            // Secondary relay MUST have its own independent, valid non-zero 32B X25519 service_key.
            guard let secondaryBytes = Self.decodeX25519ServiceKey(secondaryServiceKeyX25519),
                  secondaryBytes != primaryBytes else {
                return false
            }
        }
        return true
    }

    public func advanceFromStep1() -> Bool {
        guard canProceedFromStep1 else {
            let pAddr = primaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            let primaryBytes = Self.decodeX25519ServiceKey(primaryServiceKeyX25519)
            let sAddr = secondaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            if pAddr.isEmpty || primaryBytes == nil {
                stepError = "Vyplňte adresu i platný nenulový 32B X25519 service_key (64 hex nebo Base64) primárního relay (žádné TOFU)."
            } else if !sAddr.isEmpty {
                stepError = "Sekundární relay musí mít vlastní platný, nenulový a nezávislý 32B X25519 service_key (odlišný od primárního)."
            } else {
                stepError = "Neplatná konfigurace relay."
            }
            return false
        }
        stepError = nil
        currentStep = 2
        return true
    }

    // MARK: - Step 2: Direct TOTP Enclave Delegation (Zero Leakage into APCoreBridge)

    /// Parses an `otpauth://totp/...` URI or raw Base32 seed and provisions the first TOTP entry
    /// for `realm` directly into the isolated `TotpEnclavePort`.
    /// The secret seed is cleared from `totpSecretOrUriInput` immediately and NEVER passed to `APCoreBridge`.
    @discardableResult
    public func provisionTotpDirectlyInEnclave(using enclave: TotpEnclavePort) -> Bool {
        let rawInput = totpSecretOrUriInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawInput.isEmpty else {
            stepError = "Vložte otpauth:// URI nebo Base32 TOTP seed."
            return false
        }

        let parsed = Self.parseTotpInput(
            rawInput,
            defaultIssuer: "AP \(realm.uppercased())",
            defaultLabel: accountIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        guard let parsed else {
            stepError = "Neplatný formát otpauth:// URI nebo Base32 seedu."
            return false
        }

        do {
            try enclave.addAccount(
                issuer: parsed.issuer,
                label: parsed.label,
                secretBase32: parsed.secretBase32
            )
            totpProvisioned = true
            totpProvisionedIssuer = parsed.issuer
            totpProvisionedLabel = parsed.label
            // Wipe sensitive seed input immediately after handoff to isolated TOTP enclave.
            totpSecretOrUriInput = ""
            stepError = nil
            return true
        } catch {
            stepError = "TOTP enkláva odmítla zápis (odemkněte nejprve TOTP trezor)."
            return false
        }
    }

    public var canProceedFromStep2: Bool {
        let acc = accountIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        return !acc.isEmpty && (totpProvisioned || oneTimeTotpCode.trimmingCharacters(in: .whitespacesAndNewlines).count == 6)
    }

    public func advanceFromStep2() -> Bool {
        guard canProceedFromStep2 else {
            stepError = "Zadejte účet a založte TOTP záznam v enklávě nebo vložte 6místný kód."
            return false
        }
        stepError = nil
        currentStep = 3
        return true
    }

    // MARK: - Step 3: Device Name + ECDSA P-256 Key Generation in Secure Enclave (Fail-Closed Default)

    @discardableResult
    public func generateDeviceKeyAndFinish(
        storagePolicy: KeyStoragePolicy = .requireSecureEnclave
    ) -> Bool {
        let trimmedName = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            stepError = "Zadejte název zařízení."
            return false
        }

        do {
            let enclaveKey = try SecureEnclaveAdapter(storagePolicy: storagePolicy)
            let pubX963 = try enclaveKey.publicKeyX963()
            let digest = SHA256.hash(data: pubX963)
            self.deviceIdSha256 = digest.map { String(format: "%02x", $0) }.joined()
            self.isHardwareBackedKey = enclaveKey.isHardwareBacked
            self.stepError = nil
            self.currentStep = 4
            return true
        } catch {
            stepError = "Nepodařilo se vygenerovat ECDSA P-256 klíč zařízení."
            return false
        }
    }

    // MARK: - Internal URI / Base32 Parser

    public struct ParsedTotpSeed: Sendable, Equatable {
        public let issuer: String
        public let label: String
        public let secretBase32: String
    }

    public static func parseTotpInput(
        _ input: String,
        defaultIssuer: String,
        defaultLabel: String
    ) -> ParsedTotpSeed? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.lowercased().hasPrefix("otpauth://") {
            guard let components = URLComponents(string: trimmed),
                  components.scheme?.lowercased() == "otpauth",
                  components.host?.lowercased() == "totp",
                  let secretItem = components.queryItems?.first(where: { $0.name.lowercased() == "secret" }),
                  let secretVal = secretItem.value else {
                return nil
            }
            let cleanSecret = sanitizeBase32(secretVal)
            guard isValidBase32(cleanSecret) else { return nil }

            let queryIssuer = components.queryItems?.first(where: { $0.name.lowercased() == "issuer" })?.value
            let rawPath = components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            let parts = rawPath.split(separator: ":", maxSplits: 1).map(String.init)
            let pathIssuer = parts.count == 2 ? parts[0] : nil
            let pathLabel = parts.count == 2 ? parts[1] : (parts.first ?? "")

            let finalIssuer = (queryIssuer?.isEmpty == false ? queryIssuer! : nil)
                ?? (pathIssuer?.isEmpty == false ? pathIssuer! : nil)
                ?? defaultIssuer
            let finalLabel = !pathLabel.isEmpty ? pathLabel : (defaultLabel.isEmpty ? "device" : defaultLabel)
            return ParsedTotpSeed(issuer: finalIssuer, label: finalLabel, secretBase32: cleanSecret)
        } else {
            let cleanSecret = sanitizeBase32(trimmed)
            guard isValidBase32(cleanSecret) else { return nil }
            let finalLabel = defaultLabel.isEmpty ? "device" : defaultLabel
            return ParsedTotpSeed(issuer: defaultIssuer, label: finalLabel, secretBase32: cleanSecret)
        }
    }

    private static func sanitizeBase32(_ raw: String) -> String {
        raw.replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .uppercased()
    }

    private static func isValidBase32(_ value: String) -> Bool {
        guard value.count >= 8 else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 65 && scalar.value <= 90) || // A-Z
            (scalar.value >= 50 && scalar.value <= 55) || // 2-7
            scalar.value == 61                            // '='
        }
    }
}

// MARK: - APDeviceRegistrationWizardView (4-Step SwiftUI Modal)

public struct APDeviceRegistrationWizardView: View {
    @Environment(\.apTheme) private var theme
    @Bindable private var model: APDeviceRegistrationWizardModel
    private let totpEnclave: TotpEnclavePort
    private let onComplete: (String) -> Void
    private let onCancel: () -> Void

    private let stepLabels = [
        "1. Relay",
        "2. Účet & TOTP",
        "3. Klíč P-256",
        "4. Hotovo"
    ]

    public init(
        model: APDeviceRegistrationWizardModel,
        totpEnclave: TotpEnclavePort,
        onComplete: @escaping (String) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.model = model
        self.totpEnclave = totpEnclave
        self.onComplete = onComplete
        self.onCancel = onCancel
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: theme.spacing.lg) {
            // Header
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Registrace zařízení · realm \(model.realm)")
                        .font(APTypography.title)
                        .foregroundStyle(theme.textPrimary)
                    Text("Oddělený realm · ECDSA P-256 v Secure Enclave · nezávislé X25519 piny")
                        .font(APTypography.caption)
                        .foregroundStyle(theme.textMuted)
                }
                Spacer()
                Button("Zrušit", action: onCancel)
                    .buttonStyle(.plain)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(theme.textSecondary)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 40)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                            .strokeBorder(theme.borderStrong, lineWidth: 1)
                    )
            }

            // 4-segment stepper
            HStack(spacing: 6) {
                ForEach(Array(stepLabels.enumerated()), id: \.offset) { idx, label in
                    let step = idx + 1
                    let isActive = model.currentStep == step
                    let isDone = model.currentStep > step
                    VStack(spacing: 4) {
                        Capsule()
                            .fill(isDone ? theme.statusOnline : (isActive ? theme.accent : theme.borderSubtle))
                            .frame(height: 3)
                        Text(label)
                            .font(.system(size: 11, weight: isActive ? .semibold : .medium))
                            .foregroundStyle(isActive ? theme.accent : (isDone ? theme.statusOnline : theme.textMuted))
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity)
                }
            }

            if let error = model.stepError {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(theme.statusDanger)
                    Text(error)
                        .font(APTypography.caption)
                        .foregroundStyle(theme.statusDanger)
                }
                .padding(theme.spacing.sm)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            }

            // Step content
            stepBody
                .padding(theme.spacing.md)
                .apCard(subtle: true)

            // Footer buttons (minHeight 44pt)
            footerButtons
        }
        .padding(theme.spacing.xl)
        .frame(minWidth: 480, maxWidth: 560)
        .background(theme.bgSurface)
    }

    @ViewBuilder
    private var stepBody: some View {
        switch model.currentStep {
        case 1:
            step1RelayView
        case 2:
            step2AccountTotpView
        case 3:
            step3DeviceKeyView
        default:
            step4DoneView
        }
    }

    private var step1RelayView: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Primární Relay (vyžadován připnutý X25519 service_key)")
            wizardTextField("Adresa primárního relay (host:port)", text: $model.primaryRelayAddress)
            wizardTextField("Primární X25519 service_key (hex / base64)", text: $model.primaryServiceKeyX25519, mono: true)

            Divider().overlay(theme.borderSubtle)

            SectionHeader("Sekundární failover Relay (volitelný · vlastní nezávislý klíč)")
            wizardTextField("Adresa sekundárního relay (volitelné)", text: $model.secondaryRelayAddress)
            wizardTextField("Sekundární X25519 service_key (nezávislý)", text: $model.secondaryServiceKeyX25519, mono: true)
        }
    }

    private var step2AccountTotpView: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Účet na Gateway & TOTP enkláva")
            wizardTextField("Účet (např. alice@apchat.example)", text: $model.accountIdentifier)

            Text("Vložte otpauth:// URI nebo Base32 seed. Průvodce založí první TOTP záznam přímo v izolované TOTP enklávě — tajný seed NIKDY nevstoupí do jádra \(model.realm).")
                .font(APTypography.caption)
                .foregroundStyle(theme.textMuted)

            wizardSecureField("otpauth://totp/... nebo Base32 seed", text: $model.totpSecretOrUriInput, mono: true)

            HStack {
                Button {
                    model.provisionTotpDirectlyInEnclave(using: totpEnclave)
                } label: {
                    Label("Založit v TOTP enklávě", systemImage: "key.viewfinder")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(theme.bubbleOutText)
                        .padding(.horizontal, 12)
                        .frame(minHeight: 40)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)

                if model.totpProvisioned {
                    StatusPill("Založeno: \(model.totpProvisionedIssuer)", tone: .online, systemImage: "checkmark.shield.fill")
                }
                Spacer()
            }

            wizardTextField("Jednorázový 6místný TOTP kód (volitelné ověření)", text: $model.oneTimeTotpCode, mono: true)
        }
    }

    private var step3DeviceKeyView: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Název zařízení & ECDSA P-256 klíč")
            wizardTextField("Název zařízení (např. MacBook Pro 16\")", text: $model.deviceName)
            Text("Identitní klíč ECDSA P-256 se vygeneruje a uzamkne v Secure Enclave. Privátní klíč nelze exportovat.")
                .font(APTypography.caption)
                .foregroundStyle(theme.textMuted)
        }
    }

    private var step4DoneView: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            StatusPill("Zařízení registrováno v realmu \(model.realm)", tone: .online, systemImage: "checkmark.seal.fill")
            Text(model.deviceName)
                .font(APTypography.headline)
                .foregroundStyle(theme.textPrimary)
            SectionHeader("SHA-256 device_id")
            MonospaceCodeView(model.deviceIdSha256, fontSize: 12, weight: .semibold, highlighted: true)
            Text(model.isHardwareBackedKey ? "Úložiště: Apple Secure Enclave (ECDSA P-256)" : "Úložiště: ECDSA P-256 (lokální klíčenka)")
                .font(APTypography.caption)
                .foregroundStyle(theme.textMuted)
        }
    }

    private var footerButtons: some View {
        HStack(spacing: theme.spacing.sm) {
            if model.currentStep > 1 && model.currentStep < 4 {
                Button {
                    model.stepError = nil
                    model.currentStep -= 1
                } label: {
                    Text("‹ Zpět")
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundStyle(theme.textPrimary)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                                .strokeBorder(theme.borderStrong, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
            }

            Button {
                switch model.currentStep {
                case 1:
                    _ = model.advanceFromStep1()
                case 2:
                    _ = model.advanceFromStep2()
                case 3:
                    _ = model.generateDeviceKeyAndFinish()
                default:
                    onComplete(model.deviceIdSha256)
                }
            } label: {
                Text(primaryButtonTitle)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(theme.bubbleOutText)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
            }
            .buttonStyle(.plain)
        }
    }

    private var primaryButtonTitle: String {
        switch model.currentStep {
        case 1: return "Další · Účet & TOTP"
        case 2: return "Další · Klíč zařízení"
        case 3: return "Vygenerovat ECDSA P-256"
        default: return "Dokončit"
        }
    }

    private func wizardTextField(_ placeholder: String, text: Binding<String>, mono: Bool = false) -> some View {
        TextField(placeholder, text: text)
            .textFieldStyle(.plain)
            .font(mono ? APTypography.mono(12.5, weight: .medium) : APTypography.body)
            .foregroundStyle(theme.textPrimary)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    .strokeBorder(theme.borderSubtle, lineWidth: 1)
            )
    }

    private func wizardSecureField(_ placeholder: String, text: Binding<String>, mono: Bool = false) -> some View {
        SecureField(placeholder, text: text)
            .textFieldStyle(.plain)
            .font(mono ? APTypography.mono(12.5, weight: .medium) : APTypography.body)
            .foregroundStyle(theme.textPrimary)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    .strokeBorder(theme.borderSubtle, lineWidth: 1)
            )
    }
}
