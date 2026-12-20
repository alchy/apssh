import APSSHCoreBridge
import APSSHDesignSystem
import CryptoKit
import Foundation
import Observation
import Security
import SwiftUI

// MARK: - Perzistentni uloziste klicu zarizeni APSSH (deleguje do APSSHSecureEnclaveKeys)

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
        APSSHSecureEnclaveKeys.defaultBaseTag(forRealm: realm)
    }

    public static func canonicalDeviceIdSha256(publicKeyX963: Data) throws -> String {
        do {
            return try APSSHSecureEnclaveKeys.canonicalDeviceIdSha256(publicKeyX963: publicKeyX963)
        } catch {
            throw APSSHDeviceKeyError.publicKeyExportFailed(error.localizedDescription)
        }
    }

    public static func loadOrCreateDeviceKey(
        realm: String = "apssh",
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) throws -> APSSHDeviceKeyResult {
        let baseTag = keychainTag(forRealm: realm)
        do {
            let pair = try APSSHSecureEnclaveKeys.loadOrCreate(
                baseTag: baseTag,
                storagePolicy: storagePolicy
            )
            let deviceId = try pair.canonicalDeviceIdHex()
            return APSSHDeviceKeyResult(
                deviceIdSha256: deviceId,
                isHardwareBacked: pair.isHardwareBacked,
                keychainTag: baseTag
            )
        } catch {
            throw APSSHDeviceKeyError.keyGenerationFailed(error.localizedDescription)
        }
    }

    public static func generateDeviceKey(
        realm: String = "apssh",
        storagePolicy: APSSHKeyStoragePolicy = .requireSecureEnclave
    ) throws -> APSSHDeviceKeyResult {
        try loadOrCreateDeviceKey(realm: realm, storagePolicy: storagePolicy)
    }
}

public enum APSSHWizardEnrollmentMode: String, CaseIterable, Identifiable, Sendable {
    case registerNewAccountR1
    case pairExistingAccountR2

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .registerNewAccountR1:
            return "R1 · Nový účet"
        case .pairExistingAccountR2:
            return "R2 · Přidat zařízení"
        }
    }
}

// MARK: - Testovatelny 4krokovy model pruvodce registraci a parovanim APSSH

@MainActor
@Observable
public final class APSSHGatewayWizardModel {
    public let realm: String
    public var currentStep: Int = 1
    public var enrollmentMode: APSSHWizardEnrollmentMode = .registerNewAccountR1

    // Krok 1: Primarni + volitelny Sekundarni Relay (zadne predvyplnene falesne klice ani adresy, Zero-TOFU)
    public var primaryRelayAddress: String = ""
    public var primaryServiceKeyX25519: String = ""
    public var secondaryRelayAddress: String = ""
    public var secondaryServiceKeyX25519: String = ""

    // Krok 2: Ucet a TOTP (zadny predvyplneny TOTP kod; fail-closed predani do enklavy)
    public var accountIdentifier: String = ""
    public var totpUriOrSeed: String = ""
    public var enclavePinInput: String = ""
    public private(set) var totpProvisionedInEnclave: Bool = false
    public var totpCode: String = ""

    // Krok 3 a 4: Nazev zarizeni + perzistentni ECDSA/ECDH P-256 + kanonicke SHA-256 device_id
    public var deviceName: String = ""
    public private(set) var deviceIdSha256: String = ""
    public private(set) var isHardwareBackedKey: Bool = false
    public var stepError: String?

    public init(realm: String = "apssh") {
        self.realm = realm
    }

    /// Okamzite vymaze vsechny citlive TOTP a PIN vstupy z pameti.
    public func clearSensitiveInputs() {
        totpUriOrSeed = ""
        totpCode = ""
        enclavePinInput = ""
    }

    /// Overi format `host:port` (nebo `[ipv6]:port`) s platnym TCP/UDP portem v rozsahu `1...65535`.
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

    // MARK: - Prisny dekoder 32B X25519 Service Key (nenulovy)

    public static func decodeX25519ServiceKey(_ raw: String) -> Data? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }

        if value.lowercased().hasPrefix("x25519:") {
            value = String(value.dropFirst("x25519:".count))
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !value.isEmpty else { return nil }

        let decoded: Data?
        if value.count == 64, let hexData = APSSHCABIHelpers.decodeHex(value, expectedByteCount: 32) {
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

    // MARK: - Validace Kroku 1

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

    // MARK: - Krok 2: Fail-Closed predani TOTP do enklavy a kontrola issueru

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

    @discardableResult
    public func provisionTotpInEnclave(
        using enclaveHandler: ((String, String, String) -> Bool)?
    ) -> Bool {
        let cleaned = totpUriOrSeed.trimmingCharacters(in: .whitespacesAndNewlines)
        defer {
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

    // MARK: - Krok 3: Perzistentni P-256 klice v Secure Enclave (Fail-Closed vychozi politika)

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
            stepError = "Nepodařilo se načíst nebo vygenerovat EC P-256 klíče v Secure Enclave."
            return false
        }
    }
}

// MARK: - Vrstva 3: Pruvodce registraci (R1) a parovanim zarizeni (R2) pro realm `apssh`

public struct GatewayWizardView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel
    private let onProvisionTotpInEnclave: ((String, String, String) -> Bool)?
    private let onUnlockTotpEnclave: ((String, Bool) -> Bool)?

    @State private var wizardModel = APSSHGatewayWizardModel(realm: "apssh")
    @State private var isEnclaveUnlocked: Bool = false

    private let stepTitles: [String] = [
        "1. Relay & X25519",
        "2. R1 / R2 & TOTP",
        "3. Klíče P-256",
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
            if wizardModel.primaryRelayAddress.isEmpty && !viewModel.gwState.address.isEmpty {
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
                Text("Registrace (R1) & párování zařízení (R2) · realm \(viewModel.gwState.realm)")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)
                Text("Zero-TOFU 32B X25519 relay piny · TOTP ověření · Apple Secure Enclave P-256")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
            }
            Spacer()
            StatusPill(
                viewModel.gwState.gatewayStatus.label,
                tone: pillTone(for: viewModel.gwState.gatewayStatus),
                showDot: true
            )
        }
        .padding(.horizontal, theme.spacing.xl)
        .padding(.vertical, theme.spacing.lg)
        .background(theme.bgSurface)
    }

    private func pillTone(for status: APSSHGatewayStatus) -> StatusPillTone {
        switch status {
        case .connectedPrimary: return .online
        case .connectedSecondary, .connecting: return .sleep
        case .pinMismatchMitm: return .danger
        case .unconfigured, .offlineRetrying: return .offline
        }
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
            Text("Primární & volitelný Sekundární Relay (Zero-TOFU)")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Každý relay vyžaduje vlastní nezávislý připnutý 32B X25519 service_key (64 znaků hex nebo Base64). Příklad testovací adresy: relay.example.test:443.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            labeledField("PRIMÁRNÍ RELAY (HOST:PORT)", text: $wizardModel.primaryRelayAddress, mono: true)
            labeledField("PRIMÁRNÍ X25519 SERVICE_KEY (64 HEX / BASE64)", text: $wizardModel.primaryServiceKeyX25519, mono: true)

            Divider().overlay(theme.borderSubtle)

            labeledField("SEKUNDÁRNÍ FAILOVER RELAY (VOLITELNÉ)", text: $wizardModel.secondaryRelayAddress, mono: true)
            labeledField("SEKUNDÁRNÍ X25519 SERVICE_KEY (NEZÁVISLÝ 32B)", text: $wizardModel.secondaryServiceKeyX25519, mono: true)

            HStack(spacing: theme.spacing.sm) {
                primaryButton("Uložit X25519 piny & Připojit →") {
                    guard wizardModel.advanceFromStep1(),
                          let primaryKey = APSSHGatewayWizardModel.decodeX25519ServiceKey(wizardModel.primaryServiceKeyX25519) else {
                        return
                    }
                    let secAddr = wizardModel.secondaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                    let secKey = secAddr.isEmpty
                        ? nil
                        : APSSHGatewayWizardModel.decodeX25519ServiceKey(wizardModel.secondaryServiceKeyX25519)
                    Task {
                        _ = await viewModel.configureRelayPinsAndConnect(
                            primaryRelay: wizardModel.primaryRelayAddress.trimmingCharacters(in: .whitespacesAndNewlines),
                            primaryKey: primaryKey,
                            secondaryRelay: secAddr.isEmpty ? nil : secAddr,
                            secondaryKey: secKey
                        )
                    }
                }

                if viewModel.gwState.gatewayStatus == .pinMismatchMitm || !viewModel.gwState.serverFingerprint.isEmpty {
                    secondaryButton("Zapomenout pin") {
                        Task { _ = await viewModel.forgetRelayServicePin() }
                    }
                }
            }
        }
    }

    private var stepTwoAccountAndTotp: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Picker("Režim", selection: $wizardModel.enrollmentMode) {
                ForEach(APSSHWizardEnrollmentMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 460)

            Text(wizardModel.enrollmentMode == .registerNewAccountR1
                 ? "R1 Registrace nového účtu (realm \(viewModel.gwState.realm))"
                 : "R2 Připojení tohoto zařízení k existujícímu účtu")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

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

            labeledField("E-MAIL ÚČTU NA RELAY", text: $wizardModel.accountIdentifier, mono: false)

            if wizardModel.enrollmentMode == .registerNewAccountR1 {
                HStack(spacing: theme.spacing.sm) {
                    secondaryButton("1. Zahájit registraci účtu (R1)") {
                        let email = wizardModel.accountIdentifier
                        Task { _ = await viewModel.startAccountRegistration(email: email) }
                    }
                    secondaryButton("Zrušit registraci") {
                        Task { await viewModel.cancelAccountRegistration() }
                    }
                }

                if !viewModel.gwState.registrationCode.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("KONTROLNÍ KÓD REGISTRACE")
                            .font(APSSHTypography.kicker)
                            .foregroundStyle(theme.textMuted)
                        MonospaceView(viewModel.gwState.registrationCode, fontSize: 12.5, weight: .semibold, highlighted: true)
                    }
                }

                labeledSecureField("OTPAUTH:// URI NEBO BASE32 SEED (VOLITELNĚ DO TOTP ENKLÁVY)", text: $wizardModel.totpUriOrSeed, mono: true)
                if onProvisionTotpInEnclave != nil {
                    HStack(spacing: theme.spacing.sm) {
                        secondaryButton("Založit v TOTP enklávě") {
                            wizardModel.provisionTotpInEnclave(using: onProvisionTotpInEnclave)
                        }
                        if wizardModel.totpProvisionedInEnclave {
                            StatusPill("Založeno v TOTP enklávě", tone: .online, systemImage: "checkmark.shield.fill")
                        }
                    }
                }

                labeledField("JEDNORÁZOVÝ 6MÍSTNÝ TOTP KÓD", text: $wizardModel.totpCode, mono: true)

                secondaryButton("2. Potvrdit registraci TOTP kódem") {
                    let code = wizardModel.totpCode
                    wizardModel.clearSensitiveInputs()
                    Task { _ = await viewModel.completeAccountRegistration(totpCode: code) }
                }
            } else {
                HStack(spacing: theme.spacing.sm) {
                    secondaryButton("1. Požádat o přidání zařízení (R2)") {
                        let email = wizardModel.accountIdentifier
                        Task { _ = await viewModel.startDeviceAddPairing(email: email) }
                    }
                    secondaryButton("Zahodit párování") {
                        Task { await viewModel.discardDeviceAddPairing() }
                    }
                }

                labeledField("JEDNORÁZOVÝ 6MÍSTNÝ TOTP KÓD ÚČTU", text: $wizardModel.totpCode, mono: true)

                secondaryButton("2. Potvrdit TOTP a zobrazit párovací kód") {
                    let code = wizardModel.totpCode
                    wizardModel.clearSensitiveInputs()
                    Task { _ = await viewModel.confirmDeviceAddTotp(totpCode: code) }
                }

                if !viewModel.gwState.pairingCodeHex.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("PÁROVACÍ KÓD (FORMÁTOVANÝ PRO SROVNÁNÍ)")
                            .font(APSSHTypography.kicker)
                            .foregroundStyle(theme.textMuted)
                        MonospaceView(viewModel.gwState.pairingCodeDisplay, fontSize: 12.5, weight: .semibold, highlighted: true)

                        Text("PLNÝ 64-HEX PÁROVACÍ KÓD (32 B)")
                            .font(APSSHTypography.kicker)
                            .foregroundStyle(theme.textMuted)
                        MonospaceView(viewModel.gwState.pairingCodeHex, fontSize: 11, weight: .regular)

                        secondaryButton("3. Párovací kód souhlasí — potvrdit") {
                            Task { _ = await viewModel.confirmDeviceAddPairingCode() }
                        }
                    }
                }
            }

            HStack(spacing: theme.spacing.sm) {
                secondaryButton("‹ Zpět") {
                    wizardModel.clearSensitiveInputs()
                    wizardModel.stepError = nil
                    wizardModel.currentStep = 1
                }
                primaryButton("Další · Klíče zařízení →") {
                    let code = wizardModel.totpCode
                    wizardModel.clearSensitiveInputs()
                    Task {
                        if !code.isEmpty {
                            await viewModel.configureGateway(address: wizardModel.primaryRelayAddress, totpCode: code)
                        }
                        wizardModel.stepError = nil
                        wizardModel.currentStep = 3
                    }
                }
            }
        }
    }

    private var stepThreeDeviceKeyP256: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Text("Název zařízení & oddělené P-256 klíče v Secure Enclave")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Ověříme dva neexportovatelné EC P-256 klíče (.signing a .agreement) v Apple Secure Enclave pro realm apssh.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            labeledField("NÁZEV ZAŘÍZENÍ", text: $wizardModel.deviceName, mono: false)

            HStack(spacing: theme.spacing.sm) {
                secondaryButton("‹ Zpět") {
                    wizardModel.stepError = nil
                    wizardModel.currentStep = 2
                }
                primaryButton("Ověřit Secure Enclave P-256 & Dokončit →") {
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
            StatusPill("Klíče zařízení připraveny · realm \(viewModel.gwState.realm)", tone: .online, systemImage: "checkmark.shield.fill")

            Text("\(wizardModel.deviceName) · \(viewModel.gwState.address.isEmpty ? wizardModel.primaryRelayAddress : viewModel.gwState.address)")
                .font(APSSHTypography.title)
                .foregroundStyle(theme.textPrimary)

            VStack(alignment: .leading, spacing: 6) {
                Text("SHA-256 DEVICE_ID (ECDSA P-256)")
                    .font(APSSHTypography.kicker)
                    .foregroundStyle(theme.textMuted)
                MonospaceView(wizardModel.deviceIdSha256, fontSize: 12, weight: .semibold, highlighted: true)
            }

            if !viewModel.gwState.safetyCodeDisplay.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("BEZPEČNOSTNÍ KÓD ÚČTU (SAFETY CODE)")
                        .font(APSSHTypography.kicker)
                        .foregroundStyle(theme.textMuted)
                    MonospaceView(viewModel.gwState.safetyCodeDisplay, fontSize: 12, weight: .medium)
                }
            }

            Text(wizardModel.isHardwareBackedKey
                 ? "Klíče zařízení EC P-256 (.signing + .agreement) jsou uloženy v Apple Secure Enclave (realm apssh)."
                 : "Klíče zařízení EC P-256 jsou uloženy v lokálním úložišti (realm apssh).")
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
