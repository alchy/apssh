import Foundation
import Observation
import SwiftUI
import APDesignSystem
import APCoreBridge
import APTotpContract

// MARK: - 5-Step Zero-Brick Migration Model (Device A -> Device B)
// Bezpecnostni invariant:
// - Pred zavolanim `wipeDevice()` na zarizeni A MUSI uzivatel porovnat a potvrdit shodu
//   1. 6mistneho TOTP kodu vygenerovaneho na novem zarizeni B se zarizenim A.

@MainActor
@Observable
public final class APZeroBrickMigrationModel {
    public var currentStep: Int = 1

    // Krok 1: Export zalohy (.aptotp nebo multi-QR)
    public var transferPin6: String = ""
    public private(set) var generatedPassphrase: String = ""
    public private(set) var exportedAptotpBytes: Int = 0
    public private(set) var exportedMultiQr: APTotpMultiQrExport?
    public var backupPrepared: Bool = false

    // Krok 2: Prenos na zarizeni B
    public var deviceBImportedConfirmed: Bool = false

    // Krok 3: Porovnani 1. 6mistneho TOTP kodu (Device A vs Device B)
    public private(set) var expectedFirstTotpCode: String = ""
    public var enteredDeviceBFirstTotpCode: String = ""
    public private(set) var totpCodeMatchVerified: Bool = false

    // Krok 4 & 5: Potvrzeni pred wipeDevice()
    public var wipeUnderstoodConfirmed: Bool = false
    public private(set) var deviceWiped: Bool = false
    public var stepError: String?

    public init() {}

    public func clearSensitiveFields() {
        transferPin6 = ""
        generatedPassphrase = ""
        exportedMultiQr = nil
        enteredDeviceBFirstTotpCode = ""
    }

    @discardableResult
    public func prepareAptotpBackup(using enclave: TotpEnclavePort) -> Bool {
        do {
            let phrase = try enclave.generatePassphrase()
            let blob = try enclave.exportAptotp(passphrase: phrase)
            generatedPassphrase = phrase
            exportedAptotpBytes = blob.count
            backupPrepared = true
            stepError = nil
            return true
        } catch {
            stepError = "Nejprve odemkněte TOTP enklávu pro export šifrované zálohy .aptotp."
            return false
        }
    }

    @discardableResult
    public func prepareMultiQrBackup(using enclave: TotpEnclavePort) -> Bool {
        let pin = transferPin6.trimmingCharacters(in: .whitespacesAndNewlines)
        guard pin.count == 6, pin.allSatisfy(\.isNumber) else {
            stepError = "Zadejte 6místný přenosový PIN pro offline multi-QR."
            return false
        }
        do {
            let export = try enclave.exportMultiQr(pin6: pin)
            exportedMultiQr = export
            backupPrepared = true
            stepError = nil
            return true
        } catch {
            stepError = "Export multi-QR selhal (ověřte, že TOTP enkláva je odemčená)."
            return false
        }
    }

    @discardableResult
    public func advanceFromStep1() -> Bool {
        guard backupPrepared else {
            stepError = "Nejprve připravte zálohu (.aptotp nebo offline multi-QR)."
            return false
        }
        stepError = nil
        currentStep = 2
        return true
    }

    @discardableResult
    public func advanceFromStep2(using enclave: TotpEnclavePort, at date: Date = Date()) -> Bool {
        guard deviceBImportedConfirmed else {
            stepError = "Potvrďte, že záloha byla úspěšně načtena na zařízení B."
            return false
        }
        expectedFirstTotpCode = enclave.currentCodes(at: date).first?.currentCode ?? ""
        stepError = nil
        currentStep = 3
        return true
    }

    /// Povinne porovnani 1. 6mistneho TOTP kodu mezi zarizenim A a zarizenim B pred wipeDevice().
    @discardableResult
    public func verifyFirstTotpCodeMatch(deviceACode: String? = nil) -> Bool {
        let expected = (deviceACode ?? expectedFirstTotpCode)
            .replacingOccurrences(of: " ", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let entered = enteredDeviceBFirstTotpCode
            .replacingOccurrences(of: " ", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard expected.count == 6, expected.allSatisfy(\.isNumber) else {
            totpCodeMatchVerified = false
            stepError = "Odemkněte TOTP trezor na zařízení A pro načtení 1. 6místného kódu."
            return false
        }
        guard entered.count == 6, entered == expected else {
            totpCodeMatchVerified = false
            stepError = "1. 6místný TOTP kód ze zařízení B nesouhlasí se zařízením A! Wipe je zablokován."
            return false
        }

        totpCodeMatchVerified = true
        stepError = nil
        currentStep = 4
        return true
    }

    @discardableResult
    public func advanceFromStep4() -> Bool {
        guard totpCodeMatchVerified, wipeUnderstoodConfirmed else {
            stepError = "Potvrďte, že rozumíte nevratnému smazání dat na zařízení A."
            return false
        }
        stepError = nil
        currentStep = 5
        return true
    }

    public var canExecuteWipe: Bool {
        totpCodeMatchVerified && wipeUnderstoodConfirmed && !deviceWiped
    }

    @discardableResult
    public func executeSafeWipe(using viewModel: AppViewModel) -> Bool {
        guard canExecuteWipe else {
            stepError = "Wipe nelze provést bez ověření shody 1. 6místného TOTP kódu."
            return false
        }
        let ok = viewModel.wipeDevice()
        if ok {
            deviceWiped = true
            clearSensitiveFields()
            stepError = nil
        } else {
            stepError = "Smazání zařízení A selhalo."
        }
        return ok
    }
}

// MARK: - 5-Step Zero-Brick Migration Wizard View (A -> B)

public struct ZeroBrickMigrationWizardView: View {
    @Environment(\.apTheme) private var theme
    @Bindable private var model: APZeroBrickMigrationModel
    @Bindable private var viewModel: AppViewModel
    private let totpEnclave: TotpEnclavePort
    private let onClose: () -> Void
    @State private var isShowingWipeConfirmation: Bool = false

    private let stepLabels = [
        "1. Záloha A",
        "2. Přenos B",
        "3. Shoda TOTP",
        "4. Kontrola",
        "5. Wipe A"
    ]

    public init(
        model: APZeroBrickMigrationModel,
        viewModel: AppViewModel,
        totpEnclave: TotpEnclavePort,
        onClose: @escaping () -> Void
    ) {
        self.model = model
        self.viewModel = viewModel
        self.totpEnclave = totpEnclave
        self.onClose = onClose
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Zero-Brick migrace A → B")
                            .font(APTypography.title)
                            .foregroundStyle(theme.textPrimary)
                        Text("5krokový bezpečný přenos s povinným ověřením 1. 6místného TOTP kódu před wipeDevice().")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                    }
                    Spacer()
                    Button("Zavřít") {
                        model.clearSensitiveFields()
                        onClose()
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(theme.textSecondary)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }

                // 5-segment progress bar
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
                                .font(.system(size: 10.5, weight: isActive ? .semibold : .medium))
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

                stepContent
                    .padding(theme.spacing.md)
                    .apCard(subtle: true)
            }
            .padding(theme.spacing.xl)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .background(theme.bgSurface)
        .onDisappear {
            model.clearSensitiveFields()
        }
        .alert("Nevratně smazat zařízení A?", isPresented: $isShowingWipeConfirmation) {
            Button("Smazat zařízení A (wipeDevice)", role: .destructive) {
                _ = model.executeSafeWipe(using: viewModel)
            }
            Button("Zrušit", role: .cancel) {}
        } message: {
            Text("Dojde k odpojení transportu, odhlášení push notifikací a kryptografickému skartování lokální databáze i blobů.")
        }
    }

    @ViewBuilder
    private var stepContent: some View {
        switch model.currentStep {
        case 1:
            VStack(alignment: .leading, spacing: theme.spacing.md) {
                SectionHeader("Krok 1 · Export zálohy ze zařízení A")
                Text("Vygenerujte šifrovanou zálohu .aptotp s 24zn. Crockford Base32 frází nebo offline multi-QR balíček chráněný 6místným PINem.")
                    .font(APTypography.caption)
                    .foregroundStyle(theme.textMuted)

                Button {
                    _ = model.prepareAptotpBackup(using: totpEnclave)
                } label: {
                    Label("Exportovat .aptotp + vygenerovat frázi", systemImage: "doc.badge.gearshape")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.bubbleOutText)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)

                if !model.generatedPassphrase.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Záložní fráze (120 bitů entropie · \(model.exportedAptotpBytes) B):")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                        MonospaceCodeView(model.generatedPassphrase, fontSize: 13, weight: .bold, highlighted: true)
                    }
                }

                Divider().overlay(theme.borderSubtle)

                HStack(spacing: theme.spacing.sm) {
                    SecureField("6místný přenosový PIN", text: $model.transferPin6)
                        .textFieldStyle(.plain)
                        .font(APTypography.mono(13, weight: .medium))
                        .padding(.horizontal, 10)
                        .frame(minHeight: 44)
                        .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    Button {
                        _ = model.prepareMultiQrBackup(using: totpEnclave)
                    } label: {
                        Text("Exportovat multi-QR")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(theme.textPrimary)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)
                            .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }

                if let multiQr = model.exportedMultiQr, let firstFrame = multiQr.frames.first {
                    VStack(spacing: theme.spacing.xs) {
                        APQRCodeImage(payload: firstFrame, size: 156)
                        Text("Připraveno rámců multi-QR: \(multiQr.frames.count)")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.statusOnline)
                    }
                    .frame(maxWidth: .infinity)
                }

                Button("Pokračovat na krok 2 →") {
                    _ = model.advanceFromStep1()
                }
                .buttonStyle(.plain)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(theme.bubbleOutText)
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(model.backupPrepared ? theme.accent : theme.borderStrong, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
            }

        case 2:
            VStack(alignment: .leading, spacing: theme.spacing.md) {
                SectionHeader("Krok 2 · Import zálohy na zařízení B")
                Text("Na novém zařízení B otevřete TOTP trezor, naimportujte soubor .aptotp nebo naskenujte multi-QR rámce a ověřte, že se zobrazují účty.")
                    .font(APTypography.subheadline)
                    .foregroundStyle(theme.textSecondary)

                Toggle(isOn: $model.deviceBImportedConfirmed) {
                    Text("Záloha byla úspěšně naimportována na zařízení B.")
                        .font(APTypography.subheadline)
                        .foregroundStyle(theme.textPrimary)
                }
                .tint(theme.accent)

                Button("Pokračovat na krok 3 (Ověření TOTP) →") {
                    _ = model.advanceFromStep2(using: totpEnclave)
                }
                .buttonStyle(.plain)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(theme.bubbleOutText)
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(model.deviceBImportedConfirmed ? theme.accent : theme.borderStrong, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
            }

        case 3:
            VStack(alignment: .leading, spacing: theme.spacing.md) {
                SectionHeader("Krok 3 · Porovnání 1. 6místného TOTP kódu")
                Text("Zadejte aktuální 1. 6místný TOTP kód zobrazený na zařízení B. Bez přesné shody se zařízením A zůstane wipeDevice() zablokováno.")
                    .font(APTypography.subheadline)
                    .foregroundStyle(theme.textSecondary)

                if !model.expectedFirstTotpCode.isEmpty {
                    HStack {
                        Text("Kód na zařízení A:")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                        MonospaceCodeView(model.expectedFirstTotpCode, fontSize: 18, weight: .bold, highlighted: true)
                    }
                }

                TextField("1. 6místný TOTP kód ze zařízení B", text: $model.enteredDeviceBFirstTotpCode)
                    .textFieldStyle(.plain)
                    .font(APTypography.mono(16, weight: .bold))
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                    .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.accentBorder, lineWidth: 1)
                    )

                Button("Ověřit shodu 6místného kódu →") {
                    _ = model.verifyFirstTotpCodeMatch()
                }
                .buttonStyle(.plain)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(theme.bubbleOutText)
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
            }

        case 4:
            VStack(alignment: .leading, spacing: theme.spacing.md) {
                StatusPill("Shoda 1. 6místného TOTP kódu potvrzena ✓", tone: .online, systemImage: "checkmark.shield.fill")
                SectionHeader("Krok 4 · Kontrola před smazáním zařízení A")
                Toggle(isOn: $model.wipeUnderstoodConfirmed) {
                    Text("Potvrzuji, že zařízení B funguje správně a chci nevratně skartovat data na zařízení A.")
                        .font(APTypography.subheadline)
                        .foregroundStyle(theme.textPrimary)
                }
                .tint(theme.accent)

                Button("Pokračovat na krok 5 (Wipe A) →") {
                    _ = model.advanceFromStep4()
                }
                .buttonStyle(.plain)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(theme.bubbleOutText)
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(model.wipeUnderstoodConfirmed ? theme.accent : theme.borderStrong, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
            }

        default:
            VStack(alignment: .leading, spacing: theme.spacing.md) {
                SectionHeader("Krok 5 · Bezpečný wipe zařízení A")
                if model.deviceWiped {
                    StatusPill("Zařízení A bylo bezpečně smazáno (crypto-shred dokončen)", tone: .online, systemImage: "checkmark.seal.fill")
                } else {
                    Text("Kliknutím na destruktivní tlačítko vlevo spustíte wipeDevice() s potvrzovacím dialogem.")
                        .font(APTypography.subheadline)
                        .foregroundStyle(theme.textSecondary)

                    // Destruktivni akce VZDY VLEVO + potvrzovaci modal (Varianta 2)
                    HStack {
                        Button {
                            isShowingWipeConfirmation = true
                        } label: {
                            Label("Smazat zařízení A (wipeDevice)", systemImage: "trash.fill")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(theme.statusDanger)
                                .padding(.horizontal, 14)
                                .frame(minHeight: 44)
                                .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                        .disabled(!model.canExecuteWipe)

                        Spacer()

                        Button("Ponechat data") {
                            onClose()
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(theme.textSecondary)
                        .padding(.horizontal, 14)
                        .frame(minHeight: 44)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                }
            }
        }
    }
}
