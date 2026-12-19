import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Layer 3: 4-Step Gateway Setup Wizard

public struct GatewayWizardView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel

    @State private var currentStep: Int = 1
    @State private var gwAddress: String = "eu-central.ap.local:443"
    @State private var fingerprintVerified: Bool = true
    @State private var totpCode: String = "482910"
    @State private var stunTestedInWizard: Bool = false

    private let stepTitles: [String] = [
        "1. Adresa & Otisk",
        "2. TOTP registrace",
        "3. STUN / NAT test",
        "4. Hotovo"
    ]

    public init(viewModel: APSSHAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(theme.borderSubtle)

            ScrollView {
                VStack(alignment: .leading, spacing: theme.spacing.lg) {
                    stepBar
                    stepCard
                }
                .padding(theme.spacing.xl)
            }
        }
        .background(theme.bgCanvas)
        .onAppear {
            gwAddress = viewModel.gwState.address
        }
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Průvodce připojením GW")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)
                Text("Krokové nastavení AP brány, ověření otisku serveru, TOTP a STUN/P2P diagnostika")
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
                let isActive = stepNum == currentStep
                let isDone = stepNum < currentStep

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
            switch currentStep {
            case 1:
                stepOneAddressAndFingerprint
            case 2:
                stepTwoTotpRegistration
            case 3:
                stepThreeStunNatTest
            default:
                stepFourDone
            }
        }
        .padding(theme.spacing.xl)
        .frame(maxWidth: .infinity, alignment: .leading)
        .apCard()
    }

    private var stepOneAddressAndFingerprint: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Text("Vyber nebo zadej AP Gateway / Relay")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Brána slouží pouze k navázání relace a záložnímu směrování end-to-end šifrovaných rámců.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            VStack(alignment: .leading, spacing: 6) {
                Text("HOSTNAME : PORT")
                    .font(APSSHTypography.kicker)
                    .foregroundStyle(theme.textMuted)
                TextField("eu-central.ap.local:443", text: $gwAddress)
                    .textFieldStyle(.plain)
                    .font(APSSHTypography.mono(13, weight: .medium))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .frame(maxWidth: 420)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("OTISK SERVERU (SHA-256)")
                    .font(APSSHTypography.kicker)
                    .foregroundStyle(theme.textMuted)
                MonospaceView(viewModel.gwState.serverFingerprint, fontSize: 12.5, weight: .medium)
                Toggle("Otisk brány souhlasí s očekávaným klíčem", isOn: $fingerprintVerified)
                    .toggleStyle(.checkbox)
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textSecondary)
            }

            HStack {
                Button {
                    currentStep = 2
                } label: {
                    Text("Pokračovat k TOTP registraci →")
                        .font(.system(size: 13, weight: .semibold))
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .foregroundStyle(theme.onAccent)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
                .disabled(!fingerprintVerified || gwAddress.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
    }

    private var stepTwoTotpRegistration: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Text("TOTP registrace zařízení")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Vlož jednorázový 6místný TOTP kód pro autorizaci tohoto zařízení v realmu apssh. TOTP trezor není součástí apssh.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            VStack(alignment: .leading, spacing: 6) {
                Text("TOTP KÓD (6 ČÍSLIC)")
                    .font(APSSHTypography.kicker)
                    .foregroundStyle(theme.textMuted)
                TextField("482910", text: $totpCode)
                    .textFieldStyle(.plain)
                    .font(APSSHTypography.mono(17, weight: .semibold))
                    .tracking(2.5)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .frame(width: 200)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )
            }

            HStack(spacing: theme.spacing.sm) {
                secondaryButton("← Zpět") { currentStep = 1 }
                primaryButton("Ověřit a pokračovat na STUN/NAT →") {
                    Task {
                        await viewModel.configureGateway(address: gwAddress, totpCode: totpCode)
                        currentStep = 3
                    }
                }
            }
        }
    }

    private var stepThreeStunNatTest: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            Text("Diagnostika přímých cest (STUN / UDP Hole Punching)")
                .font(APSSHTypography.headline)
                .foregroundStyle(theme.textPrimary)

            Text("Ověříme TLS 1.3 handshake a typ NATu pro automatický upgrade spojení na přímé P2P UDP tunely.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            VStack(alignment: .leading, spacing: 6) {
                diagnosticLine("TLS 1.3 handshake", value: "OK (\(viewModel.gwState.gatewayRttMs) ms)", ok: true)
                diagnosticLine("STUN reflexní adresa", value: viewModel.gwState.natType, ok: true)
                diagnosticLine(
                    "Direct P2P připraveno",
                    value: stunTestedInWizard ? "ANO ✓" : "Čeká na spuštění testu...",
                    ok: stunTestedInWizard
                )
            }
            .padding(theme.spacing.md)
            .frame(maxWidth: 480, alignment: .leading)
            .apCard(subtle: true)

            HStack(spacing: theme.spacing.sm) {
                secondaryButton("← Zpět") { currentStep = 2 }
                if !stunTestedInWizard {
                    Button {
                        Task {
                            await viewModel.runStunNatTest()
                            stunTestedInWizard = true
                        }
                    } label: {
                        Text("Spustit STUN/NAT test")
                            .font(.system(size: 13, weight: .semibold))
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .foregroundStyle(theme.textInverse)
                            .background(theme.textPrimary, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)
                } else {
                    primaryButton("Dokončit nastavení →") {
                        currentStep = 4
                    }
                }
            }
        }
    }

    private var stepFourDone: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            StatusPill("Gateway úspěšně připojena", tone: .online, systemImage: "checkmark.shield.fill")

            Text("\(viewModel.gwState.address) je aktivní")
                .font(APSSHTypography.title)
                .foregroundStyle(theme.textPrimary)

            Text("Klíč zařízení je uložen v Secure Enclave, realm apssh je přísně oddělen od apchat i TOTP trezoru.")
                .font(APSSHTypography.body)
                .foregroundStyle(theme.textSecondary)

            HStack(spacing: theme.spacing.sm) {
                primaryButton("Přejít na přehled zařízení") {
                    currentStep = 1
                    stunTestedInWizard = false
                    viewModel.selectedSection = .devices
                }
                secondaryButton("Spustit průvodce znovu") {
                    currentStep = 1
                    stunTestedInWizard = false
                }
            }
        }
    }

    private func diagnosticLine(_ label: String, value: String, ok: Bool) -> some View {
        HStack {
            Text(label)
                .font(APSSHTypography.mono(12, weight: .regular))
                .foregroundStyle(theme.textSecondary)
            Spacer()
            Text(value)
                .font(APSSHTypography.mono(12, weight: .semibold))
                .foregroundStyle(ok ? theme.statusOnline : theme.textMuted)
        }
    }

    private func primaryButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13, weight: .semibold))
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .foregroundStyle(theme.onAccent)
                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func secondaryButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13, weight: .medium))
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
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
