import SwiftUI
import APDesignSystem
import APCoreBridge

// MARK: - 6-State R1/R2 Diagnostic Banner
// Stavy:
// 1. DNS / offline
// 2. Cerveny MITM banner pri X25519 pin mismatch (STRICTNE BEZ tlacitka "Ignorovat"!)
// 3. Zivy odpocet TOTP lockoutu (retry_after)
// 4. Indikator sekundarniho failover relaye
// 5. Chyba Secure Enclave
// 6. Poskozena DB / plny disk

public struct APDiagnosticBannerView: View {
    @Environment(\.apTheme) private var theme
    public let state: APDiagnosticState
    public let lockoutRemainingSeconds: (Date) -> Int
    public let onRetry: () -> Void
    public let onOpenRelayConfig: () -> Void
    public let onDismiss: () -> Void

    public init(
        state: APDiagnosticState,
        lockoutRemainingSeconds: @escaping (Date) -> Int,
        onRetry: @escaping () -> Void,
        onOpenRelayConfig: @escaping () -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self.state = state
        self.lockoutRemainingSeconds = lockoutRemainingSeconds
        self.onRetry = onRetry
        self.onOpenRelayConfig = onOpenRelayConfig
        self.onDismiss = onDismiss
    }

    public var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let style = visualStyle(for: state)
            HStack(spacing: theme.spacing.md) {
                Image(systemName: style.icon)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(style.foreground)

                VStack(alignment: .leading, spacing: 2) {
                    Text(style.title)
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(style.foreground)
                    Text(detailText(for: state, now: context.date))
                        .font(APTypography.caption)
                        .foregroundStyle(theme.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 8)

                actionButtons(for: state)
            }
            .padding(.horizontal, theme.spacing.lg)
            .padding(.vertical, theme.spacing.sm)
            .background(style.background)
            .overlay(alignment: .bottom) {
                Rectangle().fill(style.border).frame(height: 1)
            }
        }
    }

    @ViewBuilder
    private func actionButtons(for state: APDiagnosticState) -> some View {
        switch state {
        case .mitmPinMismatch:
            // BEZPECNOSTNI INVARIANT: MITM banner NIKDY nenabizi tlacitko "Ignorovat" ani "Zavrit"!
            Button(action: onOpenRelayConfig) {
                Text("Zkontrolovat relay piny")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(theme.statusDanger)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                    .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)

        case .dnsOffline:
            HStack(spacing: theme.spacing.xs) {
                Button(action: onRetry) {
                    Text("Zkusit znovu")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(theme.textPrimary)
                        .padding(.horizontal, 12)
                        .frame(minHeight: 44)
                        .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)

                dismissButton
            }

        case .totpLockout, .secondaryRelayFailover, .secureEnclaveError, .storageCorruptOrFull:
            dismissButton
        }
    }

    private var dismissButton: some View {
        Button(action: onDismiss) {
            Image(systemName: "xmark")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(theme.textSecondary)
                .frame(minWidth: 44, minHeight: 44)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Zavřít oznámení")
    }

    private func detailText(for state: APDiagnosticState, now: Date) -> String {
        switch state {
        case .dnsOffline(let detail):
            return "Síť nebo DNS není dostupné (\(detail)). Zprávy zůstávají bezpečně v lokální frontě."
        case .mitmPinMismatch(let relayAddress, let detail):
            return "KRITICKÉ VAROVÁNÍ MITM: X25519 service_key pro \(relayAddress) nesouhlasí s připnutým klíčem (\(detail)). Spojení bylo zablokováno a nelze jej ignorovat."
        case .totpLockout(_, let detail):
            let remaining = lockoutRemainingSeconds(now)
            if remaining > 0 {
                return "Příliš mnoho neplatných pokusů TOTP (\(detail)). Další pokus za \(remaining) s."
            }
            return "Ochranný zámek TOTP vypršel — můžete zkusit ověření znovu."
        case .secondaryRelayFailover(let primary, let secondary):
            return "Aktivní sekundární failover relay: \(secondary). Primární relay (\(primary)) je automaticky testován na pozadí."
        case .secureEnclaveError(let detail):
            return "Hardwarový klíč v Secure Enclave není dostupný (\(detail)). Zkontrolujte zabezpečení zařízení."
        case .storageCorruptOrFull(let detail):
            return "Chyba šifrovaného úložiště / plný disk (\(detail)). Uvolněte místo nebo obnovte zálohu."
        }
    }

    private struct BannerStyle {
        let icon: String
        let title: String
        let foreground: Color
        let background: Color
        let border: Color
    }

    private func visualStyle(for state: APDiagnosticState) -> BannerStyle {
        switch state {
        case .mitmPinMismatch:
            return BannerStyle(
                icon: "exclamationmark.shield.fill",
                title: "Detekován možný MITM útok (X25519 pin mismatch)",
                foreground: theme.statusDanger,
                background: theme.statusDangerBg,
                border: theme.statusDangerBorder
            )
        case .dnsOffline:
            return BannerStyle(
                icon: "wifi.slash",
                title: "Offline · DNS / síť nedostupná",
                foreground: theme.statusOffline,
                background: theme.statusOfflineBg,
                border: theme.statusOfflineBorder
            )
        case .totpLockout:
            return BannerStyle(
                icon: "clock.badge.exclamationmark.fill",
                title: "TOTP ochranný zámek (exponenciální backoff)",
                foreground: theme.statusSleep,
                background: theme.statusSleepBg,
                border: theme.statusSleepBorder
            )
        case .secondaryRelayFailover:
            return BannerStyle(
                icon: "arrow.triangle.2.circlepath.circle.fill",
                title: "Aktivní sekundární relay (Failover)",
                foreground: theme.statusSleep,
                background: theme.statusSleepBg,
                border: theme.statusSleepBorder
            )
        case .secureEnclaveError:
            return BannerStyle(
                icon: "cpu.fill",
                title: "Chyba Secure Enclave",
                foreground: theme.statusDanger,
                background: theme.statusDangerBg,
                border: theme.statusDangerBorder
            )
        case .storageCorruptOrFull:
            return BannerStyle(
                icon: "externaldrive.badge.exclamationmark",
                title: "Poškozená databáze nebo plný disk",
                foreground: theme.statusDanger,
                background: theme.statusDangerBg,
                border: theme.statusDangerBorder
            )
        }
    }
}
