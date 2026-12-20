import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Vrstva 3: Korenovy NavigationSplitView

public struct APSSHRootView: View {
    @Bindable private var viewModel: APSSHAppViewModel

    public init(viewModel: APSSHAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        let theme = viewModel.theme

        APSSHWallpaperLayer(kind: viewModel.wallpaperKind) {
            NavigationSplitView {
                sidebar(theme: theme)
                    .navigationSplitViewColumnWidth(min: 224, ideal: 244, max: 280)
            } detail: {
                detailContent(theme: theme)
            }
        }
        .environment(\.apsshTheme, theme)
        .preferredColorScheme(viewModel.colorScheme)
        .task {
            await viewModel.loadInitialState()
        }
    }

    @ViewBuilder
    private func sidebar(theme: APSSHTheme) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            // Hlavicka aplikace
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .fill(theme.accentSoft)
                        .frame(width: 30, height: 30)
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.accentBorder, lineWidth: 1)
                        )
                    Image(systemName: "terminal.fill")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.accent)
                }

                VStack(alignment: .leading, spacing: 1) {
                    Text("APSSH")
                        .font(APSSHTypography.headline)
                        .foregroundStyle(theme.textPrimary)
                    Text("ithaca::ap · realm \(viewModel.gwState.realm)")
                        .font(APSSHTypography.mono(10.5, weight: .regular))
                        .foregroundStyle(theme.textMuted)
                }
            }
            .padding(.horizontal, theme.spacing.md)
            .padding(.top, theme.spacing.lg)
            .padding(.bottom, theme.spacing.md)

            Divider().overlay(theme.borderSubtle)

            // Navigacni polozky
            VStack(spacing: 4) {
                ForEach(APSSHSection.allCases) { section in
                    let isSelected = viewModel.selectedSection == section
                    Button {
                        viewModel.selectedSection = section
                    } label: {
                        HStack(spacing: 9) {
                            Image(systemName: section.systemImage)
                                .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                                .foregroundStyle(isSelected ? theme.accent : theme.textSecondary)
                                .frame(width: 18)
                            Text(section.title)
                                .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                                .foregroundStyle(isSelected ? theme.textPrimary : theme.textSecondary)
                            Spacer()
                            if section == .security && !viewModel.pendingDeviceAddRequests.isEmpty {
                                StatusPill("\(viewModel.pendingDeviceAddRequests.count)", tone: .accent, monospaced: true)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(
                            isSelected ? theme.bgSurface : Color.clear,
                            in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(isSelected ? theme.borderSubtle : Color.clear, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(theme.spacing.md)

            Spacer()

            // Prepinac motivu (vychozi Tmavy / volitelny Svetly se stropem #EEEEEE)
            VStack(alignment: .leading, spacing: 6) {
                Text("MOTIV")
                    .font(APSSHTypography.kicker)
                    .tracking(0.8)
                    .foregroundStyle(theme.textMuted)

                HStack(spacing: 4) {
                    themeButton(
                        title: "Tmavý",
                        systemImage: "moon.fill",
                        selected: viewModel.colorScheme == .dark,
                        theme: theme
                    ) {
                        viewModel.setColorScheme(.dark)
                    }
                    themeButton(
                        title: "Světlý",
                        systemImage: "sun.max.fill",
                        selected: viewModel.colorScheme == .light,
                        theme: theme
                    ) {
                        viewModel.setColorScheme(.light)
                    }
                }
                .padding(3)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )

                // 4 klidne palety
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 4) {
                    ForEach(APSSHColorPalette.allCases) { pal in
                        let selected = viewModel.colorPalette == pal
                        Button {
                            viewModel.setColorPalette(pal)
                        } label: {
                            Text(pal.title)
                                .font(.system(size: 10.5, weight: selected ? .semibold : .medium))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 5)
                                .foregroundStyle(selected ? theme.onAccent : theme.textSecondary)
                                .background(
                                    selected ? theme.accent : theme.bgSubtle,
                                    in: RoundedRectangle(cornerRadius: 4, style: .continuous)
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(.horizontal, theme.spacing.md)
            .padding(.bottom, theme.spacing.md)

            // 6stavova paticka brany
            VStack(alignment: .leading, spacing: 4) {
                let gwLabel = viewModel.gwState.address.isEmpty
                    ? "GW nenastavena"
                    : "GW \(viewModel.gwState.address.split(separator: ":").first.map(String.init) ?? viewModel.gwState.address)"
                HStack {
                    Text(gwLabel)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(theme.textPrimary)
                        .lineLimit(1)
                    Spacer()
                    Circle()
                        .fill(gatewayDotColor(for: viewModel.gwState.gatewayStatus, theme: theme))
                        .frame(width: 7, height: 7)
                }
                Text(viewModel.gwState.gatewayStatus.label)
                    .font(APSSHTypography.mono(10.5, weight: .medium))
                    .foregroundStyle(gatewayDotColor(for: viewModel.gwState.gatewayStatus, theme: theme))
                    .lineLimit(1)
                Text(viewModel.gwState.enclaveReady ? "Secure Enclave OK" : "Software Keystore")
                    .font(APSSHTypography.mono(11, weight: .regular))
                    .foregroundStyle(theme.textMuted)
            }
            .padding(theme.spacing.md)
            .apCard()
            .padding(.horizontal, theme.spacing.md)
            .padding(.bottom, theme.spacing.md)
        }
        .background(theme.bgCanvas)
    }

    private func gatewayDotColor(for status: APSSHGatewayStatus, theme: APSSHTheme) -> Color {
        switch status {
        case .connectedPrimary:
            return theme.statusOnline
        case .connectedSecondary, .connecting:
            return theme.statusSleep
        case .pinMismatchMitm:
            return theme.statusDanger
        case .unconfigured, .offlineRetrying:
            return theme.statusOffline
        }
    }

    @ViewBuilder
    private func themeButton(
        title: String,
        systemImage: String,
        selected: Bool,
        theme: APSSHTheme,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.system(size: 10.5, weight: .semibold))
                Text(title)
                    .font(.system(size: 11.5, weight: selected ? .semibold : .medium))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 5)
            .foregroundStyle(selected ? theme.textPrimary : theme.textSecondary)
            .background(
                selected ? theme.bgSurface : Color.clear,
                in: RoundedRectangle(cornerRadius: 4, style: .continuous)
            )
        }
        .buttonStyle(.plain)
    }

    private var activeDiagnostic: APSSHDiagnosticState? {
        if let diag = viewModel.diagnosticState {
            return diag
        }
        if viewModel.gwState.gatewayStatus == .pinMismatchMitm {
            return .mitmPinMismatch(
                relayAddress: viewModel.gwState.address.isEmpty ? "relay.example.test:443" : viewModel.gwState.address,
                detail: "X25519 service_key nesouhlasí s připnutým pinem"
            )
        }
        return nil
    }

    @ViewBuilder
    private func detailContent(theme: APSSHTheme) -> some View {
        VStack(spacing: 0) {
            if let diag = activeDiagnostic {
                diagnosticBanner(diag, theme: theme)
            }

            if let errBanner = viewModel.errorBanner {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(theme.statusDanger)
                    Text(errBanner)
                        .font(APSSHTypography.caption)
                        .foregroundStyle(theme.statusDanger)
                    Spacer()
                    Button {
                        viewModel.errorBanner = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(theme.textMuted)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, theme.spacing.lg)
                .padding(.vertical, 7)
                .background(theme.statusDangerBg)
                .overlay(alignment: .bottom) {
                    Rectangle().fill(theme.statusDangerBorder).frame(height: 1)
                }
            }

            if let banner = viewModel.statusBanner {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(theme.statusOnline)
                    Text(banner)
                        .font(APSSHTypography.caption)
                        .foregroundStyle(theme.textPrimary)
                    Spacer()
                    Button {
                        viewModel.statusBanner = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(theme.textMuted)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, theme.spacing.lg)
                .padding(.vertical, 7)
                .background(theme.bgSubtle)
                .overlay(alignment: .bottom) {
                    Rectangle().fill(theme.borderSubtle).frame(height: 1)
                }
            }

            Group {
                switch viewModel.selectedSection {
                case .devices:
                    DevicesView(viewModel: viewModel)
                case .terminal:
                    TerminalView(viewModel: viewModel)
                case .routeMap:
                    RouteMapView(viewModel: viewModel)
                case .gatewayWizard:
                    GatewayWizardView(viewModel: viewModel)
                case .security:
                    SecuritySettingsView(viewModel: viewModel)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(theme.bgCanvas)
    }

    @ViewBuilder
    private func diagnosticBanner(_ diag: APSSHDiagnosticState, theme: APSSHTheme) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            let isDanger: Bool = {
                switch diag {
                case .mitmPinMismatch, .secureEnclaveError, .storageCorruptOrFull: return true
                default: return false
                }
            }()
            let fg = isDanger ? theme.statusDanger : theme.statusSleep
            let bg = isDanger ? theme.statusDangerBg : theme.statusSleepBg
            let border = isDanger ? theme.statusDangerBorder : theme.statusSleepBorder

            HStack(spacing: 10) {
                Image(systemName: isDanger ? "exclamationmark.shield.fill" : "exclamationmark.triangle.fill")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(fg)

                VStack(alignment: .leading, spacing: 2) {
                    Text(diagnosticTitle(diag))
                        .font(.system(size: 12.5, weight: .bold))
                        .foregroundStyle(fg)
                    Text(diagnosticDetail(diag, now: ctx.date))
                        .font(APSSHTypography.caption)
                        .foregroundStyle(theme.textPrimary)
                }

                Spacer()

                if case .mitmPinMismatch = diag {
                    // Nezaviratelny cerveny MITM banner — NIKDY nema tlacitko Ignorovat ani zavreni!
                    Button("Zkontrolovat GW piny") {
                        viewModel.selectedSection = .gatewayWizard
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(theme.statusDanger)
                    .padding(.horizontal, 10)
                    .frame(minHeight: 44)
                    .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                } else {
                    Button {
                        _ = viewModel.dismissDiagnosticBanner()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(theme.textSecondary)
                            .frame(minWidth: 44, minHeight: 44)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, theme.spacing.lg)
            .padding(.vertical, 8)
            .background(bg)
            .overlay(alignment: .bottom) {
                Rectangle().fill(border).frame(height: 1)
            }
        }
    }

    private func diagnosticTitle(_ diag: APSSHDiagnosticState) -> String {
        switch diag {
        case .dnsOffline: return "Offline · DNS / síť nedostupná"
        case .mitmPinMismatch: return "Detekován možný MITM útok (neshoda X25519 pinu)"
        case .totpLockout: return "TOTP ochranný zámek"
        case .secondaryRelayFailover: return "Aktivní sekundární relay (Failover)"
        case .secureEnclaveError: return "Chyba Secure Enclave"
        case .storageCorruptOrFull: return "Poškozený profil nebo plný disk"
        }
    }

    private func diagnosticDetail(_ diag: APSSHDiagnosticState, now: Date) -> String {
        switch diag {
        case .dnsOffline(let detail):
            return "Síťové spojení selhalo (\(detail))."
        case .mitmPinMismatch(let relay, let detail):
            return "X25519 service_key pro \(relay) nesouhlasí (\(detail)). Spojení je trvale zablokováno a nelze je ignorovat."
        case .totpLockout(_, let detail):
            let rem = viewModel.diagnosticLockoutRemainingSeconds(at: now)
            return "Ochranná prodleva (\(detail)) · další pokus za \(rem) s."
        case .secondaryRelayFailover(let primary, let secondary):
            return "Aktivní záložní relay \(secondary), primární (\(primary)) je nedostupný."
        case .secureEnclaveError(let detail):
            return "Hardwarový klíč v Secure Enclave selhal (\(detail))."
        case .storageCorruptOrFull(let detail):
            return "Chyba lokálního profilu (\(detail))."
        }
    }
}
