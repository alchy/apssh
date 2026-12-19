import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Layer 3: Root NavigationSplitView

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
            if viewModel.devices.isEmpty {
                await viewModel.loadInitialState()
            }
        }
    }

    @ViewBuilder
    private func sidebar(theme: APSSHTheme) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            // Brand header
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

            // Navigation items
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

            // Theme Switcher (Default Dark / Optional Soft Stone Light)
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

                // 4 Calm Palettes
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

            // Gateway status footer
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("GW \(viewModel.gwState.address.split(separator: ".").first.map(String.init) ?? "eu-central")")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(theme.textPrimary)
                    Spacer()
                    Circle()
                        .fill(viewModel.gwState.isConnected ? theme.statusOnline : theme.statusOffline)
                        .frame(width: 7, height: 7)
                }
                Text("Noise IK · \(viewModel.gwState.tlsVersion)")
                    .font(APSSHTypography.mono(11, weight: .regular))
                    .foregroundStyle(theme.textMuted)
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

    @ViewBuilder
    private func detailContent(theme: APSSHTheme) -> some View {
        VStack(spacing: 0) {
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
}
