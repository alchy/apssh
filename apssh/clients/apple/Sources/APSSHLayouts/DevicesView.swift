import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Vrstva 3: Prehled sparovanych zarizeni

public struct DevicesView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel

    public init(viewModel: APSSHAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(theme.borderSubtle)

            ScrollView {
                VStack(alignment: .leading, spacing: theme.spacing.lg) {
                    kpiRow
                    devicesCard
                }
                .padding(theme.spacing.xl)
            }
        }
        .background(theme.bgCanvas)
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Přehled zařízení")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)
                Text("Spárované uzly v realmu \(viewModel.gwState.realm) · \(viewModel.gwState.gatewayStatus.label)")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
            }
            Spacer()
            HStack(spacing: theme.spacing.sm) {
                Button {
                    viewModel.selectedSection = .routeMap
                } label: {
                    Label("Mapa cest", systemImage: "point.3.connected.trianglepath.dotted")
                        .font(.system(size: 12.5, weight: .medium))
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .foregroundStyle(theme.textPrimary)
                        .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)

                Button {
                    viewModel.selectedSection = .gatewayWizard
                } label: {
                    Label("Připojit GW", systemImage: "plus")
                        .font(.system(size: 12.5, weight: .semibold))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .foregroundStyle(theme.onAccent)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, theme.spacing.xl)
        .padding(.vertical, theme.spacing.lg)
        .background(theme.bgSurface)
    }

    private var kpiRow: some View {
        LazyVGrid(
            columns: Array(repeating: GridItem(.flexible(), spacing: theme.spacing.md), count: 4),
            spacing: theme.spacing.md
        ) {
            kpiCard(
                title: "Online uzly",
                value: "\(viewModel.devices.filter { $0.status == .online }.count) / \(viewModel.devices.count)",
                valueColor: theme.textPrimary
            )
            kpiCard(
                title: "Direct P2P",
                value: "\(viewModel.directP2PCount)",
                valueColor: theme.statusOnline
            )
            kpiCard(
                title: "Přes Relay",
                value: "\(viewModel.relayCount)",
                valueColor: theme.accent
            )
            kpiCard(
                title: "Medián RTT",
                value: "\(viewModel.medianRttMs) ms",
                valueColor: theme.textPrimary
            )
        }
    }

    private func kpiCard(title: String, value: String, valueColor: Color) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title.uppercased())
                .font(APSSHTypography.kicker)
                .tracking(0.8)
                .foregroundStyle(theme.textMuted)
            Text(value)
                .font(APSSHTypography.mono(21, weight: .semibold))
                .foregroundStyle(valueColor)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(theme.spacing.md)
        .apCard()
    }

    private var devicesCard: some View {
        VStack(spacing: 0) {
            if viewModel.devices.isEmpty {
                VStack(spacing: theme.spacing.md) {
                    Image(systemName: "desktopcomputer.trianglebadge.exclamationmark")
                        .font(.system(size: 26))
                        .foregroundStyle(theme.textMuted)
                    Text("Žádná spárovaná vzdálená zařízení")
                        .font(APSSHTypography.headline)
                        .foregroundStyle(theme.textPrimary)
                    Text("Nastavte X25519 pin relay a dokončete registraci (R1) nebo přidání zařízení (R2) v Průvodci GW.")
                        .font(APSSHTypography.subheadline)
                        .foregroundStyle(theme.textMuted)
                        .multilineTextAlignment(.center)
                    Button {
                        viewModel.selectedSection = .gatewayWizard
                    } label: {
                        Text("Otevřít Průvodce GW")
                            .font(.system(size: 12.5, weight: .semibold))
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .foregroundStyle(theme.onAccent)
                            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
                .frame(maxWidth: .infinity)
                .padding(theme.spacing.xxl)
            } else {
                HStack(spacing: theme.spacing.md) {
                    Text("ZAŘÍZENÍ & ENDPOINT")
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text("SYSTÉM")
                        .frame(width: 145, alignment: .leading)
                    Text("CESTA")
                        .frame(width: 118, alignment: .leading)
                    Text("RTT")
                        .frame(width: 66, alignment: .trailing)
                    Text("OTISK")
                        .frame(width: 115, alignment: .leading)
                    Text("AKCE")
                        .frame(width: 186, alignment: .trailing)
                }
                .font(APSSHTypography.kicker)
                .foregroundStyle(theme.textMuted)
                .padding(.horizontal, theme.spacing.lg)
                .padding(.vertical, 10)
                .background(theme.bgSubtle)

                Divider().overlay(theme.borderSubtle)

                ForEach(Array(viewModel.devices.enumerated()), id: \.element.id) { index, device in
                    deviceRow(device)
                    if index < viewModel.devices.count - 1 {
                        Divider().overlay(theme.borderSubtle)
                    }
                }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
        .apCard()
    }

    private func deviceRow(_ device: APSSHDevice) -> some View {
        let isSelected = viewModel.selectedDevice?.id == device.id
        return HStack(spacing: theme.spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                Text(device.name)
                    .font(APSSHTypography.mono(13, weight: .semibold))
                    .foregroundStyle(theme.textPrimary)
                Text("\(device.endpoint) · \(device.natDescription)")
                    .font(.system(size: 11.5))
                    .foregroundStyle(theme.textMuted)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Text(device.os)
                .font(APSSHTypography.subheadline)
                .foregroundStyle(theme.textSecondary)
                .frame(width: 145, alignment: .leading)
                .lineLimit(1)

            PathBadge(device.routeMode == .directP2P ? .directP2P : .relay)
                .frame(width: 118, alignment: .leading)

            Text("\(device.rttMs) ms")
                .font(APSSHTypography.mono(12.5, weight: .semibold))
                .foregroundStyle(theme.textPrimary)
                .frame(width: 66, alignment: .trailing)

            Text(device.fingerprint)
                .font(APSSHTypography.mono(11.5, weight: .regular))
                .foregroundStyle(theme.textMuted)
                .frame(width: 115, alignment: .leading)

            HStack(spacing: 6) {
                Button {
                    viewModel.openTerminal(for: device.id)
                } label: {
                    Text("Terminál")
                        .font(.system(size: 12, weight: .semibold))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .foregroundStyle(theme.textInverse)
                        .background(theme.textPrimary, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)

                Button {
                    Task { await viewModel.measureRoute(for: device.id) }
                } label: {
                    Text("Změřit")
                        .font(.system(size: 12, weight: .medium))
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .foregroundStyle(theme.textPrimary)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)

                Button {
                    viewModel.openRouteMap(for: device.id)
                } label: {
                    Image(systemName: "map")
                        .font(.system(size: 12, weight: .medium))
                        .padding(6)
                        .foregroundStyle(theme.textSecondary)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
                .help("Otevřít mapu cest")
            }
            .frame(width: 186, alignment: .trailing)
        }
        .padding(.horizontal, theme.spacing.lg)
        .padding(.vertical, 12)
        .background(isSelected ? theme.bgHover : Color.clear)
        .contentShape(Rectangle())
        .onTapGesture {
            viewModel.selectDevice(device.id)
        }
    }
}
