import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Vrstva 3: Vizualni Mapa cest (Direct P2P vs. Relay)

public struct RouteMapView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel

    #if os(iOS)
    private let localDeviceTitle = "Tento iPhone"
    #else
    private let localDeviceTitle = "Tento Mac"
    #endif

    public init(viewModel: APSSHAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(theme.borderSubtle)

            ScrollView {
                if viewModel.devices.isEmpty {
                    VStack(spacing: theme.spacing.md) {
                        Image(systemName: "point.3.connected.trianglepath.dotted")
                            .font(.system(size: 28))
                            .foregroundStyle(theme.textMuted)
                        Text("Mapa cest zatím nemá žádný spárovaný cíl")
                            .font(APSSHTypography.headline)
                            .foregroundStyle(theme.textPrimary)
                        Text("Po spárování druhého zařízení účtu se zde zobrazí živá trasa Direct P2P a záložní trasa přes AP Relay.")
                            .font(APSSHTypography.subheadline)
                            .foregroundStyle(theme.textMuted)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(theme.spacing.xxl)
                    .apCard()
                    .padding(theme.spacing.xl)
                } else {
                    VStack(alignment: .leading, spacing: theme.spacing.lg) {
                        deviceSelectorStrip

                        ViewThatFits(in: .horizontal) {
                            HStack(alignment: .top, spacing: theme.spacing.lg) {
                                routeCanvasCard
                                    .frame(minWidth: 440, maxWidth: .infinity)
                                routeDetailsCard
                                    .frame(width: 330)
                            }

                            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                                routeCanvasCard
                                routeDetailsCard
                            }
                        }

                        if let route = viewModel.selectedRoute {
                            hopsBreakdownCard(route: route)
                        }
                    }
                    .padding(theme.spacing.xl)
                }
            }
        }
        .background(theme.bgCanvas)
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Mapa cest (Direct P2P vs. Relay)")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)
                Text("Vizualizace přímého šifrovaného P2P tunelu a záložní trasy přes zero-knowledge Relay")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
            }
            Spacer()
            HStack(spacing: theme.spacing.sm) {
                PathBadge(.directP2P)
                PathBadge(.relay)
            }
        }
        .padding(.horizontal, theme.spacing.xl)
        .padding(.vertical, theme.spacing.lg)
        .background(theme.bgSurface)
    }

    private var deviceSelectorStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: theme.spacing.sm) {
                ForEach(viewModel.devices) { device in
                    let selected = viewModel.selectedDevice?.id == device.id
                    Button {
                        viewModel.selectDevice(device.id)
                    } label: {
                        HStack(spacing: 8) {
                            Circle()
                                .fill(device.routeMode == .directP2P ? theme.statusOnline : theme.accent)
                                .frame(width: 7, height: 7)
                            Text(device.name)
                                .font(APSSHTypography.mono(12, weight: selected ? .semibold : .medium))
                                .foregroundStyle(theme.textPrimary)
                            Text("\(device.rttMs) ms")
                                .font(APSSHTypography.mono(11, weight: .regular))
                                .foregroundStyle(theme.textMuted)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(
                            selected ? theme.bgSurface : theme.bgSubtle,
                            in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(
                                    selected ? (device.routeMode == .directP2P ? theme.statusOnline : theme.accent) : theme.borderSubtle,
                                    lineWidth: selected ? 1.5 : 1
                                )
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var routeCanvasCard: some View {
        let device = viewModel.selectedDevice
        let route = viewModel.selectedRoute
        let isP2P = route?.activeMode == .directP2P
        let directRtt = route?.directRttMs
        let relayRtt = route?.relayRttMs ?? device?.relayRttMs ?? 32
        let relayAddr = viewModel.gwState.address.isEmpty ? "relay.example.test:443" : viewModel.gwState.address

        return VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Topologie spojení") {
                if let device {
                    PathBadge(isP2P ? .directP2P : .relay, rttMs: device.rttMs)
                }
            }

            GeometryReader { geo in
                let width = max(geo.size.width, 360)
                let height: CGFloat = 290
                let localPos = CGPoint(x: 84, y: height * 0.62)
                let relayPos = CGPoint(x: width * 0.50, y: 54)
                let peerPos = CGPoint(x: width - 92, y: height * 0.62)

                ZStack {
                    Canvas { context, _ in
                        var relayPath = Path()
                        relayPath.move(to: CGPoint(x: localPos.x + 56, y: localPos.y - 12))
                        relayPath.addQuadCurve(
                            to: CGPoint(x: relayPos.x - 62, y: relayPos.y + 8),
                            control: CGPoint(x: (localPos.x + relayPos.x) * 0.45, y: relayPos.y + 18)
                        )
                        relayPath.move(to: CGPoint(x: relayPos.x + 62, y: relayPos.y + 8))
                        relayPath.addQuadCurve(
                            to: CGPoint(x: peerPos.x - 56, y: peerPos.y - 12),
                            control: CGPoint(x: (relayPos.x + peerPos.x) * 0.55, y: relayPos.y + 18)
                        )

                        context.stroke(
                            relayPath,
                            with: .color(isP2P ? theme.borderStrong : theme.accent),
                            style: StrokeStyle(lineWidth: isP2P ? 1.8 : 2.8, dash: [6, 5])
                        )

                        var directPath = Path()
                        directPath.move(to: CGPoint(x: localPos.x + 68, y: localPos.y))
                        directPath.addLine(to: CGPoint(x: peerPos.x - 68, y: peerPos.y))

                        if isP2P {
                            context.stroke(
                                directPath,
                                with: .color(theme.statusOnline.opacity(0.22)),
                                style: StrokeStyle(lineWidth: 9, lineCap: .round)
                            )
                            context.stroke(
                                directPath,
                                with: .color(theme.statusOnline),
                                style: StrokeStyle(lineWidth: 3.2, lineCap: .round)
                            )
                        } else {
                            context.stroke(
                                directPath,
                                with: .color(theme.borderSubtle),
                                style: StrokeStyle(lineWidth: 1.4, dash: [3, 6])
                            )
                        }
                    }

                    mapNodeView(
                        title: "AP Relay",
                        subtitle: relayAddr,
                        detail: "Relay · \(relayRtt) ms · TLS 1.3",
                        borderColor: isP2P ? theme.borderStrong : theme.accent,
                        accentTextColor: isP2P ? theme.textMuted : theme.accent,
                        highlighted: !isP2P
                    )
                    .position(relayPos)

                    mapNodeView(
                        title: localDeviceTitle,
                        subtitle: "realm \(viewModel.gwState.realm)",
                        detail: viewModel.gwState.enclaveReady ? "Secure Enclave" : "P-256 Klíč",
                        borderColor: theme.textPrimary,
                        accentTextColor: theme.textSecondary,
                        highlighted: false
                    )
                    .position(localPos)

                    mapNodeView(
                        title: device?.name ?? "Cílové zařízení",
                        subtitle: device?.endpoint ?? "",
                        detail: isP2P
                            ? "Direct P2P · \(directRtt ?? device?.rttMs ?? 0) ms"
                            : "Relay · \(relayRtt) ms",
                        borderColor: isP2P ? theme.statusOnline : theme.accent,
                        accentTextColor: isP2P ? theme.statusOnline : theme.accent,
                        highlighted: true
                    )
                    .position(peerPos)

                    Group {
                        if let directRtt, isP2P {
                            StatusPill("DIRECT P2P · \(directRtt) ms", tone: .online, showDot: true, monospaced: true)
                        } else {
                            StatusPill("Direct P2P nedostupná", tone: .offline, monospaced: true)
                        }
                    }
                    .position(x: width * 0.50, y: localPos.y + 22)
                }
            }
            .frame(height: 290)

            Text("Plná zelená linka = přímý šifrovaný UDP tunel (STUN hole punching). Přerušovaná linka = záložní cesta přes AP Relay.")
                .font(APSSHTypography.caption)
                .foregroundStyle(theme.textMuted)
        }
        .padding(theme.spacing.lg)
        .apCard()
    }

    private func mapNodeView(
        title: String,
        subtitle: String,
        detail: String,
        borderColor: Color,
        accentTextColor: Color,
        highlighted: Bool
    ) -> some View {
        VStack(spacing: 3) {
            Text(title)
                .font(APSSHTypography.mono(12, weight: .semibold))
                .foregroundStyle(theme.textPrimary)
                .lineLimit(1)
            Text(subtitle)
                .font(APSSHTypography.mono(10, weight: .regular))
                .foregroundStyle(theme.textMuted)
                .lineLimit(1)
            Text(detail)
                .font(APSSHTypography.mono(10.5, weight: .medium))
                .foregroundStyle(accentTextColor)
                .lineLimit(1)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .frame(width: 158)
        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                .strokeBorder(borderColor, lineWidth: highlighted ? 2 : 1.2)
        )
    }

    private var routeDetailsCard: some View {
        let device = viewModel.selectedDevice
        let route = viewModel.selectedRoute
        let isP2P = route?.activeMode == .directP2P

        return VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Detail vybrané cesty")

            if let device, let route {
                Text(device.name)
                    .font(APSSHTypography.mono(16, weight: .semibold))
                    .foregroundStyle(theme.textPrimary)

                PathBadge(isP2P ? .directP2P : .relay, rttMs: device.rttMs)

                Divider().overlay(theme.borderSubtle)

                detailRow(label: "NAT / Průchod", value: route.natDescription)
                detailRow(label: "Direct P2P RTT", value: route.directRttMs.map { "\($0) ms" } ?? "Nedostupné")
                detailRow(label: "Relay záloha", value: "\(route.relayRttMs) ms")
                detailRow(label: "Protokol", value: route.protocolSummary)
                detailRow(label: "Otisk peeru", value: device.fingerprint)

                Divider().overlay(theme.borderSubtle)

                VStack(spacing: 8) {
                    Button {
                        Task { await viewModel.toggleRouteMode(for: device.id) }
                    } label: {
                        Text(isP2P ? "Vynutit přepnutí na Relay" : "Zkusit upgrade na Direct P2P")
                            .font(.system(size: 12.5, weight: .semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .foregroundStyle(theme.onAccent)
                            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)

                    HStack(spacing: 8) {
                        Button {
                            Task { await viewModel.measureRoute(for: device.id) }
                        } label: {
                            Label("Změřit RTT", systemImage: "waveform.path.ecg")
                                .font(.system(size: 12, weight: .medium))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 7)
                                .foregroundStyle(theme.textPrimary)
                                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)

                        Button {
                            viewModel.openTerminal(for: device.id)
                        } label: {
                            Label("Terminál", systemImage: "terminal")
                                .font(.system(size: 12, weight: .medium))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 7)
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
            }
        }
        .padding(theme.spacing.lg)
        .apCard()
    }

    private func detailRow(label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .font(APSSHTypography.subheadline)
                .foregroundStyle(theme.textSecondary)
            Spacer(minLength: 8)
            Text(value)
                .font(APSSHTypography.mono(11.5, weight: .medium))
                .foregroundStyle(theme.textPrimary)
                .multilineTextAlignment(.trailing)
        }
    }

    private func hopsBreakdownCard(route: RouteInfo) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: theme.spacing.lg) {
                directHopsCard(route: route)
                relayHopsCard(route: route)
            }
            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                directHopsCard(route: route)
                relayHopsCard(route: route)
            }
        }
    }

    private func directHopsCard(route: RouteInfo) -> some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            SectionHeader("Přímá cesta (Direct P2P)") {
                if let rtt = route.directRttMs {
                    StatusPill("\(rtt) ms", tone: .online, monospaced: true)
                } else {
                    StatusPill("N/A", tone: .offline, monospaced: true)
                }
            }
            if route.directHops.isEmpty {
                Text("Přímý UDP tunel není pro tento NAT k dispozici — provoz automaticky používá šifrovaný Relay.")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
            } else {
                ForEach(Array(route.directHops.enumerated()), id: \.element.id) { index, hop in
                    hopRow(index: index + 1, hop: hop, accent: theme.statusOnline)
                }
            }
        }
        .padding(theme.spacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .apCard()
    }

    private func relayHopsCard(route: RouteInfo) -> some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            SectionHeader("Trasa přes Relay (skoky)") {
                StatusPill("\(route.relayRttMs) ms", tone: .accent, monospaced: true)
            }
            ForEach(Array(route.relayHops.enumerated()), id: \.element.id) { index, hop in
                hopRow(index: index + 1, hop: hop, accent: theme.accent)
            }
        }
        .padding(theme.spacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .apCard()
    }

    private func hopRow(index: Int, hop: RouteHop, accent: Color) -> some View {
        HStack(spacing: 10) {
            Text("\(index)")
                .font(APSSHTypography.mono(11, weight: .bold))
                .foregroundStyle(accent)
                .frame(width: 22, height: 22)
                .background(accent.opacity(0.14), in: Circle())

            VStack(alignment: .leading, spacing: 1) {
                Text(hop.label)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(theme.textPrimary)
                Text("\(hop.role) · \(hop.address)")
                    .font(APSSHTypography.mono(11, weight: .regular))
                    .foregroundStyle(theme.textMuted)
            }
            Spacer()
            Text(hop.rttMs == 0 ? "0 ms" : "+\(hop.rttMs) ms")
                .font(APSSHTypography.mono(11.5, weight: .medium))
                .foregroundStyle(theme.textSecondary)
        }
        .padding(.vertical, 4)
    }
}
