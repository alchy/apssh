import SwiftUI

// MARK: - StatusPill (Stavovy odznak)

public enum StatusPillTone: Sendable, Equatable {
    case online
    case sleep
    case offline
    case accent
    case danger
    case neutral
}

public struct StatusPill: View {
    @Environment(\.apsshTheme) private var theme

    private let text: String
    private let tone: StatusPillTone
    private let systemImage: String?
    private let showDot: Bool
    private let monospaced: Bool

    public init(
        _ text: String,
        tone: StatusPillTone = .neutral,
        systemImage: String? = nil,
        showDot: Bool = false,
        monospaced: Bool = false
    ) {
        self.text = text
        self.tone = tone
        self.systemImage = systemImage
        self.showDot = showDot
        self.monospaced = monospaced
    }

    public var body: some View {
        let palette = colors
        HStack(spacing: 5) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.system(size: 10.5, weight: .semibold))
            } else if showDot {
                Circle()
                    .fill(palette.fg)
                    .frame(width: 6.5, height: 6.5)
            }
            Text(text)
                .font(monospaced ? APSSHTypography.mono(11.5, weight: .medium) : .system(size: 11.5, weight: .medium))
                .lineLimit(1)
        }
        .foregroundStyle(palette.fg)
        .padding(.horizontal, 9)
        .padding(.vertical, 3.5)
        .background(palette.bg, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(palette.border, lineWidth: 1)
        )
    }

    private var colors: (fg: Color, bg: Color, border: Color) {
        switch tone {
        case .online:
            return (theme.statusOnline, theme.statusOnlineBg, theme.statusOnlineBorder)
        case .sleep:
            return (theme.statusSleep, theme.statusSleepBg, theme.statusSleepBorder)
        case .offline:
            return (theme.statusOffline, theme.statusOfflineBg, theme.statusOfflineBorder)
        case .accent:
            return (theme.accent, theme.accentSoft, theme.accentBorder)
        case .danger:
            return (theme.statusDanger, theme.statusDangerBg, theme.statusDangerBorder)
        case .neutral:
            return (theme.textSecondary, theme.bgSubtle, theme.borderSubtle)
        }
    }
}

// MARK: - PathBadge (Direct P2P zelena vs. Relay medena/neutralni)

public enum PathBadgeKind: Sendable, Equatable {
    case directP2P
    case relay
}

public struct PathBadge: View {
    private let kind: PathBadgeKind
    private let rttMs: Int?
    private let neutralRelay: Bool

    public init(_ kind: PathBadgeKind, rttMs: Int? = nil, neutralRelay: Bool = false) {
        self.kind = kind
        self.rttMs = rttMs
        self.neutralRelay = neutralRelay
    }

    public var body: some View {
        switch kind {
        case .directP2P:
            let label = rttMs.map { "Direct P2P · \($0) ms" } ?? "Direct P2P"
            StatusPill(label, tone: .online, showDot: true, monospaced: rttMs != nil)
        case .relay:
            let label = rttMs.map { "Relay · \($0) ms" } ?? "Relay"
            StatusPill(
                label,
                tone: neutralRelay ? .neutral : .accent,
                showDot: true,
                monospaced: rttMs != nil
            )
        }
    }
}

// MARK: - MonospaceView (Neproporcionalni kodovy blok)

public struct MonospaceView: View {
    @Environment(\.apsshTheme) private var theme

    private let text: String
    private let fontSize: CGFloat
    private let weight: Font.Weight
    private let highlighted: Bool
    private let framed: Bool

    public init(
        _ text: String,
        fontSize: CGFloat = 12.5,
        weight: Font.Weight = .medium,
        highlighted: Bool = false,
        framed: Bool = true
    ) {
        self.text = text
        self.fontSize = fontSize
        self.weight = weight
        self.highlighted = highlighted
        self.framed = framed
    }

    public var body: some View {
        let base = Text(text)
            .font(APSSHTypography.mono(fontSize, weight: weight))
            .foregroundStyle(highlighted ? theme.accent : theme.textPrimary)
            .textSelection(.enabled)

        if framed {
            base
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(
                    theme.bgCode,
                    in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(highlighted ? theme.accentBorder : theme.borderSubtle, lineWidth: 1)
                )
        } else {
            base
        }
    }
}

// MARK: - SectionHeader (Nadpis sekce)

public struct SectionHeader<Trailing: View>: View {
    @Environment(\.apsshTheme) private var theme

    private let title: String
    private let trailing: Trailing

    public init(_ title: String, @ViewBuilder trailing: () -> Trailing) {
        self.title = title
        self.trailing = trailing()
    }

    public init(_ title: String) where Trailing == EmptyView {
        self.title = title
        self.trailing = EmptyView()
    }

    public var body: some View {
        HStack(spacing: theme.spacing.sm) {
            Text(title.uppercased())
                .font(APSSHTypography.kicker)
                .tracking(0.9)
                .foregroundStyle(theme.textMuted)
            Spacer()
            trailing
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Modifikator karty

public struct APCardModifier: ViewModifier {
    @Environment(\.apsshTheme) private var theme
    private let subtle: Bool

    public init(subtle: Bool = false) {
        self.subtle = subtle
    }

    public func body(content: Content) -> some View {
        content
            .background(
                subtle ? theme.bgSubtle : theme.bgSurface,
                in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                    .strokeBorder(theme.borderSubtle, lineWidth: 1)
            )
    }
}

public extension View {
    func apCard(subtle: Bool = false) -> some View {
        modifier(APCardModifier(subtle: subtle))
    }
}

// MARK: - APSSHWallpaperLayer (DRY komponenta tapety)

public struct APSSHWallpaperLayer<Content: View>: View {
    @Environment(\.apsshTheme) private var theme
    private let kind: APSSHWallpaperKind
    private let content: Content

    public init(kind: APSSHWallpaperKind = .outline, @ViewBuilder content: () -> Content) {
        self.kind = kind
        self.content = content()
    }

    public var body: some View {
        ZStack {
            theme.bgCanvas.ignoresSafeArea()
            wallpaperBackground
                .allowsHitTesting(false)
                .ignoresSafeArea()
            content
        }
    }

    @ViewBuilder
    private var wallpaperBackground: some View {
        let logoOpacity = theme.isDark ? 0.065 : 0.07
        switch kind {
        case .outline:
            APSSHOutlineLogoWatermark()
                .stroke(theme.textPrimary.opacity(logoOpacity), style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                .frame(width: 260, height: 260)
                .accessibilityHidden(true)
        case .grid:
            Canvas { context, size in
                let step: CGFloat = 28
                var path = Path()
                var x: CGFloat = 0
                while x <= size.width {
                    path.move(to: CGPoint(x: x, y: 0))
                    path.addLine(to: CGPoint(x: x, y: size.height))
                    x += step
                }
                var y: CGFloat = 0
                while y <= size.height {
                    path.move(to: CGPoint(x: 0, y: y))
                    path.addLine(to: CGPoint(x: size.width, y: y))
                    y += step
                }
                context.stroke(path, with: .color(theme.textPrimary.opacity(theme.isDark ? 0.04 : 0.05)), lineWidth: 0.75)
            }
            .accessibilityHidden(true)
        case .custom:
            APSSHOutlineLogoWatermark()
                .stroke(theme.textPrimary.opacity(logoOpacity), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
                .frame(width: 220, height: 220)
                .accessibilityHidden(true)
        case .none:
            EmptyView()
        }
    }
}

private struct APSSHOutlineLogoWatermark: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let cx = rect.midX
        let cy = rect.midY
        let r = min(rect.width, rect.height) * 0.42

        for i in 0..<6 {
            let angle = (Double(i) * 60.0 - 90.0) * .pi / 180.0
            let pt = CGPoint(x: cx + r * CGFloat(cos(angle)), y: cy + r * CGFloat(sin(angle)))
            if i == 0 { path.move(to: pt) } else { path.addLine(to: pt) }
        }
        path.closeSubpath()

        let innerW = r * 0.48
        let innerH = r * 0.46
        path.move(to: CGPoint(x: cx - innerW * 0.85, y: cy + innerH * 0.55))
        path.addLine(to: CGPoint(x: cx - innerW * 0.25, y: cy - innerH * 0.55))
        path.addLine(to: CGPoint(x: cx + innerW * 0.20, y: cy + innerH * 0.55))
        path.move(to: CGPoint(x: cx - innerW * 0.62, y: cy + innerH * 0.12))
        path.addLine(to: CGPoint(x: cx + innerW * 0.02, y: cy + innerH * 0.12))

        path.move(to: CGPoint(x: cx + innerW * 0.35, y: cy + innerH * 0.55))
        path.addLine(to: CGPoint(x: cx + innerW * 0.35, y: cy - innerH * 0.55))
        path.addLine(to: CGPoint(x: cx + innerW * 0.78, y: cy - innerH * 0.55))
        path.addLine(to: CGPoint(x: cx + innerW * 0.88, y: cy - innerH * 0.25))
        path.addLine(to: CGPoint(x: cx + innerW * 0.78, y: cy + innerH * 0.02))
        path.addLine(to: CGPoint(x: cx + innerW * 0.35, y: cy + innerH * 0.02))

        return path
    }
}
