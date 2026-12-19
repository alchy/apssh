import SwiftUI

// MARK: - StatusPill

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

// MARK: - PathBadge (Direct P2P green vs. Relay copper/neutral)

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

// MARK: - MonospaceView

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

// MARK: - SectionHeader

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

// MARK: - Card Modifier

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
