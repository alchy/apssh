import SwiftUI

// MARK: - StatusPill

public enum StatusPillTone: Sendable {
    case online
    case sleep
    case offline
    case accent
    case danger
    case neutral
}

public struct StatusPill: View {
    @Environment(\.apTheme) private var theme

    private let text: String
    private let tone: StatusPillTone
    private let systemImage: String?
    private let showDot: Bool

    public init(
        _ text: String,
        tone: StatusPillTone = .neutral,
        systemImage: String? = nil,
        showDot: Bool = false
    ) {
        self.text = text
        self.tone = tone
        self.systemImage = systemImage
        self.showDot = showDot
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
                .font(.system(size: 11.5, weight: .medium))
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

// MARK: - PresenceBadge

public enum PresenceDisplayKind: Sendable, Equatable {
    case online
    case sleep
    case unavailable
}

public struct PresenceBadge: View {
    @Environment(\.apTheme) private var theme

    private let kind: PresenceDisplayKind
    private let compact: Bool

    public init(_ kind: PresenceDisplayKind, compact: Bool = false) {
        self.kind = kind
        self.compact = compact
    }

    public var body: some View {
        if compact {
            compactIndicator
        } else {
            switch kind {
            case .online:
                StatusPill("Online", tone: .online, showDot: true)
            case .sleep:
                StatusPill("Sleep · nesleduje telefon", tone: .sleep, systemImage: "moon.fill")
            case .unavailable:
                StatusPill("Nedostupný", tone: .offline, systemImage: "circle.dashed")
            }
        }
    }

    @ViewBuilder
    private var compactIndicator: some View {
        switch kind {
        case .online:
            Circle()
                .fill(theme.statusOnline)
                .frame(width: 8, height: 8)
                .help("Online")
        case .sleep:
            Image(systemName: "moon.fill")
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(theme.statusSleep)
                .help("Sleep – zprávy se doručují, uživatel nesleduje telefon")
        case .unavailable:
            Circle()
                .strokeBorder(theme.statusOffline, lineWidth: 1.25)
                .frame(width: 8, height: 8)
                .help("Nedostupný")
        }
    }
}

// MARK: - MonospaceCodeView

public struct MonospaceCodeView: View {
    @Environment(\.apTheme) private var theme

    private let code: String
    private let fontSize: CGFloat
    private let weight: Font.Weight
    private let highlighted: Bool

    public init(
        _ code: String,
        fontSize: CGFloat = 15,
        weight: Font.Weight = .semibold,
        highlighted: Bool = false
    ) {
        self.code = code
        self.fontSize = fontSize
        self.weight = weight
        self.highlighted = highlighted
    }

    public var body: some View {
        Text(code)
            .font(APTypography.mono(fontSize, weight: weight))
            .tracking(1.2)
            .foregroundStyle(highlighted ? theme.accent : theme.textPrimary)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(theme.bgCode, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    .strokeBorder(highlighted ? theme.accentBorder : theme.borderSubtle, lineWidth: 1)
            )
            .textSelection(.enabled)
    }
}

// MARK: - BigTransferCard (> 8 MB rate-limited attachment)

public struct BigTransferCard: View {
    @Environment(\.apTheme) private var theme

    private let filename: String
    private let sizeLabel: String
    private let etaLabel: String
    private let isMedia: Bool
    private let progress: Double?
    private let isCompleted: Bool
    private let failureMessage: String?
    private let onAccept: () -> Void

    public init(
        filename: String,
        sizeLabel: String,
        etaLabel: String,
        isMedia: Bool,
        progress: Double?,
        isCompleted: Bool,
        failureMessage: String? = nil,
        onAccept: @escaping () -> Void
    ) {
        self.filename = filename
        self.sizeLabel = sizeLabel
        self.etaLabel = etaLabel
        self.isMedia = isMedia
        self.progress = progress
        self.isCompleted = isCompleted
        self.failureMessage = failureMessage
        self.onAccept = onAccept
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            HStack(spacing: theme.spacing.sm) {
                ZStack {
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .fill(theme.accentSoft)
                        .frame(width: 38, height: 38)
                    Image(systemName: isMedia ? "waveform.circle.fill" : "doc.zipper")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(theme.accent)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(filename)
                        .font(APTypography.headline)
                        .foregroundStyle(theme.textPrimary)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(sizeLabel)
                            .font(APTypography.mono(11.5, weight: .medium))
                            .foregroundStyle(theme.textSecondary)
                        Text("·")
                            .foregroundStyle(theme.textMuted)
                        Text("Big Transfer > 8 MB")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.accent)
                    }
                }

                Spacer(minLength: 8)
            }

            if let failureMessage {
                VStack(alignment: .leading, spacing: theme.spacing.sm) {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(theme.statusDanger)
                        Text(failureMessage)
                            .font(APTypography.caption)
                            .foregroundStyle(theme.statusDanger)
                            .lineLimit(2)
                    }
                    HStack {
                        StatusPill("Přenos selhal", tone: .danger, systemImage: "xmark.circle.fill")
                        Spacer()
                        Button(action: onAccept) {
                            Label("Zkusit znovu", systemImage: "arrow.clockwise")
                                .font(.system(size: 12, weight: .semibold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .foregroundStyle(theme.textPrimary)
                                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.borderStrong, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }
            } else if let progress {
                VStack(alignment: .leading, spacing: 4) {
                    ProgressView(value: progress)
                        .tint(theme.accent)
                    HStack {
                        Text("\(Int(progress * 100)) %")
                            .font(APTypography.mono(11.5, weight: .medium))
                            .foregroundStyle(theme.textSecondary)
                        Spacer()
                        Text("ETA \(etaLabel)")
                            .font(APTypography.mono(11.5, weight: .medium))
                            .foregroundStyle(theme.textSecondary)
                    }
                }
            } else {
                HStack(spacing: theme.spacing.sm) {
                    Label("ETA \(etaLabel)", systemImage: "clock")
                        .font(APTypography.mono(11.5, weight: .medium))
                        .foregroundStyle(theme.textSecondary)

                    Spacer()

                    if isCompleted {
                        StatusPill("Staženo · SHA-256 OK", tone: .online, systemImage: "checkmark.shield.fill")
                    } else {
                        Button(action: onAccept) {
                            Label("Přijmout / Stáhnout", systemImage: "arrow.down.circle.fill")
                                .font(.system(size: 12.5, weight: .semibold))
                                .padding(.horizontal, 11)
                                .padding(.vertical, 6)
                                .foregroundStyle(.white)
                                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .padding(theme.spacing.md)
        .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                .strokeBorder(theme.borderSubtle, lineWidth: 1)
        )
    }
}

// MARK: - ReminderCard (Timed Reminder / Alarm)

public enum ReminderDisplayState: Sendable, Equatable {
    case pending
    case accepted
    case declined
    case ringing
    case acknowledged
}

public struct ReminderCard: View {
    @Environment(\.apTheme) private var theme

    private let senderName: String
    private let fireAt: Date
    private let text: String
    private let state: ReminderDisplayState
    private let onAccept: () -> Void
    private let onDecline: () -> Void
    private let onAcknowledge: () -> Void

    public init(
        senderName: String,
        fireAt: Date,
        text: String,
        state: ReminderDisplayState,
        onAccept: @escaping () -> Void,
        onDecline: @escaping () -> Void,
        onAcknowledge: @escaping () -> Void
    ) {
        self.senderName = senderName
        self.fireAt = fireAt
        self.text = text
        self.state = state
        self.onAccept = onAccept
        self.onDecline = onDecline
        self.onAcknowledge = onAcknowledge
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            HStack(spacing: theme.spacing.sm) {
                ZStack {
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .fill(state == .ringing ? theme.statusSleepBg : theme.accentSoft)
                        .frame(width: 34, height: 34)
                    Image(systemName: state == .ringing ? "alarm.waves.left.and.right.fill" : "alarm.fill")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(state == .ringing ? theme.statusSleep : theme.accent)
                }

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Připomínka · \(senderName)")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                        if state == .ringing {
                            StatusPill("Vyzvání", tone: .sleep, showDot: true)
                        }
                    }
                    HStack(spacing: 6) {
                        Text(fireAt, style: .date)
                            .font(APTypography.mono(12, weight: .semibold))
                            .foregroundStyle(theme.textPrimary)
                        Text("·")
                            .foregroundStyle(theme.textMuted)
                        Text(fireAt, style: .time)
                            .font(APTypography.mono(12, weight: .bold))
                            .foregroundStyle(theme.accent)
                    }
                }

                Spacer(minLength: 8)
            }

            Text(text)
                .font(APTypography.body)
                .foregroundStyle(theme.textPrimary)

            actionRow
        }
        .padding(theme.spacing.md)
        .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                .strokeBorder(state == .ringing ? theme.statusSleepBorder : theme.borderSubtle, lineWidth: 1)
        )
    }

    @ViewBuilder
    private var actionRow: some View {
        switch state {
        case .pending:
            HStack(spacing: theme.spacing.sm) {
                Button(action: onAccept) {
                    Label("Přijmout budík", systemImage: "alarm.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)

                Button(action: onDecline) {
                    Text("Odmítnout")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(theme.textSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)

                Spacer()
            }
        case .ringing:
            HStack {
                Button(action: onAcknowledge) {
                    Label("Potvrdit / Mám to ✓", systemImage: "checkmark.circle.fill")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
                Spacer()
            }
        case .accepted:
            HStack {
                StatusPill("Budík naplánován", tone: .online, systemImage: "alarm.fill")
                Spacer()
                Button(action: onAcknowledge) {
                    Text("Mám to ✓")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(theme.textPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        case .declined:
            StatusPill("Odmítnuto", tone: .offline, systemImage: "xmark.circle")
        case .acknowledged:
            StatusPill("Potvrzeno · Mám to ✓", tone: .online, systemImage: "checkmark.seal.fill")
        }
    }
}

// MARK: - SectionHeader

public struct SectionHeader<Trailing: View>: View {
    @Environment(\.apTheme) private var theme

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
                .font(APTypography.kicker)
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
    @Environment(\.apTheme) private var theme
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
