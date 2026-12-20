import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

// MARK: - APScrollableCopyId (Variant 2 Horizontally Scrollable 64-hex ID + Copy Gadget)

public struct APScrollableCopyId: View {
    @Environment(\.apTheme) private var theme
    @Environment(\.apLanguage) private var lang
    private let value: String
    private let label: String
    @State private var didCopy: Bool = false

    public init(_ value: String, label: String = "Device ID") {
        self.value = value
        self.label = label
    }

    public var body: some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: true) {
                Text(value.isEmpty ? "—" : value)
                    .font(APTypography.mono(11.5, weight: .medium))
                    .foregroundStyle(theme.textPrimary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .textSelection(.enabled)
                    .padding(.vertical, 2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if !value.isEmpty {
                Button {
                    copyToPasteboard(value)
                    didCopy = true
                    Task { @MainActor in
                        try? await Task.sleep(for: .seconds(2))
                        didCopy = false
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: didCopy ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 11, weight: .semibold))
                        Text(didCopy ? lang.tr("Zkopírováno", "Copied") : lang.tr("Kopírovat", "Copy"))
                            .font(.system(size: 11.5, weight: .semibold))
                    }
                    .foregroundStyle(didCopy ? theme.statusOnline : theme.textPrimary)
                    .padding(.horizontal, 9)
                    .frame(minHeight: 30)
                    .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(didCopy ? theme.statusOnlineBorder : theme.borderStrong, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(lang.tr("Kopírovat", "Copy")) \(label)")
            }
        }
        .padding(.leading, 10)
        .padding(.trailing, 7)
        .padding(.vertical, 6)
        .background(theme.bgCode, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(theme.borderSubtle, lineWidth: 1)
        )
    }

    private func copyToPasteboard(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = text
        #endif
    }
}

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
    @Environment(\.apLanguage) private var lang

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
                StatusPill(lang.tr("Sleep · nesleduje telefon", "Sleep · away from phone"), tone: .sleep, systemImage: "moon.fill")
            case .unavailable:
                StatusPill(lang.tr("Nedostupný", "Unavailable"), tone: .offline, systemImage: "circle.dashed")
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
                                .foregroundStyle(theme.bubbleOutText)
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
    private let repeatWeekdaysMask: UInt8
    private let onAccept: () -> Void
    private let onDecline: () -> Void
    private let onAcknowledge: () -> Void
    private let onSnooze: (() -> Void)?

    public init(
        senderName: String,
        fireAt: Date,
        text: String,
        state: ReminderDisplayState,
        repeatWeekdaysMask: UInt8 = 0,
        onAccept: @escaping () -> Void,
        onDecline: @escaping () -> Void,
        onAcknowledge: @escaping () -> Void,
        onSnooze: (() -> Void)? = nil
    ) {
        self.senderName = senderName
        self.fireAt = fireAt
        self.text = text
        self.state = state
        self.repeatWeekdaysMask = repeatWeekdaysMask
        self.onAccept = onAccept
        self.onDecline = onDecline
        self.onAcknowledge = onAcknowledge
        self.onSnooze = onSnooze
    }

    private var repeatSummary: String? {
        guard repeatWeekdaysMask != 0 else { return nil }
        let labels = ["Po", "Út", "St", "Čt", "Pá", "So", "Ne"]
        let active = labels.enumerated().compactMap { idx, label in
            (repeatWeekdaysMask & (1 << idx)) != 0 ? label : nil
        }
        return active.isEmpty ? nil : "🔁 " + active.joined(separator: " · ")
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
                        if let repeatSummary {
                            Text(repeatSummary)
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textSecondary)
                        }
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
                        .foregroundStyle(theme.bubbleOutText)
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
            HStack(spacing: theme.spacing.sm) {
                Button(action: onAcknowledge) {
                    Label("Potvrdit / Mám to ✓", systemImage: "checkmark.circle.fill")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(theme.bubbleOutText)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)

                if let onSnooze {
                    Button(action: onSnooze) {
                        Label("Odložit +5 min", systemImage: "clock.arrow.circlepath")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(theme.statusSleep)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(theme.statusSleepBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                    .strokeBorder(theme.statusSleepBorder, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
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

// MARK: - APWallpaperLayer (DRY Component #1)

public struct APWallpaperLayer<Content: View>: View {
    @Environment(\.apTheme) private var theme
    private let kind: APWallpaperKind
    private let content: Content

    public init(kind: APWallpaperKind = .outline, @ViewBuilder content: () -> Content) {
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
            APOutlineLogoWatermark()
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
            // Custom URL background falls back gracefully to subtle outline watermark in pure SwiftUI package
            APOutlineLogoWatermark()
                .stroke(theme.textPrimary.opacity(logoOpacity), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
                .frame(width: 220, height: 220)
                .accessibilityHidden(true)
        case .none:
            EmptyView()
        }
    }
}

/// Geometric vector representation of `ap-logo-final-outline.svg` used as default wallpaper watermark.
private struct APOutlineLogoWatermark: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let cx = rect.midX
        let cy = rect.midY
        let r = min(rect.width, rect.height) * 0.42

        // Outer hexagonal studio emblem
        for i in 0..<6 {
            let angle = (Double(i) * 60.0 - 90.0) * .pi / 180.0
            let pt = CGPoint(x: cx + r * CGFloat(cos(angle)), y: cy + r * CGFloat(sin(angle)))
            if i == 0 {
                path.move(to: pt)
            } else {
                path.addLine(to: pt)
            }
        }
        path.closeSubpath()

        // Inner stylized "AP" monogram lines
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

// MARK: - APGlobalVisibilityBar (DRY Component #2)

public struct APAlarmBadgeSummary: Sendable, Equatable {
    public let id: String
    public let fireAt: Date
    public let title: String
    public let isRinging: Bool

    public init(id: String, fireAt: Date, title: String, isRinging: Bool) {
        self.id = id
        self.fireAt = fireAt
        self.title = title
        self.isRinging = isRinging
    }
}

public struct APGlobalVisibilityBar: View {
    @Environment(\.apTheme) private var theme
    @Environment(\.apLanguage) private var lang
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let isInvisible: Bool
    private let isSleep: Bool
    private let nextActiveAlarm: APAlarmBadgeSummary?
    private let sectionTitle: String
    private let onToggleInvisible: () -> Void
    private let onOpenAlarm: () -> Void
    private let onToggleSleep: () -> Void

    @State private var blinkPhase: Bool = false

    public init(
        isInvisible: Bool,
        isSleep: Bool,
        nextActiveAlarm: APAlarmBadgeSummary? = nil,
        sectionTitle: String,
        onToggleInvisible: @escaping () -> Void,
        onOpenAlarm: @escaping () -> Void = {},
        onToggleSleep: @escaping () -> Void
    ) {
        self.isInvisible = isInvisible
        self.isSleep = isSleep
        self.nextActiveAlarm = nextActiveAlarm
        self.sectionTitle = sectionTitle
        self.onToggleInvisible = onToggleInvisible
        self.onOpenAlarm = onOpenAlarm
        self.onToggleSleep = onToggleSleep
    }

    public var body: some View {
        let barTintBg: Color = isInvisible
            ? theme.statusOfflineBg
            : (isSleep ? theme.statusSleepBg : theme.statusOnlineBg)
        let barTintBorder: Color = isInvisible
            ? theme.statusOfflineBorder
            : (isSleep ? theme.statusSleepBorder : theme.statusOnlineBorder)

        HStack(spacing: theme.spacing.sm) {
            // Vlevo: samostatne tlacitko Online/Skryty + chronologicky odznak budiku
            HStack(spacing: 6) {
                Button(action: onToggleInvisible) {
                    HStack(spacing: 6) {
                        Text(isInvisible ? "○" : "●")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(isInvisible ? theme.statusOffline : theme.statusOnline)
                        Text(isInvisible ? lang.tr("Skrytý", "Hidden") : "Online")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(isInvisible ? theme.textSecondary : theme.statusOnline)
                    }
                    .padding(.horizontal, 10)
                    .frame(minHeight: 36)
                    .background(
                        isInvisible ? theme.bgSubtle : theme.statusOnlineBg,
                        in: Capsule()
                    )
                    .overlay(
                        Capsule()
                            .strokeBorder(isInvisible ? theme.borderStrong : theme.statusOnlineBorder, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
                .help(isInvisible ? "Jste skrytí pro všechny kontakty (kliknutím přepnete na Online)" : "Online (kliknutím přepnete na Skrytý)")

                if let alarm = nextActiveAlarm {
                    Button(action: onOpenAlarm) {
                        HStack(spacing: 4) {
                            Text("⏰")
                                .font(.system(size: 11.5))
                            Text(alarm.fireAt, format: .dateTime.hour().minute())
                                .font(APTypography.mono(11.5, weight: .semibold))
                        }
                        .foregroundStyle(alarm.isRinging ? theme.statusDanger : theme.accent)
                        .padding(.horizontal, 9)
                        .frame(minHeight: 36)
                        .background(
                            alarm.isRinging
                                ? theme.statusDangerBg.opacity(reduceMotion ? 1.0 : (blinkPhase ? 1.0 : 0.45))
                                : theme.accentSoft,
                            in: Capsule()
                        )
                        .overlay(
                            Capsule()
                                .strokeBorder(
                                    alarm.isRinging ? theme.statusDangerBorder : theme.accentBorder,
                                    lineWidth: alarm.isRinging ? 1.5 : 1
                                )
                        )
                    }
                    .buttonStyle(.plain)
                    .help(alarm.isRinging ? "Vyzvání budík: \(alarm.title)" : "Nejbližší budík: \(alarm.title)")
                    .task(id: alarm.isRinging) {
                        guard alarm.isRinging, !reduceMotion else {
                            blinkPhase = true
                            return
                        }
                        while !Task.isCancelled {
                            withAnimation(.easeInOut(duration: 0.55)) {
                                blinkPhase.toggle()
                            }
                            try? await Task.sleep(for: .milliseconds(550))
                        }
                    }
                }
            }

            Spacer(minLength: 4)

            // Center: live section title (min-width: 0 + ellipsis)
            Text(sectionTitle.uppercased())
                .font(APTypography.kicker)
                .tracking(0.9)
                .foregroundStyle(theme.textSecondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(minWidth: 0)

            Spacer(minLength: 4)

            // Right: independent Sleep switch (never exposes an Invisible user)
            Button(action: onToggleSleep) {
                HStack(spacing: 5) {
                    Text("☾")
                        .font(.system(size: 11.5, weight: .semibold))
                    Text("Sleep")
                        .font(.system(size: 12, weight: isSleep ? .semibold : .medium))
                }
                .foregroundStyle(isSleep ? theme.statusSleep : theme.textSecondary)
                .padding(.horizontal, 10)
                .frame(minHeight: 36)
                .background(
                    isSleep ? theme.statusSleepBg : theme.bgSubtle,
                    in: Capsule()
                )
                .overlay(
                    Capsule()
                        .strokeBorder(isSleep ? theme.statusSleepBorder : theme.borderSubtle, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .help("Přepnout režim Sleep (nezávislý na režimu Skrytý)")
        }
        .padding(.horizontal, theme.spacing.md)
        .padding(.vertical, 5)
        .background(barTintBg)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(barTintBorder.opacity(0.6))
                .frame(height: 1)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Globální stav: \(isInvisible ? "Skrytý" : "Online"), Sleep: \(isSleep ? "Zapnuto" : "Vypnuto")")
    }
}

// MARK: - APBottomActionDock (DRY Component #4)

public enum APBottomActionDockLayout: Sendable, Equatable {
    case single
    case grid2
    case stack2
}

public struct APBottomDockAction {
    public let title: String
    public let systemImage: String?
    public let action: () -> Void

    public init(title: String, systemImage: String? = nil, action: @escaping () -> Void) {
        self.title = title
        self.systemImage = systemImage
        self.action = action
    }
}

public struct APBottomActionDock: View {
    @Environment(\.apTheme) private var theme

    private let primary: APBottomDockAction
    private let secondary: APBottomDockAction?
    private let layout: APBottomActionDockLayout

    public init(
        primary: APBottomDockAction,
        secondary: APBottomDockAction? = nil,
        layout: APBottomActionDockLayout = .single
    ) {
        self.primary = primary
        self.secondary = secondary
        self.layout = layout
    }

    public var body: some View {
        Group {
            switch layout {
            case .single:
                primaryButton(primary)
            case .grid2:
                HStack(spacing: theme.spacing.sm) {
                    if let secondary {
                        secondaryButton(secondary)
                    }
                    primaryButton(primary)
                }
            case .stack2:
                VStack(spacing: theme.spacing.sm) {
                    if let secondary {
                        secondaryButton(secondary)
                    }
                    primaryButton(primary)
                }
            }
        }
        .padding(.horizontal, theme.spacing.md)
        .padding(.vertical, theme.spacing.sm)
        .background(theme.bgSurfaceGlass)
        .overlay(alignment: .top) {
            Rectangle()
                .fill(theme.borderSubtle)
                .frame(height: 1)
        }
    }

    private func primaryButton(_ item: APBottomDockAction) -> some View {
        Button(action: item.action) {
            HStack(spacing: 6) {
                if let systemImage = item.systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: 13, weight: .semibold))
                }
                Text(item.title)
                    .font(.system(size: 13.5, weight: .semibold))
            }
            .foregroundStyle(theme.bubbleOutText)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func secondaryButton(_ item: APBottomDockAction) -> some View {
        Button(action: item.action) {
            HStack(spacing: 6) {
                if let systemImage = item.systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: 13, weight: .medium))
                }
                Text(item.title)
                    .font(.system(size: 13.5, weight: .medium))
            }
            .foregroundStyle(theme.textPrimary)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                    .strokeBorder(theme.borderStrong, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }
}
