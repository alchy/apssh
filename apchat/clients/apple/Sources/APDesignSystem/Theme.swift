import SwiftUI

// MARK: - AP Design System (Variant 2: Nordic Minimal & High-Contrast Studio)
// Layer 2 of the 3-layer GUI abstraction: semantic tokens, palette, spacing, radii & typography.
// Default mode is Deep Graphite Dark (#121316), with optional Muted Nordic Stone Light (#E3E2DE, max #EEEEEE).

public struct APTheme: Sendable {
    public let isDark: Bool

    // Surfaces & Canvas
    public let bgCanvas: Color
    public let bgSurface: Color
    public let bgSubtle: Color
    public let bgHover: Color
    public let bgActive: Color
    public let bgCode: Color

    // Borders (1px Scandinavian hairlines)
    public let borderSubtle: Color
    public let borderStrong: Color
    public let borderFocus: Color

    // Text
    public let textPrimary: Color
    public let textSecondary: Color
    public let textMuted: Color
    public let textInverse: Color

    // Copper / Terracotta Accent
    public let accent: Color
    public let accentHover: Color
    public let accentSoft: Color
    public let accentBorder: Color

    // Functional Status
    public let statusOnline: Color
    public let statusOnlineBg: Color
    public let statusOnlineBorder: Color

    public let statusSleep: Color
    public let statusSleepBg: Color
    public let statusSleepBorder: Color

    public let statusOffline: Color
    public let statusOfflineBg: Color
    public let statusOfflineBorder: Color

    public let statusDanger: Color
    public let statusDangerBg: Color
    public let statusDangerBorder: Color

    // Chat Bubbles
    public let bubbleOutBg: Color
    public let bubbleOutText: Color
    public let bubbleInBg: Color
    public let bubbleInText: Color

    // Spacing (4pt grid)
    public struct Spacing: Sendable {
        public let xs: CGFloat = 4
        public let sm: CGFloat = 8
        public let md: CGFloat = 12
        public let lg: CGFloat = 16
        public let xl: CGFloat = 20
        public let xxl: CGFloat = 24
        public let xxxl: CGFloat = 32
    }

    // Radii
    public struct Radii: Sendable {
        public let xs: CGFloat = 4
        public let sm: CGFloat = 6
        public let md: CGFloat = 10
        public let lg: CGFloat = 14
        public let xl: CGFloat = 20
        public let pill: CGFloat = 9999
    }

    public let spacing = Spacing()
    public let radii = Radii()

    // MARK: - Default Dark Theme (Deep Graphite Studio)
    public static let dark = APTheme(
        isDark: true,
        bgCanvas: Color(hex: 0x121316),
        bgSurface: Color(hex: 0x1B1D22),
        bgSubtle: Color(hex: 0x22252C),
        bgHover: Color(hex: 0x262932),
        bgActive: Color(hex: 0x2C303A),
        bgCode: Color(hex: 0x16181D),
        borderSubtle: Color(hex: 0x2A2D34),
        borderStrong: Color(hex: 0x383C46),
        borderFocus: Color(hex: 0xEA580C),
        textPrimary: Color(hex: 0xF4F4F5),
        textSecondary: Color(hex: 0xA1A1AA),
        textMuted: Color(hex: 0x71717A),
        textInverse: Color(hex: 0x0C0D10),
        accent: Color(hex: 0xEA580C),
        accentHover: Color(hex: 0xF97316),
        accentSoft: Color(hex: 0xEA580C).opacity(0.15),
        accentBorder: Color(hex: 0xEA580C).opacity(0.38),
        statusOnline: Color(hex: 0x22C55E),
        statusOnlineBg: Color(hex: 0x22C55E).opacity(0.13),
        statusOnlineBorder: Color(hex: 0x22C55E).opacity(0.30),
        statusSleep: Color(hex: 0xF59E0B),
        statusSleepBg: Color(hex: 0xF59E0B).opacity(0.14),
        statusSleepBorder: Color(hex: 0xF59E0B).opacity(0.32),
        statusOffline: Color(hex: 0xA1A1AA),
        statusOfflineBg: Color(hex: 0xA1A1AA).opacity(0.12),
        statusOfflineBorder: Color(hex: 0xA1A1AA).opacity(0.24),
        statusDanger: Color(hex: 0xF87171),
        statusDangerBg: Color(hex: 0xEF4444).opacity(0.15),
        statusDangerBorder: Color(hex: 0xF87171).opacity(0.32),
        bubbleOutBg: Color(hex: 0xEA580C),
        bubbleOutText: Color(hex: 0xFFFFFF),
        bubbleInBg: Color(hex: 0x1E2027),
        bubbleInText: Color(hex: 0xF4F4F5)
    )

    // MARK: - Optional Light Theme (Muted Nordic Stone — zero #FFFFFF, max #EEEEEE)
    public static let light = APTheme(
        isDark: false,
        bgCanvas: Color(hex: 0xE3E2DE),
        bgSurface: Color(hex: 0xEEEEEE),
        bgSubtle: Color(hex: 0xE8E7E3),
        bgHover: Color(hex: 0xDFDDD8),
        bgActive: Color(hex: 0xD8D5CE),
        bgCode: Color(hex: 0xE6E4DF),
        borderSubtle: Color(hex: 0xCECBC3),
        borderStrong: Color(hex: 0xBDB9AF),
        borderFocus: Color(hex: 0xC2410C),
        textPrimary: Color(hex: 0x18181B),
        textSecondary: Color(hex: 0x52525B),
        textMuted: Color(hex: 0x6B6B73),
        textInverse: Color(hex: 0xEEEEEE),
        accent: Color(hex: 0xC2410C),
        accentHover: Color(hex: 0x9A3412),
        accentSoft: Color(hex: 0xEDE0D8),
        accentBorder: Color(hex: 0xD9B29C),
        statusOnline: Color(hex: 0x15803D),
        statusOnlineBg: Color(hex: 0xDCEADF),
        statusOnlineBorder: Color(hex: 0xA7D3B4),
        statusSleep: Color(hex: 0xB45309),
        statusSleepBg: Color(hex: 0xEDE5D1),
        statusSleepBorder: Color(hex: 0xD9C089),
        statusOffline: Color(hex: 0x64646C),
        statusOfflineBg: Color(hex: 0xE2E1DD),
        statusOfflineBorder: Color(hex: 0xCBC8C0),
        statusDanger: Color(hex: 0xB91C1C),
        statusDangerBg: Color(hex: 0xEEDDDD),
        statusDangerBorder: Color(hex: 0xD8AAAA),
        bubbleOutBg: Color(hex: 0x18181B),
        bubbleOutText: Color(hex: 0xEEEEEE),
        bubbleInBg: Color(hex: 0xEEEEEE),
        bubbleInText: Color(hex: 0x18181B)
    )

    public static func forScheme(_ scheme: ColorScheme) -> APTheme {
        scheme == .dark ? .dark : .light
    }
}

// MARK: - Typography Helpers

public enum APTypography {
    public static let title: Font = .system(size: 18, weight: .semibold, design: .default)
    public static let headline: Font = .system(size: 14, weight: .semibold, design: .default)
    public static let body: Font = .system(size: 14, weight: .regular, design: .default)
    public static let subheadline: Font = .system(size: 12.5, weight: .regular, design: .default)
    public static let caption: Font = .system(size: 11.5, weight: .medium, design: .default)
    public static let kicker: Font = .system(size: 11, weight: .semibold, design: .default)

    public static func mono(_ size: CGFloat = 13, weight: Font.Weight = .medium) -> Font {
        .system(size: size, weight: weight, design: .monospaced).monospacedDigit()
    }
}

// MARK: - SwiftUI Environment Integration

private struct APThemeKey: EnvironmentKey {
    static let defaultValue: APTheme = .dark
}

public extension EnvironmentValues {
    var apTheme: APTheme {
        get { self[APThemeKey.self] }
        set { self[APThemeKey.self] = newValue }
    }
}

// MARK: - Color Hex Helper

public extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        let red = Double((hex >> 16) & 0xFF) / 255.0
        let green = Double((hex >> 8) & 0xFF) / 255.0
        let blue = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: red, green: green, blue: blue, opacity: opacity)
    }
}
