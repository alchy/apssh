import SwiftUI

// MARK: - APSSH Design System (Variant 2: Nordic Minimal & High-Contrast Studio)
// Layer 2 of the 3-layer GUI abstraction: semantic tokens, palette, spacing, radii & typography.
// Default mode is Deep Graphite Dark (#121316).
// Optional Light mode is Soft Stone (hard ceiling #EEEEEE, zero pure #FFFFFF surfaces).

public struct APSSHThemeHexPalette: Sendable, Equatable {
    public let bgCanvas: UInt32
    public let bgSurface: UInt32
    public let bgSubtle: UInt32
    public let bgHover: UInt32
    public let bgActive: UInt32
    public let bgCode: UInt32
    public let bgTerminal: UInt32

    public let borderSubtle: UInt32
    public let borderStrong: UInt32
    public let borderFocus: UInt32

    public let textPrimary: UInt32
    public let textSecondary: UInt32
    public let textMuted: UInt32
    public let textInverse: UInt32
    public let onAccent: UInt32
    public let textTerminal: UInt32

    public let accent: UInt32
    public let accentHover: UInt32
    public let statusOnline: UInt32
    public let statusSleep: UInt32
    public let statusOffline: UInt32
    public let statusDanger: UInt32

    public var allHexValues: [UInt32] {
        [
            bgCanvas, bgSurface, bgSubtle, bgHover, bgActive, bgCode, bgTerminal,
            borderSubtle, borderStrong, borderFocus,
            textPrimary, textSecondary, textMuted, textInverse, onAccent, textTerminal,
            accent, accentHover, statusOnline, statusSleep, statusOffline, statusDanger
        ]
    }
}

public struct APSSHTheme: Sendable {
    public let isDark: Bool
    public let hexPalette: APSSHThemeHexPalette

    // Surfaces & Canvas
    public let bgCanvas: Color
    public let bgSurface: Color
    public let bgSubtle: Color
    public let bgHover: Color
    public let bgActive: Color
    public let bgCode: Color
    public let bgTerminal: Color

    // Borders (1px Scandinavian hairlines)
    public let borderSubtle: Color
    public let borderStrong: Color
    public let borderFocus: Color

    // Text
    public let textPrimary: Color
    public let textSecondary: Color
    public let textMuted: Color
    public let textInverse: Color
    public let onAccent: Color
    public let textTerminal: Color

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

    // Radii — Crisp Scandinavian geometry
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
    public static let darkHex = APSSHThemeHexPalette(
        bgCanvas: 0x121316,
        bgSurface: 0x1B1D22,
        bgSubtle: 0x22252C,
        bgHover: 0x262932,
        bgActive: 0x2C303A,
        bgCode: 0x16181D,
        bgTerminal: 0x0B0C0F,
        borderSubtle: 0x2A2D34,
        borderStrong: 0x383C46,
        borderFocus: 0xEA580C,
        textPrimary: 0xF4F4F5,
        textSecondary: 0xA1A1AA,
        textMuted: 0x71717A,
        textInverse: 0x0C0D10,
        onAccent: 0xF4F4F5,
        textTerminal: 0xE4E4E7,
        accent: 0xEA580C,
        accentHover: 0xF97316,
        statusOnline: 0x22C55E,
        statusSleep: 0xF59E0B,
        statusOffline: 0xA1A1AA,
        statusDanger: 0xF87171
    )

    public static let dark = APSSHTheme(
        isDark: true,
        hexPalette: darkHex,
        bgCanvas: Color(hex: darkHex.bgCanvas),
        bgSurface: Color(hex: darkHex.bgSurface),
        bgSubtle: Color(hex: darkHex.bgSubtle),
        bgHover: Color(hex: darkHex.bgHover),
        bgActive: Color(hex: darkHex.bgActive),
        bgCode: Color(hex: darkHex.bgCode),
        bgTerminal: Color(hex: darkHex.bgTerminal),
        borderSubtle: Color(hex: darkHex.borderSubtle),
        borderStrong: Color(hex: darkHex.borderStrong),
        borderFocus: Color(hex: darkHex.borderFocus),
        textPrimary: Color(hex: darkHex.textPrimary),
        textSecondary: Color(hex: darkHex.textSecondary),
        textMuted: Color(hex: darkHex.textMuted),
        textInverse: Color(hex: darkHex.textInverse),
        onAccent: Color(hex: darkHex.onAccent),
        textTerminal: Color(hex: darkHex.textTerminal),
        accent: Color(hex: darkHex.accent),
        accentHover: Color(hex: darkHex.accentHover),
        accentSoft: Color(hex: darkHex.accent).opacity(0.15),
        accentBorder: Color(hex: darkHex.accent).opacity(0.38),
        statusOnline: Color(hex: darkHex.statusOnline),
        statusOnlineBg: Color(hex: darkHex.statusOnline).opacity(0.13),
        statusOnlineBorder: Color(hex: darkHex.statusOnline).opacity(0.30),
        statusSleep: Color(hex: darkHex.statusSleep),
        statusSleepBg: Color(hex: darkHex.statusSleep).opacity(0.14),
        statusSleepBorder: Color(hex: darkHex.statusSleep).opacity(0.32),
        statusOffline: Color(hex: darkHex.statusOffline),
        statusOfflineBg: Color(hex: darkHex.statusOffline).opacity(0.12),
        statusOfflineBorder: Color(hex: darkHex.statusOffline).opacity(0.24),
        statusDanger: Color(hex: darkHex.statusDanger),
        statusDangerBg: Color(hex: 0xEF4444).opacity(0.15),
        statusDangerBorder: Color(hex: darkHex.statusDanger).opacity(0.32)
    )

    // MARK: - Optional Light Theme (Muted Nordic Stone — zero #FFFFFF, max #EEEEEE)
    public static let lightHex = APSSHThemeHexPalette(
        bgCanvas: 0xE3E2DE,
        bgSurface: 0xEEEEEE,
        bgSubtle: 0xE8E7E3,
        bgHover: 0xDFDDD8,
        bgActive: 0xD8D6D0,
        bgCode: 0xE5E4DF,
        bgTerminal: 0x141519,
        borderSubtle: 0xCECBC3,
        borderStrong: 0xBCB8AE,
        borderFocus: 0xC2410C,
        textPrimary: 0x18181B,
        textSecondary: 0x4A4A52,
        textMuted: 0x66666E,
        textInverse: 0xEEEEEE,
        onAccent: 0xEEEEEE,
        textTerminal: 0xE4E4E7,
        accent: 0xC2410C,
        accentHover: 0x9A3412,
        statusOnline: 0x15803D,
        statusSleep: 0xB45309,
        statusOffline: 0x52525B,
        statusDanger: 0xB91C1C
    )

    public static let light = APSSHTheme(
        isDark: false,
        hexPalette: lightHex,
        bgCanvas: Color(hex: lightHex.bgCanvas),
        bgSurface: Color(hex: lightHex.bgSurface),
        bgSubtle: Color(hex: lightHex.bgSubtle),
        bgHover: Color(hex: lightHex.bgHover),
        bgActive: Color(hex: lightHex.bgActive),
        bgCode: Color(hex: lightHex.bgCode),
        bgTerminal: Color(hex: lightHex.bgTerminal),
        borderSubtle: Color(hex: lightHex.borderSubtle),
        borderStrong: Color(hex: lightHex.borderStrong),
        borderFocus: Color(hex: lightHex.borderFocus),
        textPrimary: Color(hex: lightHex.textPrimary),
        textSecondary: Color(hex: lightHex.textSecondary),
        textMuted: Color(hex: lightHex.textMuted),
        textInverse: Color(hex: lightHex.textInverse),
        onAccent: Color(hex: lightHex.onAccent),
        textTerminal: Color(hex: lightHex.textTerminal),
        accent: Color(hex: lightHex.accent),
        accentHover: Color(hex: lightHex.accentHover),
        accentSoft: Color(hex: 0xEADFD8),
        accentBorder: Color(hex: 0xD9B6A3),
        statusOnline: Color(hex: lightHex.statusOnline),
        statusOnlineBg: Color(hex: 0xDCE8DF),
        statusOnlineBorder: Color(hex: 0xB3CEBA),
        statusSleep: Color(hex: lightHex.statusSleep),
        statusSleepBg: Color(hex: 0xEAE1CE),
        statusSleepBorder: Color(hex: 0xD4C19B),
        statusOffline: Color(hex: lightHex.statusOffline),
        statusOfflineBg: Color(hex: 0xE0DFDB),
        statusOfflineBorder: Color(hex: 0xC9C7C0),
        statusDanger: Color(hex: lightHex.statusDanger),
        statusDangerBg: Color(hex: 0xEBDADA),
        statusDangerBorder: Color(hex: 0xD6B2B2)
    )

    public static func forScheme(_ scheme: ColorScheme) -> APSSHTheme {
        scheme == .dark ? .dark : .light
    }
}

// MARK: - Typography Helpers

public enum APSSHTypography {
    public static let title: Font = .system(size: 18, weight: .semibold, design: .default)
    public static let headline: Font = .system(size: 14, weight: .semibold, design: .default)
    public static let body: Font = .system(size: 13.5, weight: .regular, design: .default)
    public static let subheadline: Font = .system(size: 12.5, weight: .regular, design: .default)
    public static let caption: Font = .system(size: 11.5, weight: .medium, design: .default)
    public static let kicker: Font = .system(size: 11, weight: .semibold, design: .default)

    public static func mono(_ size: CGFloat = 12.5, weight: Font.Weight = .medium) -> Font {
        .system(size: size, weight: weight, design: .monospaced).monospacedDigit()
    }
}

// MARK: - SwiftUI Environment Integration

private struct APSSHThemeKey: EnvironmentKey {
    static let defaultValue: APSSHTheme = .dark
}

public extension EnvironmentValues {
    var apsshTheme: APSSHTheme {
        get { self[APSSHThemeKey.self] }
        set { self[APSSHThemeKey.self] = newValue }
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
