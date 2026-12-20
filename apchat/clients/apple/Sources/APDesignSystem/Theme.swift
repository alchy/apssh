import SwiftUI

// MARK: - AP Design System (Variant 2: Nordic Minimal & High-Contrast Studio)
// Layer 2 of the 3-layer GUI abstraction: semantic tokens, 4 calm palettes,
// surfaceAlpha, spacing, radii & typography.
// Default mode is Deep Graphite Dark (#121316) with Terracotta (#B8643B),
// combinable with Light mode (strictly <= #EEEEEE, zero #FFFFFF).

public enum APColorPalette: String, CaseIterable, Identifiable, Sendable, Equatable {
    case terracotta
    case nocturno
    case niceday
    case slate

    public var id: String { rawValue }

    public var title: String {
        localizedTitle(in: .cs)
    }

    public func localizedTitle(in lang: APLanguage) -> String {
        switch self {
        case .terracotta: return lang.tr("Grafit & Terakota", "Graphite & Terracotta")
        case .nocturno: return "Nocturno"
        case .niceday: return "Nice Day"
        case .slate: return lang.tr("Břidlice", "Slate")
        }
    }

    public func localizedSubtitle(in lang: APLanguage) -> String {
        switch self {
        case .terracotta: return lang.tr("Výchozí · klidná měď", "Default · calm clay")
        case .nocturno: return lang.tr("Noční modro-černá", "Night blue-black")
        case .niceday: return lang.tr("Tlumená šalvěj & okr", "Muted sage & ochre")
        case .slate: return lang.tr("Klidný tmavý petrol", "Calm dark petrol")
        }
    }

    public var swatchHexes: [UInt32] {
        switch self {
        case .terracotta: return [0x121316, 0xB8643B, 0x5BB982]
        case .nocturno: return [0x0B1019, 0x5E84B5, 0x25334C]
        case .niceday: return [0x121714, 0x5A8F70, 0xC2A152]
        case .slate: return [0x131518, 0x5C8A8E, 0x2E363E]
        }
    }
}

public enum APWallpaperKind: Sendable, Equatable {
    case outline
    case grid
    case custom(URL)
    case none
}

public struct APThemeHexPalette: Sendable, Equatable {
    public let bgCanvas: UInt32
    public let bgSurface: UInt32
    public let bgSubtle: UInt32
    public let bgHover: UInt32
    public let bgActive: UInt32
    public let bgCode: UInt32

    public let borderSubtle: UInt32
    public let borderStrong: UInt32
    public let borderFocus: UInt32

    public let textPrimary: UInt32
    public let textSecondary: UInt32
    public let textMuted: UInt32
    public let textInverse: UInt32

    public let accent: UInt32
    public let accentHover: UInt32

    public let statusOnline: UInt32
    public let statusSleep: UInt32
    public let statusOffline: UInt32
    public let statusDanger: UInt32

    public let bubbleOutBg: UInt32
    public let bubbleOutText: UInt32
    public let bubbleInBg: UInt32
    public let bubbleInText: UInt32

    public var allHexValues: [UInt32] {
        [
            bgCanvas, bgSurface, bgSubtle, bgHover, bgActive, bgCode,
            borderSubtle, borderStrong, borderFocus,
            textPrimary, textSecondary, textMuted, textInverse,
            accent, accentHover,
            statusOnline, statusSleep, statusOffline, statusDanger,
            bubbleOutBg, bubbleOutText, bubbleInBg, bubbleInText
        ]
    }
}

public struct APTheme: Sendable {
    public let isDark: Bool
    public let palette: APColorPalette
    public let surfaceAlpha: Double
    public let hexPalette: APThemeHexPalette

    // Surfaces & Canvas
    public let bgCanvas: Color
    public let bgSurface: Color
    public let bgSurfaceGlass: Color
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

    // Palette Accent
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

    public static let darkSurfaceAlphaRange: ClosedRange<Double> = 0.72...1.0
    public static let lightSurfaceAlphaRange: ClosedRange<Double> = 0.80...1.0

    public static func clampSurfaceAlpha(_ alpha: Double, isDark: Bool) -> Double {
        let range = isDark ? darkSurfaceAlphaRange : lightSurfaceAlphaRange
        return min(max(alpha, range.lowerBound), range.upperBound)
    }

    // MARK: - Hex Palettes (4 Calm Palettes x Dark / Light <= #EEEEEE)

    public static func hexPalette(for palette: APColorPalette, isDark: Bool) -> APThemeHexPalette {
        switch (palette, isDark) {
        case (.terracotta, true):
            return APThemeHexPalette(
                bgCanvas: 0x121316,
                bgSurface: 0x17181C,
                bgSubtle: 0x1F2127,
                bgHover: 0x252830,
                bgActive: 0x2B2F39,
                bgCode: 0x15171B,
                borderSubtle: 0x262830,
                borderStrong: 0x363A45,
                borderFocus: 0xB8643B,
                textPrimary: 0xF4F4F5,
                textSecondary: 0xA1A1AA,
                textMuted: 0x767680,
                textInverse: 0x121316,
                accent: 0xB8643B,
                accentHover: 0xCA7349,
                statusOnline: 0x5BB982,
                statusSleep: 0xD9A756,
                statusOffline: 0x9CA3AF,
                statusDanger: 0xD97777,
                bubbleOutBg: 0xB8643B,
                bubbleOutText: 0xF4F4F5,
                bubbleInBg: 0x1E2027,
                bubbleInText: 0xF4F4F5
            )

        case (.terracotta, false):
            return APThemeHexPalette(
                bgCanvas: 0xE3E2DE,
                bgSurface: 0xEEEEEE,
                bgSubtle: 0xE8E7E3,
                bgHover: 0xDFDDD8,
                bgActive: 0xD8D5CE,
                bgCode: 0xE6E4DF,
                borderSubtle: 0xCECBC3,
                borderStrong: 0xBDB9AF,
                borderFocus: 0x9E512D,
                textPrimary: 0x18181B,
                textSecondary: 0x52525B,
                textMuted: 0x6B6B73,
                textInverse: 0xEEEEEE,
                accent: 0x9E512D,
                accentHover: 0x854223,
                statusOnline: 0x2F7D52,
                statusSleep: 0xA67526,
                statusOffline: 0x64646C,
                statusDanger: 0xB24646,
                bubbleOutBg: 0x9E512D,
                bubbleOutText: 0xEEEEEE,
                bubbleInBg: 0xEEEEEE,
                bubbleInText: 0x18181B
            )

        case (.nocturno, true):
            return APThemeHexPalette(
                bgCanvas: 0x0B1019,
                bgSurface: 0x121926,
                bgSubtle: 0x182233,
                bgHover: 0x1E2A3E,
                bgActive: 0x24334B,
                bgCode: 0x0E1520,
                borderSubtle: 0x222E44,
                borderStrong: 0x31415E,
                borderFocus: 0x5E84B5,
                textPrimary: 0xEFF3F8,
                textSecondary: 0x9BA8BC,
                textMuted: 0x6E7D94,
                textInverse: 0x0B1019,
                accent: 0x5E84B5,
                accentHover: 0x7397C7,
                statusOnline: 0x5BB982,
                statusSleep: 0xD9A756,
                statusOffline: 0x8F9CAE,
                statusDanger: 0xD97777,
                bubbleOutBg: 0x5E84B5,
                bubbleOutText: 0xEFF3F8,
                bubbleInBg: 0x172131,
                bubbleInText: 0xEFF3F8
            )

        case (.nocturno, false):
            return APThemeHexPalette(
                bgCanvas: 0xDFE3E8,
                bgSurface: 0xEAECEE,
                bgSubtle: 0xE3E6EB,
                bgHover: 0xD8DDE3,
                bgActive: 0xCFD5DD,
                bgCode: 0xE1E5EA,
                borderSubtle: 0xC5CCD4,
                borderStrong: 0xB3BCC7,
                borderFocus: 0x446896,
                textPrimary: 0x161B22,
                textSecondary: 0x4A5568,
                textMuted: 0x647082,
                textInverse: 0xEAECEE,
                accent: 0x446896,
                accentHover: 0x35547B,
                statusOnline: 0x2F7D52,
                statusSleep: 0xA67526,
                statusOffline: 0x5F6B7A,
                statusDanger: 0xB24646,
                bubbleOutBg: 0x446896,
                bubbleOutText: 0xEAECEE,
                bubbleInBg: 0xEAECEE,
                bubbleInText: 0x161B22
            )

        case (.niceday, true):
            return APThemeHexPalette(
                bgCanvas: 0x121714,
                bgSurface: 0x181F1B,
                bgSubtle: 0x1F2823,
                bgHover: 0x26312B,
                bgActive: 0x2D3A33,
                bgCode: 0x141B17,
                borderSubtle: 0x2A362F,
                borderStrong: 0x394940,
                borderFocus: 0x5A8F70,
                textPrimary: 0xF1F3F0,
                textSecondary: 0xA2ADA6,
                textMuted: 0x75827A,
                textInverse: 0x121714,
                accent: 0x5A8F70,
                accentHover: 0x6DA383,
                statusOnline: 0x5A8F70,
                statusSleep: 0xC2A152,
                statusOffline: 0x919C95,
                statusDanger: 0xD97777,
                bubbleOutBg: 0x5A8F70,
                bubbleOutText: 0xF1F3F0,
                bubbleInBg: 0x1D2621,
                bubbleInText: 0xF1F3F0
            )

        case (.niceday, false):
            return APThemeHexPalette(
                bgCanvas: 0xE2E1D9,
                bgSurface: 0xECEBE4,
                bgSubtle: 0xE6E5DD,
                bgHover: 0xDBD9D0,
                bgActive: 0xD2D0C5,
                bgCode: 0xE4E3DB,
                borderSubtle: 0xC9C7BC,
                borderStrong: 0xB8B5A8,
                borderFocus: 0x497A5E,
                textPrimary: 0x191D1A,
                textSecondary: 0x4E5751,
                textMuted: 0x68726B,
                textInverse: 0xECEBE4,
                accent: 0x497A5E,
                accentHover: 0x3B664E,
                statusOnline: 0x497A5E,
                statusSleep: 0x9A7D34,
                statusOffline: 0x646B66,
                statusDanger: 0xB24646,
                bubbleOutBg: 0x497A5E,
                bubbleOutText: 0xECEBE4,
                bubbleInBg: 0xECEBE4,
                bubbleInText: 0x191D1A
            )

        case (.slate, true):
            return APThemeHexPalette(
                bgCanvas: 0x131518,
                bgSurface: 0x1A1D21,
                bgSubtle: 0x21252B,
                bgHover: 0x282D34,
                bgActive: 0x2F353E,
                bgCode: 0x16191D,
                borderSubtle: 0x2C313A,
                borderStrong: 0x3C434E,
                borderFocus: 0x5C8A8E,
                textPrimary: 0xF1F3F4,
                textSecondary: 0x9FA7AD,
                textMuted: 0x737C83,
                textInverse: 0x131518,
                accent: 0x5C8A8E,
                accentHover: 0x6FA0A4,
                statusOnline: 0x5BB982,
                statusSleep: 0xD9A756,
                statusOffline: 0x949DA4,
                statusDanger: 0xD97777,
                bubbleOutBg: 0x5C8A8E,
                bubbleOutText: 0xF1F3F4,
                bubbleInBg: 0x1F2329,
                bubbleInText: 0xF1F3F4
            )

        case (.slate, false):
            return APThemeHexPalette(
                bgCanvas: 0xDFE3E3,
                bgSurface: 0xE9ECEC,
                bgSubtle: 0xE3E7E7,
                bgHover: 0xD8DDDD,
                bgActive: 0xCED4D4,
                bgCode: 0xE1E5E5,
                borderSubtle: 0xC5CCCC,
                borderStrong: 0xB3BCBC,
                borderFocus: 0x426E72,
                textPrimary: 0x171B1C,
                textSecondary: 0x4B5557,
                textMuted: 0x647072,
                textInverse: 0xE9ECEC,
                accent: 0x426E72,
                accentHover: 0x345A5D,
                statusOnline: 0x2F7D52,
                statusSleep: 0xA67526,
                statusOffline: 0x5F696B,
                statusDanger: 0xB24646,
                bubbleOutBg: 0x426E72,
                bubbleOutText: 0xE9ECEC,
                bubbleInBg: 0xE9ECEC,
                bubbleInText: 0x171B1C
            )
        }
    }

    public init(palette: APColorPalette = .terracotta, isDark: Bool = true, surfaceAlpha: Double = 0.90) {
        let clampedAlpha = Self.clampSurfaceAlpha(surfaceAlpha, isDark: isDark)
        let hex = Self.hexPalette(for: palette, isDark: isDark)

        self.isDark = isDark
        self.palette = palette
        self.surfaceAlpha = clampedAlpha
        self.hexPalette = hex

        self.bgCanvas = Color(hex: hex.bgCanvas)
        self.bgSurface = Color(hex: hex.bgSurface)
        self.bgSurfaceGlass = Color(hex: hex.bgSurface, opacity: clampedAlpha)
        self.bgSubtle = Color(hex: hex.bgSubtle)
        self.bgHover = Color(hex: hex.bgHover)
        self.bgActive = Color(hex: hex.bgActive)
        self.bgCode = Color(hex: hex.bgCode)

        self.borderSubtle = Color(hex: hex.borderSubtle)
        self.borderStrong = Color(hex: hex.borderStrong)
        self.borderFocus = Color(hex: hex.borderFocus)

        self.textPrimary = Color(hex: hex.textPrimary)
        self.textSecondary = Color(hex: hex.textSecondary)
        self.textMuted = Color(hex: hex.textMuted)
        self.textInverse = Color(hex: hex.textInverse)

        self.accent = Color(hex: hex.accent)
        self.accentHover = Color(hex: hex.accentHover)
        self.accentSoft = Color(hex: hex.accent, opacity: isDark ? 0.16 : 0.14)
        self.accentBorder = Color(hex: hex.accent, opacity: isDark ? 0.38 : 0.34)

        self.statusOnline = Color(hex: hex.statusOnline)
        self.statusOnlineBg = Color(hex: hex.statusOnline, opacity: isDark ? 0.14 : 0.12)
        self.statusOnlineBorder = Color(hex: hex.statusOnline, opacity: isDark ? 0.32 : 0.30)

        self.statusSleep = Color(hex: hex.statusSleep)
        self.statusSleepBg = Color(hex: hex.statusSleep, opacity: isDark ? 0.15 : 0.13)
        self.statusSleepBorder = Color(hex: hex.statusSleep, opacity: isDark ? 0.34 : 0.32)

        self.statusOffline = Color(hex: hex.statusOffline)
        self.statusOfflineBg = Color(hex: hex.statusOffline, opacity: isDark ? 0.12 : 0.11)
        self.statusOfflineBorder = Color(hex: hex.statusOffline, opacity: isDark ? 0.24 : 0.25)

        self.statusDanger = Color(hex: hex.statusDanger)
        self.statusDangerBg = Color(hex: hex.statusDanger, opacity: isDark ? 0.16 : 0.13)
        self.statusDangerBorder = Color(hex: hex.statusDanger, opacity: isDark ? 0.34 : 0.32)

        self.bubbleOutBg = Color(hex: hex.bubbleOutBg)
        self.bubbleOutText = Color(hex: hex.bubbleOutText)
        self.bubbleInBg = Color(hex: hex.bubbleInBg)
        self.bubbleInText = Color(hex: hex.bubbleInText)
    }

    // MARK: - Default Dark & Light Presets (Terracotta)

    public static let dark = APTheme(palette: .terracotta, isDark: true, surfaceAlpha: 0.90)
    public static let light = APTheme(palette: .terracotta, isDark: false, surfaceAlpha: 0.90)

    public static func forScheme(
        _ scheme: ColorScheme,
        palette: APColorPalette = .terracotta,
        surfaceAlpha: Double = 0.90
    ) -> APTheme {
        APTheme(palette: palette, isDark: scheme == .dark, surfaceAlpha: surfaceAlpha)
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
