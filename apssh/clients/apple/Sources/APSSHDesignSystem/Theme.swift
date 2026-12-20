import SwiftUI

// MARK: - APSSH Design System (Varianta 2: Nordic Minimal a studiovy kontrast)
// Vrstva 2 trivrstve GUI abstrakce: semanticke tokeny, 4 klidne palety,
// surfaceAlpha, rozestupy, polomery a typografie.
// Vychozi rezim je Deep Graphite Dark (#121316) s Terakotou (#B8643B).
// Volitelny Svetly rezim je Soft Stone (tvrdy strop #EEEEEE, nula cistych #FFFFFF ploch).

public enum APSSHColorPalette: String, CaseIterable, Identifiable, Sendable, Equatable {
    case terracotta
    case nocturno
    case niceday
    case slate

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .terracotta: return "Grafit & Terakota"
        case .nocturno: return "Nocturno"
        case .niceday: return "Nice Day"
        case .slate: return "Břidlice"
        }
    }
}

public enum APSSHWallpaperKind: Sendable, Equatable {
    case outline
    case grid
    case custom(URL)
    case none
}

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
    public let palette: APSSHColorPalette
    public let surfaceAlpha: Double
    public let hexPalette: APSSHThemeHexPalette

    // Plochy a platno
    public let bgCanvas: Color
    public let bgSurface: Color
    public let bgSurfaceGlass: Color
    public let bgSubtle: Color
    public let bgHover: Color
    public let bgActive: Color
    public let bgCode: Color
    public let bgTerminal: Color

    // Ohraniceni (1px skandinavske vlasove linky)
    public let borderSubtle: Color
    public let borderStrong: Color
    public let borderFocus: Color

    // Texty
    public let textPrimary: Color
    public let textSecondary: Color
    public let textMuted: Color
    public let textInverse: Color
    public let onAccent: Color
    public let textTerminal: Color

    // Akcent
    public let accent: Color
    public let accentHover: Color
    public let accentSoft: Color
    public let accentBorder: Color

    // Funkcni stavove barvy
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

    // Rozestupy (4pt mrizka)
    public struct Spacing: Sendable {
        public let xs: CGFloat = 4
        public let sm: CGFloat = 8
        public let md: CGFloat = 12
        public let lg: CGFloat = 16
        public let xl: CGFloat = 20
        public let xxl: CGFloat = 24
        public let xxxl: CGFloat = 32
    }

    // Polomery zaobleni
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

    // MARK: - 4 klidne palety (Tmava i Svetla <= #EEEEEE, Nula #FFFFFF)

    public static func hexPalette(for palette: APSSHColorPalette, isDark: Bool) -> APSSHThemeHexPalette {
        switch (palette, isDark) {
        case (.terracotta, true):
            return APSSHThemeHexPalette(
                bgCanvas: 0x121316,
                bgSurface: 0x17181C,
                bgSubtle: 0x1F2127,
                bgHover: 0x252830,
                bgActive: 0x2B2F39,
                bgCode: 0x15171B,
                bgTerminal: 0x0B0C0F,
                borderSubtle: 0x262830,
                borderStrong: 0x363A45,
                borderFocus: 0xB8643B,
                textPrimary: 0xF4F4F5,
                textSecondary: 0xA1A1AA,
                textMuted: 0x767680,
                textInverse: 0x121316,
                onAccent: 0xF4F4F5,
                textTerminal: 0xE4E4E7,
                accent: 0xB8643B,
                accentHover: 0xCA7349,
                statusOnline: 0x5BB982,
                statusSleep: 0xD9A756,
                statusOffline: 0x9CA3AF,
                statusDanger: 0xD97777
            )

        case (.terracotta, false):
            return APSSHThemeHexPalette(
                bgCanvas: 0xE3E2DE,
                bgSurface: 0xEEEEEE,
                bgSubtle: 0xE8E7E3,
                bgHover: 0xDFDDD8,
                bgActive: 0xD8D6D0,
                bgCode: 0xE5E4DF,
                bgTerminal: 0x141519,
                borderSubtle: 0xCECBC3,
                borderStrong: 0xBCB8AE,
                borderFocus: 0x9E512D,
                textPrimary: 0x18181B,
                textSecondary: 0x4A4A52,
                textMuted: 0x66666E,
                textInverse: 0xEEEEEE,
                onAccent: 0xEEEEEE,
                textTerminal: 0xE4E4E7,
                accent: 0x9E512D,
                accentHover: 0x854223,
                statusOnline: 0x2F7D52,
                statusSleep: 0xA67526,
                statusOffline: 0x52525B,
                statusDanger: 0xB24646
            )

        case (.nocturno, true):
            return APSSHThemeHexPalette(
                bgCanvas: 0x0B1019,
                bgSurface: 0x121926,
                bgSubtle: 0x182233,
                bgHover: 0x1E2A3E,
                bgActive: 0x24334B,
                bgCode: 0x0E1520,
                bgTerminal: 0x070B12,
                borderSubtle: 0x222E44,
                borderStrong: 0x31415E,
                borderFocus: 0x5E84B5,
                textPrimary: 0xEFF3F8,
                textSecondary: 0x9BA8BC,
                textMuted: 0x6E7D94,
                textInverse: 0x0B1019,
                onAccent: 0xEFF3F8,
                textTerminal: 0xE2E8F0,
                accent: 0x5E84B5,
                accentHover: 0x7397C7,
                statusOnline: 0x5BB982,
                statusSleep: 0xD9A756,
                statusOffline: 0x8F9CAE,
                statusDanger: 0xD97777
            )

        case (.nocturno, false):
            return APSSHThemeHexPalette(
                bgCanvas: 0xDFE3E8,
                bgSurface: 0xEAECEE,
                bgSubtle: 0xE3E6EB,
                bgHover: 0xD8DDE3,
                bgActive: 0xCFD5DD,
                bgCode: 0xE1E5EA,
                bgTerminal: 0x101622,
                borderSubtle: 0xC5CCD4,
                borderStrong: 0xB3BCC7,
                borderFocus: 0x446896,
                textPrimary: 0x161B22,
                textSecondary: 0x4A5568,
                textMuted: 0x647082,
                textInverse: 0xEAECEE,
                onAccent: 0xEAECEE,
                textTerminal: 0xE2E8EE,
                accent: 0x446896,
                accentHover: 0x35547B,
                statusOnline: 0x2F7D52,
                statusSleep: 0xA67526,
                statusOffline: 0x5F6B7A,
                statusDanger: 0xB24646
            )

        case (.niceday, true):
            return APSSHThemeHexPalette(
                bgCanvas: 0x121714,
                bgSurface: 0x181F1B,
                bgSubtle: 0x1F2823,
                bgHover: 0x26312B,
                bgActive: 0x2D3A33,
                bgCode: 0x141B17,
                bgTerminal: 0x0B100D,
                borderSubtle: 0x2A362F,
                borderStrong: 0x394940,
                borderFocus: 0x5A8F70,
                textPrimary: 0xF1F3F0,
                textSecondary: 0xA2ADA6,
                textMuted: 0x75827A,
                textInverse: 0x121714,
                onAccent: 0xF1F3F0,
                textTerminal: 0xE5EAE6,
                accent: 0x5A8F70,
                accentHover: 0x6DA383,
                statusOnline: 0x5A8F70,
                statusSleep: 0xC2A152,
                statusOffline: 0x919C95,
                statusDanger: 0xD97777
            )

        case (.niceday, false):
            return APSSHThemeHexPalette(
                bgCanvas: 0xE2E1D9,
                bgSurface: 0xECEBE4,
                bgSubtle: 0xE6E5DD,
                bgHover: 0xDBD9D0,
                bgActive: 0xD2D0C5,
                bgCode: 0xE4E3DB,
                bgTerminal: 0x121714,
                borderSubtle: 0xC9C7BC,
                borderStrong: 0xB8B5A8,
                borderFocus: 0x497A5E,
                textPrimary: 0x191D1A,
                textSecondary: 0x4E5751,
                textMuted: 0x68726B,
                textInverse: 0xECEBE4,
                onAccent: 0xECEBE4,
                textTerminal: 0xE5EAE6,
                accent: 0x497A5E,
                accentHover: 0x3B664E,
                statusOnline: 0x497A5E,
                statusSleep: 0x9A7D34,
                statusOffline: 0x646B66,
                statusDanger: 0xB24646
            )

        case (.slate, true):
            return APSSHThemeHexPalette(
                bgCanvas: 0x131518,
                bgSurface: 0x1A1D21,
                bgSubtle: 0x21252B,
                bgHover: 0x282D34,
                bgActive: 0x2F353E,
                bgCode: 0x16191D,
                bgTerminal: 0x0C0E11,
                borderSubtle: 0x2C313A,
                borderStrong: 0x3C434E,
                borderFocus: 0x5C8A8E,
                textPrimary: 0xF1F3F4,
                textSecondary: 0x9FA7AD,
                textMuted: 0x737C83,
                textInverse: 0x131518,
                onAccent: 0xF1F3F4,
                textTerminal: 0xE4E8EA,
                accent: 0x5C8A8E,
                accentHover: 0x6FA0A4,
                statusOnline: 0x5BB982,
                statusSleep: 0xD9A756,
                statusOffline: 0x949DA4,
                statusDanger: 0xD97777
            )

        case (.slate, false):
            return APSSHThemeHexPalette(
                bgCanvas: 0xDFE3E3,
                bgSurface: 0xE9ECEC,
                bgSubtle: 0xE3E7E7,
                bgHover: 0xD8DDDD,
                bgActive: 0xCED4D4,
                bgCode: 0xE1E5E5,
                bgTerminal: 0x131618,
                borderSubtle: 0xC5CCCC,
                borderStrong: 0xB3BCBC,
                borderFocus: 0x426E72,
                textPrimary: 0x171B1C,
                textSecondary: 0x4B5557,
                textMuted: 0x647072,
                textInverse: 0xE9ECEC,
                onAccent: 0xE9ECEC,
                textTerminal: 0xE4E8EA,
                accent: 0x426E72,
                accentHover: 0x345A5D,
                statusOnline: 0x2F7D52,
                statusSleep: 0xA67526,
                statusOffline: 0x5F696B,
                statusDanger: 0xB24646
            )
        }
    }

    public init(palette: APSSHColorPalette = .terracotta, isDark: Bool = true, surfaceAlpha: Double = 0.90) {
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
        self.bgTerminal = Color(hex: hex.bgTerminal)

        self.borderSubtle = Color(hex: hex.borderSubtle)
        self.borderStrong = Color(hex: hex.borderStrong)
        self.borderFocus = Color(hex: hex.borderFocus)

        self.textPrimary = Color(hex: hex.textPrimary)
        self.textSecondary = Color(hex: hex.textSecondary)
        self.textMuted = Color(hex: hex.textMuted)
        self.textInverse = Color(hex: hex.textInverse)
        self.onAccent = Color(hex: hex.onAccent)
        self.textTerminal = Color(hex: hex.textTerminal)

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
    }

    // MARK: - Vychozi Tmava a Svetla predvolba (Terakota)

    public static let darkHex = hexPalette(for: .terracotta, isDark: true)
    public static let lightHex = hexPalette(for: .terracotta, isDark: false)

    public static let dark = APSSHTheme(palette: .terracotta, isDark: true, surfaceAlpha: 0.90)
    public static let light = APSSHTheme(palette: .terracotta, isDark: false, surfaceAlpha: 0.90)

    public static func forScheme(
        _ scheme: ColorScheme,
        palette: APSSHColorPalette = .terracotta,
        surfaceAlpha: Double = 0.90
    ) -> APSSHTheme {
        APSSHTheme(palette: palette, isDark: scheme == .dark, surfaceAlpha: surfaceAlpha)
    }
}

// MARK: - Typograficke konstanty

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

// MARK: - Integrace do SwiftUI Environment

private struct APSSHThemeKey: EnvironmentKey {
    static let defaultValue: APSSHTheme = .dark
}

public extension EnvironmentValues {
    var apsshTheme: APSSHTheme {
        get { self[APSSHThemeKey.self] }
        set { self[APSSHThemeKey.self] = newValue }
    }
}

// MARK: - Pomocny konstruktor Color z Hex

public extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        let red = Double((hex >> 16) & 0xFF) / 255.0
        let green = Double((hex >> 8) & 0xFF) / 255.0
        let blue = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: red, green: green, blue: blue, opacity: opacity)
    }
}
