using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace APChat.App.DesignSystem;

public enum APThemeMode
{
    Dark,
    Light
}

public enum APColorPalette
{
    Terracotta,
    Nocturno,
    NiceDay,
    Slate
}

public enum APWallpaperKind
{
    Outline,
    Grid,
    None
}

public sealed record APPaletteTokens(
    Color BgCanvas,
    Color BgSurface,
    Color BgSubtle,
    Color BgHover,
    Color BorderSubtle,
    Color BorderStrong,
    Color TextPrimary,
    Color TextSecondary,
    Color TextMuted,
    Color OnAccent,
    Color Accent,
    Color AccentSoft,
    Color AccentBorder,
    Color StatusOnline,
    Color StatusSleep,
    Color StatusOffline,
    Color StatusDanger,
    Color StatusDangerBg,
    Color BubbleOutBg,
    Color BubbleInBg,
    Color NotepadBg,
    Color NotepadRule);

/// <summary>
/// Single source of truth for Variant 2 ("Nordic Minimal & High-Contrast Studio") tokens across
/// Dark (default #121316) and Light (hard ceiling #EEEEEE, zero pure white) for all 4 calm palettes.
/// </summary>
public sealed class APThemeManager
{
    public const double MinSurfaceAlphaDark = 0.72;
    public const double MinSurfaceAlphaLight = 0.80;
    public const double MaxSurfaceAlpha = 1.00;

    private readonly ResourceDictionary _resources;

    public APThemeMode Mode { get; private set; } = APThemeMode.Dark;
    public APColorPalette Palette { get; private set; } = APColorPalette.Terracotta;
    public APWallpaperKind WallpaperKind { get; private set; } = APWallpaperKind.Outline;
    public double SurfaceAlpha { get; private set; } = 0.90;
    public APPaletteTokens CurrentTokens { get; private set; }

    public event EventHandler? ThemeChanged;

    public APThemeManager(ResourceDictionary resources)
    {
        _resources = resources;
        CurrentTokens = ResolveTokens(Mode, Palette);
    }

    public double WallpaperLogoOpacity => Mode == APThemeMode.Dark ? 0.065 : 0.07;

    public void Apply(APThemeMode mode, APColorPalette palette, double surfaceAlpha, APWallpaperKind? wallpaperKind = null)
    {
        Mode = mode;
        Palette = palette;
        if (wallpaperKind.HasValue)
        {
            WallpaperKind = wallpaperKind.Value;
        }

        double minAlpha = mode == APThemeMode.Dark ? MinSurfaceAlphaDark : MinSurfaceAlphaLight;
        SurfaceAlpha = Math.Clamp(surfaceAlpha, minAlpha, MaxSurfaceAlpha);

        CurrentTokens = ResolveTokens(mode, palette);
        ApplyToResources(CurrentTokens, SurfaceAlpha);
        ThemeChanged?.Invoke(this, EventArgs.Empty);
    }

    public static APPaletteTokens ResolveTokens(APThemeMode mode, APColorPalette palette)
    {
        return (mode, palette) switch
        {
            (APThemeMode.Dark, APColorPalette.Terracotta) => new(
                BgCanvas: Hex(0x12, 0x13, 0x16),
                BgSurface: Hex(0x17, 0x18, 0x1C),
                BgSubtle: Hex(0x1C, 0x1E, 0x24),
                BgHover: Hex(0x23, 0x26, 0x2E),
                BorderSubtle: Hex(0x26, 0x28, 0x30),
                BorderStrong: Hex(0x34, 0x37, 0x42),
                TextPrimary: Hex(0xF4, 0xF4, 0xF5),
                TextSecondary: Hex(0xA1, 0xA1, 0xAA),
                TextMuted: Hex(0x71, 0x71, 0x7A),
                OnAccent: Hex(0xF4, 0xF4, 0xF5),
                Accent: Hex(0xB8, 0x64, 0x3B),
                AccentSoft: Hex(0x24, 0xB8, 0x64, 0x3B),
                AccentBorder: Hex(0x57, 0xB8, 0x64, 0x3B),
                StatusOnline: Hex(0x5B, 0xB9, 0x82),
                StatusSleep: Hex(0xD9, 0xA7, 0x56),
                StatusOffline: Hex(0xA1, 0xA1, 0xAA),
                StatusDanger: Hex(0xD9, 0x77, 0x77),
                StatusDangerBg: Hex(0x1C, 0xD9, 0x77, 0x77),
                BubbleOutBg: Hex(0x2A, 0x22, 0x1F),
                BubbleInBg: Hex(0x1B, 0x1D, 0x24),
                NotepadBg: Hex(0x15, 0x16, 0x1B),
                NotepadRule: Hex(0x23, 0x25, 0x2E)),

            (APThemeMode.Light, APColorPalette.Terracotta) => new(
                BgCanvas: Hex(0xE3, 0xE2, 0xDE),
                BgSurface: Hex(0xEE, 0xEE, 0xEE),
                BgSubtle: Hex(0xE8, 0xE7, 0xE3),
                BgHover: Hex(0xDF, 0xDD, 0xD8),
                BorderSubtle: Hex(0xCE, 0xCB, 0xC3),
                BorderStrong: Hex(0xBC, 0xB8, 0xAE),
                TextPrimary: Hex(0x18, 0x18, 0x1B),
                TextSecondary: Hex(0x4A, 0x4A, 0x52),
                TextMuted: Hex(0x66, 0x66, 0x6E),
                OnAccent: Hex(0xEE, 0xEE, 0xEE),
                Accent: Hex(0x9E, 0x51, 0x2D),
                AccentSoft: Hex(0xE5, 0xDC, 0xD6),
                AccentBorder: Hex(0xCB, 0xB8, 0xAC),
                StatusOnline: Hex(0x16, 0x65, 0x34),
                StatusSleep: Hex(0x92, 0x40, 0x0E),
                StatusOffline: Hex(0x52, 0x52, 0x5B),
                StatusDanger: Hex(0x99, 0x1B, 0x1B),
                StatusDangerBg: Hex(0xEB, 0xDA, 0xDA),
                BubbleOutBg: Hex(0xE2, 0xD8, 0xD1),
                BubbleInBg: Hex(0xEE, 0xEE, 0xEE),
                NotepadBg: Hex(0xEE, 0xEE, 0xEE),
                NotepadRule: Hex(0xD6, 0xD3, 0xCB)),

            (APThemeMode.Dark, APColorPalette.Nocturno) => new(
                BgCanvas: Hex(0x0B, 0x10, 0x19),
                BgSurface: Hex(0x12, 0x19, 0x26),
                BgSubtle: Hex(0x18, 0x21, 0x32),
                BgHover: Hex(0x1E, 0x29, 0x3D),
                BorderSubtle: Hex(0x20, 0x2D, 0x42),
                BorderStrong: Hex(0x2E, 0x40, 0x5C),
                TextPrimary: Hex(0xF4, 0xF4, 0xF5),
                TextSecondary: Hex(0xA1, 0xA1, 0xAA),
                TextMuted: Hex(0x71, 0x71, 0x7A),
                OnAccent: Hex(0xF4, 0xF4, 0xF5),
                Accent: Hex(0x5E, 0x84, 0xB5),
                AccentSoft: Hex(0x29, 0x5E, 0x84, 0xB5),
                AccentBorder: Hex(0x5C, 0x5E, 0x84, 0xB5),
                StatusOnline: Hex(0x5B, 0xB9, 0x82),
                StatusSleep: Hex(0xD9, 0xA7, 0x56),
                StatusOffline: Hex(0xA1, 0xA1, 0xAA),
                StatusDanger: Hex(0xD9, 0x77, 0x77),
                StatusDangerBg: Hex(0x1C, 0xD9, 0x77, 0x77),
                BubbleOutBg: Hex(0x17, 0x23, 0x36),
                BubbleInBg: Hex(0x13, 0x1B, 0x29),
                NotepadBg: Hex(0x10, 0x17, 0x23),
                NotepadRule: Hex(0x1E, 0x2A, 0x3F)),

            (APThemeMode.Light, APColorPalette.Nocturno) => new(
                BgCanvas: Hex(0xDF, 0xE4, 0xEA),
                BgSurface: Hex(0xEA, 0xEC, 0xEE),
                BgSubtle: Hex(0xE3, 0xE7, 0xEC),
                BgHover: Hex(0xD8, 0xDE, 0xE6),
                BorderSubtle: Hex(0xC2, 0xCB, 0xD6),
                BorderStrong: Hex(0xAA, 0xB6, 0xC5),
                TextPrimary: Hex(0x18, 0x18, 0x1B),
                TextSecondary: Hex(0x4A, 0x4A, 0x52),
                TextMuted: Hex(0x66, 0x66, 0x6E),
                OnAccent: Hex(0xEE, 0xEE, 0xEE),
                Accent: Hex(0x44, 0x68, 0x96),
                AccentSoft: Hex(0xD6, 0xDF, 0xEB),
                AccentBorder: Hex(0xAE, 0xC0, 0xD7),
                StatusOnline: Hex(0x16, 0x65, 0x34),
                StatusSleep: Hex(0x92, 0x40, 0x0E),
                StatusOffline: Hex(0x52, 0x52, 0x5B),
                StatusDanger: Hex(0x99, 0x1B, 0x1B),
                StatusDangerBg: Hex(0xEB, 0xDA, 0xDA),
                BubbleOutBg: Hex(0xD5, 0xDF, 0xEB),
                BubbleInBg: Hex(0xEA, 0xEC, 0xEE),
                NotepadBg: Hex(0xEA, 0xEC, 0xEE),
                NotepadRule: Hex(0xCD, 0xD4, 0xDE)),

            (APThemeMode.Dark, APColorPalette.NiceDay) => new(
                BgCanvas: Hex(0x12, 0x17, 0x14),
                BgSurface: Hex(0x18, 0x1F, 0x1B),
                BgSubtle: Hex(0x1F, 0x28, 0x23),
                BgHover: Hex(0x26, 0x31, 0x2B),
                BorderSubtle: Hex(0x28, 0x35, 0x2D),
                BorderStrong: Hex(0x37, 0x48, 0x3E),
                TextPrimary: Hex(0xF4, 0xF4, 0xF5),
                TextSecondary: Hex(0xA1, 0xA1, 0xAA),
                TextMuted: Hex(0x71, 0x71, 0x7A),
                OnAccent: Hex(0xF4, 0xF4, 0xF5),
                Accent: Hex(0x5A, 0x8F, 0x70),
                AccentSoft: Hex(0x29, 0x5A, 0x8F, 0x70),
                AccentBorder: Hex(0x5C, 0x5A, 0x8F, 0x70),
                StatusOnline: Hex(0x5B, 0xB9, 0x82),
                StatusSleep: Hex(0xC2, 0xA1, 0x52),
                StatusOffline: Hex(0xA1, 0xA1, 0xAA),
                StatusDanger: Hex(0xD9, 0x77, 0x77),
                StatusDangerBg: Hex(0x1C, 0xD9, 0x77, 0x77),
                BubbleOutBg: Hex(0x1F, 0x2C, 0x24),
                BubbleInBg: Hex(0x19, 0x21, 0x1C),
                NotepadBg: Hex(0x15, 0x1C, 0x18),
                NotepadRule: Hex(0x25, 0x31, 0x2A)),

            (APThemeMode.Light, APColorPalette.NiceDay) => new(
                BgCanvas: Hex(0xE2, 0xE1, 0xD8),
                BgSurface: Hex(0xEC, 0xEB, 0xE4),
                BgSubtle: Hex(0xE6, 0xE5, 0xDC),
                BgHover: Hex(0xDC, 0xDA, 0xCE),
                BorderSubtle: Hex(0xC9, 0xC7, 0xB9),
                BorderStrong: Hex(0xB6, 0xB3, 0xA2),
                TextPrimary: Hex(0x18, 0x18, 0x1B),
                TextSecondary: Hex(0x4A, 0x4A, 0x52),
                TextMuted: Hex(0x66, 0x66, 0x6E),
                OnAccent: Hex(0xEE, 0xEE, 0xEE),
                Accent: Hex(0x49, 0x7A, 0x5E),
                AccentSoft: Hex(0xDB, 0xE5, 0xDD),
                AccentBorder: Hex(0xB5, 0xCB, 0xB9),
                StatusOnline: Hex(0x16, 0x65, 0x34),
                StatusSleep: Hex(0x9A, 0x7D, 0x34),
                StatusOffline: Hex(0x52, 0x52, 0x5B),
                StatusDanger: Hex(0x99, 0x1B, 0x1B),
                StatusDangerBg: Hex(0xEB, 0xDA, 0xDA),
                BubbleOutBg: Hex(0xE2, 0xE5, 0xD7),
                BubbleInBg: Hex(0xEC, 0xEB, 0xE4),
                NotepadBg: Hex(0xEC, 0xEB, 0xE4),
                NotepadRule: Hex(0xD3, 0xD1, 0xC3)),

            (APThemeMode.Dark, APColorPalette.Slate) => new(
                BgCanvas: Hex(0x13, 0x15, 0x18),
                BgSurface: Hex(0x18, 0x1C, 0x20),
                BgSubtle: Hex(0x1F, 0x24, 0x29),
                BgHover: Hex(0x26, 0x2C, 0x33),
                BorderSubtle: Hex(0x28, 0x30, 0x37),
                BorderStrong: Hex(0x37, 0x43, 0x4D),
                TextPrimary: Hex(0xF4, 0xF4, 0xF5),
                TextSecondary: Hex(0xA1, 0xA1, 0xAA),
                TextMuted: Hex(0x71, 0x71, 0x7A),
                OnAccent: Hex(0xF4, 0xF4, 0xF5),
                Accent: Hex(0x5C, 0x8A, 0x8E),
                AccentSoft: Hex(0x29, 0x5C, 0x8A, 0x8E),
                AccentBorder: Hex(0x5C, 0x5C, 0x8A, 0x8E),
                StatusOnline: Hex(0x5B, 0xB9, 0x82),
                StatusSleep: Hex(0xD9, 0xA7, 0x56),
                StatusOffline: Hex(0xA1, 0xA1, 0xAA),
                StatusDanger: Hex(0xD9, 0x77, 0x77),
                StatusDangerBg: Hex(0x1C, 0xD9, 0x77, 0x77),
                BubbleOutBg: Hex(0x1B, 0x28, 0x2B),
                BubbleInBg: Hex(0x19, 0x1E, 0x22),
                NotepadBg: Hex(0x16, 0x1A, 0x1E),
                NotepadRule: Hex(0x24, 0x2C, 0x32)),

            (APThemeMode.Light, APColorPalette.Slate) => new(
                BgCanvas: Hex(0xDF, 0xE4, 0xE4),
                BgSurface: Hex(0xE9, 0xEC, 0xEC),
                BgSubtle: Hex(0xE2, 0xE7, 0xE7),
                BgHover: Hex(0xD6, 0xDD, 0xDD),
                BorderSubtle: Hex(0xC0, 0xCA, 0xCA),
                BorderStrong: Hex(0xAA, 0xB7, 0xB8),
                TextPrimary: Hex(0x18, 0x18, 0x1B),
                TextSecondary: Hex(0x4A, 0x4A, 0x52),
                TextMuted: Hex(0x66, 0x66, 0x6E),
                OnAccent: Hex(0xEE, 0xEE, 0xEE),
                Accent: Hex(0x42, 0x6E, 0x72),
                AccentSoft: Hex(0xD6, 0xE3, 0xE4),
                AccentBorder: Hex(0xB0, 0xC9, 0xCB),
                StatusOnline: Hex(0x16, 0x65, 0x34),
                StatusSleep: Hex(0x92, 0x40, 0x0E),
                StatusOffline: Hex(0x52, 0x52, 0x5B),
                StatusDanger: Hex(0x99, 0x1B, 0x1B),
                StatusDangerBg: Hex(0xEB, 0xDA, 0xDA),
                BubbleOutBg: Hex(0xD8, 0xE2, 0xE3),
                BubbleInBg: Hex(0xE9, 0xEC, 0xEC),
                NotepadBg: Hex(0xE9, 0xEC, 0xEC),
                NotepadRule: Hex(0xCB, 0xD4, 0xD4)),

            _ => ResolveTokens(APThemeMode.Dark, APColorPalette.Terracotta)
        };
    }

    private void ApplyToResources(APPaletteTokens t, double surfaceAlpha)
    {
        byte glassAlpha = (byte)Math.Round(surfaceAlpha * 255.0);
        Color surfaceGlass = Color.FromArgb(glassAlpha, t.BgSurface.R, t.BgSurface.G, t.BgSurface.B);

        SetBrush("APActiveCanvasBrush", t.BgCanvas);
        SetBrush("APActiveSurfaceBrush", t.BgSurface);
        SetBrush("APActiveSurfaceGlassBrush", surfaceGlass);
        SetBrush("APActiveSubtleBrush", t.BgSubtle);
        SetBrush("APActiveHoverBrush", t.BgHover);
        SetBrush("APActiveBorderSubtleBrush", t.BorderSubtle);
        SetBrush("APActiveBorderStrongBrush", t.BorderStrong);
        SetBrush("APActiveTextPrimaryBrush", t.TextPrimary);
        SetBrush("APActiveTextSecondaryBrush", t.TextSecondary);
        SetBrush("APActiveTextMutedBrush", t.TextMuted);
        SetBrush("APActiveOnAccentBrush", t.OnAccent);
        SetBrush("APActiveAccentBrush", t.Accent);
        SetBrush("APActiveAccentSoftBrush", t.AccentSoft);
        SetBrush("APActiveAccentBorderBrush", t.AccentBorder);
        SetBrush("APActiveStatusOnlineBrush", t.StatusOnline);
        SetBrush("APActiveStatusSleepBrush", t.StatusSleep);
        SetBrush("APActiveStatusOfflineBrush", t.StatusOffline);
        SetBrush("APActiveStatusDangerBrush", t.StatusDanger);
        SetBrush("APActiveStatusDangerBgBrush", t.StatusDangerBg);
        SetBrush("APActiveBubbleOutBgBrush", t.BubbleOutBg);
        SetBrush("APActiveBubbleInBgBrush", t.BubbleInBg);
        SetBrush("APActiveNotepadBgBrush", t.NotepadBg);
        SetBrush("APActiveNotepadRuleBrush", t.NotepadRule);
    }

    private void SetBrush(string key, Color color)
    {
        if (_resources.TryGetValue(key, out object? existing) && existing is SolidColorBrush brush)
        {
            brush.Color = color;
        }
        else
        {
            _resources[key] = new SolidColorBrush(color);
        }
    }

    private static Color Hex(byte r, byte g, byte b) => Color.FromArgb(0xFF, r, g, b);
    private static Color Hex(byte a, byte r, byte g, byte b) => Color.FromArgb(a, r, g, b);
}
