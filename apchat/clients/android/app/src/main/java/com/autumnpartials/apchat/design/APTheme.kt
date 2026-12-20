package com.autumnpartials.apchat.design

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb

/**
 * 4 klidne barevne palety AP Design Systemu (Varianta 2).
 * Vsechny palety respektuji v tmavem rezimu hluboke klidne tony a ve svetlem rezimu
 * tvrdy strop #EEEEEE (0 vyskytu ciste bile #FFFFFF).
 */
enum class APColorPalette(val id: String, val label: String) {
    Terracotta("terracotta", "Grafit & Terakota"),
    Nocturno("nocturno", "Nocturno"),
    NiceDay("niceday", "Nice Day"),
    Slate("slate", "Břidlice")
}

enum class APThemeMode {
    Dark,
    Light
}

@Immutable
data class APColorTokens(
    val isDark: Boolean,
    val palette: APColorPalette,
    val bgCanvas: Color,
    val bgSurface: Color,
    val bgSubtle: Color,
    val bgHover: Color,
    val bgActive: Color,
    val bgCode: Color,
    val bgTerminal: Color,
    val borderSubtle: Color,
    val borderStrong: Color,
    val borderFocus: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val textInverse: Color,
    val onAccent: Color,
    val textTerminal: Color,
    val accent: Color,
    val accentHover: Color,
    val accentSoft: Color,
    val accentBorder: Color,
    val statusOnline: Color,
    val statusOnlineBg: Color,
    val statusOnlineBorder: Color,
    val statusSleep: Color,
    val statusSleepBg: Color,
    val statusSleepBorder: Color,
    val statusOffline: Color,
    val statusOfflineBg: Color,
    val statusOfflineBorder: Color,
    val statusDanger: Color,
    val statusDangerBg: Color,
    val statusDangerBorder: Color,
    val bubbleOutBg: Color,
    val bubbleOutBorder: Color,
    val bubbleOutText: Color,
    val bubbleInBg: Color,
    val bubbleInText: Color,
    val notepadBg: Color,
    val notepadRule: Color,
    val notepadHeaderRule: Color,
    val wallpaperLogoOpacity: Float
) {
    fun surfaceGlass(requestedAlpha: Float): Color {
        val clamped = APThemeSpec.clampSurfaceAlpha(requestedAlpha, isDark)
        return bgSurface.copy(alpha = clamped)
    }

    fun paneGlass(): Color = bgCanvas.copy(alpha = if (isDark) 0.78f else 0.80f)

    /** Vraci vsechny sytostni/povrchove barvy pro automatizovany audit (0 #FFFFFF v Light). */
    fun allColors(): List<Color> = listOf(
        bgCanvas, bgSurface, bgSubtle, bgHover, bgActive, bgCode, bgTerminal,
        borderSubtle, borderStrong, borderFocus,
        textPrimary, textSecondary, textMuted, textInverse, onAccent, textTerminal,
        accent, accentHover, accentSoft, accentBorder,
        statusOnline, statusOnlineBg, statusOnlineBorder,
        statusSleep, statusSleepBg, statusSleepBorder,
        statusOffline, statusOfflineBg, statusOfflineBorder,
        statusDanger, statusDangerBg, statusDangerBorder,
        bubbleOutBg, bubbleOutBorder, bubbleOutText, bubbleInBg, bubbleInText,
        notepadBg, notepadRule, notepadHeaderRule
    )
}

object APThemeSpec {
    const val MIN_SURFACE_ALPHA_DARK: Float = 0.72f
    const val MIN_SURFACE_ALPHA_LIGHT: Float = 0.80f
    const val DEFAULT_SURFACE_ALPHA: Float = 0.90f
    const val LIGHT_MAX_CHANNEL: Int = 0xEE // #EEEEEE hard ceiling

    fun clampSurfaceAlpha(alpha: Float, isDark: Boolean): Float {
        val min = if (isDark) MIN_SURFACE_ALPHA_DARK else MIN_SURFACE_ALPHA_LIGHT
        return alpha.coerceIn(min, 1.0f)
    }

    fun isPureWhite(color: Color): Boolean {
        val argb = color.toArgb()
        val r = (argb ushr 16) and 0xFF
        val g = (argb ushr 8) and 0xFF
        val b = argb and 0xFF
        return r == 0xFF && g == 0xFF && b == 0xFF
    }

    fun exceedsLightCeiling(color: Color): Boolean {
        val argb = color.toArgb()
        val r = (argb ushr 16) and 0xFF
        val g = (argb ushr 8) and 0xFF
        val b = argb and 0xFF
        return r > LIGHT_MAX_CHANNEL || g > LIGHT_MAX_CHANNEL || b > LIGHT_MAX_CHANNEL
    }

    fun tokens(palette: APColorPalette, mode: APThemeMode): APColorTokens {
        return when (mode) {
            APThemeMode.Dark -> darkTokens(palette)
            APThemeMode.Light -> lightTokens(palette)
        }
    }

    private fun darkTokens(palette: APColorPalette): APColorTokens {
        val base = APColorTokens(
            isDark = true,
            palette = APColorPalette.Terracotta,
            bgCanvas = Color(0xFF121316),
            bgSurface = Color(0xFF17181C),
            bgSubtle = Color(0xFF1C1E24),
            bgHover = Color(0xFF23262E),
            bgActive = Color(0xFF2B2E38),
            bgCode = Color(0xFF1B1D23),
            bgTerminal = Color(0xFF0B0C0F),
            borderSubtle = Color(0xFF262830),
            borderStrong = Color(0xFF343742),
            borderFocus = Color(0xFFB8643B),
            textPrimary = Color(0xFFEEEEEE),
            textSecondary = Color(0xFFA1A1AA),
            textMuted = Color(0xFF71717A),
            textInverse = Color(0xFF0C0D10),
            onAccent = Color(0xFFEEEEEE),
            textTerminal = Color(0xFFE4E4E7),
            accent = Color(0xFFB8643B),
            accentHover = Color(0xFFC8734A),
            accentSoft = Color(0x24B8643B),
            accentBorder = Color(0x57B8643B),
            statusOnline = Color(0xFF5BB982),
            statusOnlineBg = Color(0x1C5BB982),
            statusOnlineBorder = Color(0x425BB982),
            statusSleep = Color(0xFFD9A756),
            statusSleepBg = Color(0x1CD9A756),
            statusSleepBorder = Color(0x42D9A756),
            statusOffline = Color(0xFFA1A1AA),
            statusOfflineBg = Color(0x1AA1A1AA),
            statusOfflineBorder = Color(0x33A1A1AA),
            statusDanger = Color(0xFFD97777),
            statusDangerBg = Color(0x1CD97777),
            statusDangerBorder = Color(0x42D97777),
            bubbleOutBg = Color(0xFF2A221F),
            bubbleOutBorder = Color(0x61B8643B),
            bubbleOutText = Color(0xFFEEEEEE),
            bubbleInBg = Color(0xFF1B1D24),
            bubbleInText = Color(0xFFEEEEEE),
            notepadBg = Color(0xFF15161B),
            notepadRule = Color(0xFF23252E),
            notepadHeaderRule = Color(0x6BEA580C),
            wallpaperLogoOpacity = 0.065f
        )

        return when (palette) {
            APColorPalette.Terracotta -> base
            APColorPalette.Nocturno -> base.copy(
                palette = APColorPalette.Nocturno,
                bgCanvas = Color(0xFF0B1019),
                bgSurface = Color(0xFF121926),
                bgSubtle = Color(0xFF182132),
                bgHover = Color(0xFF1E293D),
                bgActive = Color(0xFF25334C),
                bgCode = Color(0xFF141C2B),
                bgTerminal = Color(0xFF080C14),
                borderSubtle = Color(0xFF202D42),
                borderStrong = Color(0xFF2E405C),
                borderFocus = Color(0xFF5E84B5),
                accent = Color(0xFF5E84B5),
                accentHover = Color(0xFF7196C7),
                accentSoft = Color(0x295E84B5),
                accentBorder = Color(0x5C5E84B5),
                bubbleOutBg = Color(0xFF172336),
                bubbleOutBorder = Color(0x615E84B5),
                bubbleInBg = Color(0xFF131B29),
                notepadBg = Color(0xFF101723),
                notepadRule = Color(0xFF1E2A3F),
                notepadHeaderRule = Color(0x6B5E84B5)
            )
            APColorPalette.NiceDay -> base.copy(
                palette = APColorPalette.NiceDay,
                bgCanvas = Color(0xFF121714),
                bgSurface = Color(0xFF181F1B),
                bgSubtle = Color(0xFF1F2823),
                bgHover = Color(0xFF26312B),
                bgActive = Color(0xFF2E3B34),
                bgCode = Color(0xFF1B231E),
                bgTerminal = Color(0xFF0C100E),
                borderSubtle = Color(0xFF28352D),
                borderStrong = Color(0xFF37483E),
                borderFocus = Color(0xFF5A8F70),
                accent = Color(0xFF5A8F70),
                accentHover = Color(0xFF6AA181),
                accentSoft = Color(0x295A8F70),
                accentBorder = Color(0x5C5A8F70),
                statusSleep = Color(0xFFC2A152),
                statusSleepBg = Color(0x24C2A152),
                statusSleepBorder = Color(0x52C2A152),
                bubbleOutBg = Color(0xFF1F2C24),
                bubbleOutBorder = Color(0x57C2A152),
                bubbleInBg = Color(0xFF19211C),
                notepadBg = Color(0xFF151C18),
                notepadRule = Color(0xFF25312A),
                notepadHeaderRule = Color(0x6BC2A152)
            )
            APColorPalette.Slate -> base.copy(
                palette = APColorPalette.Slate,
                bgCanvas = Color(0xFF131518),
                bgSurface = Color(0xFF181C20),
                bgSubtle = Color(0xFF1F2429),
                bgHover = Color(0xFF262C33),
                bgActive = Color(0xFF2E363E),
                bgCode = Color(0xFF1B2024),
                bgTerminal = Color(0xFF0C0E11),
                borderSubtle = Color(0xFF283037),
                borderStrong = Color(0xFF37434D),
                borderFocus = Color(0xFF5C8A8E),
                accent = Color(0xFF5C8A8E),
                accentHover = Color(0xFF6D9CA0),
                accentSoft = Color(0x295C8A8E),
                accentBorder = Color(0x5C5C8A8E),
                bubbleOutBg = Color(0xFF1B282B),
                bubbleOutBorder = Color(0x615C8A8E),
                bubbleInBg = Color(0xFF191E22),
                notepadBg = Color(0xFF161A1E),
                notepadRule = Color(0xFF242C32),
                notepadHeaderRule = Color(0x6B5C8A8E)
            )
        }
    }

    private fun lightTokens(palette: APColorPalette): APColorTokens {
        // Vsechny kanaly v Light rezimu jsou <= 0xEE (#EEEEEE), 0 vyskytu #FFFFFF.
        val base = APColorTokens(
            isDark = false,
            palette = APColorPalette.Terracotta,
            bgCanvas = Color(0xFFE3E2DE),
            bgSurface = Color(0xFFEEEEEE),
            bgSubtle = Color(0xFFE8E7E3),
            bgHover = Color(0xFFDFDDD8),
            bgActive = Color(0xFFD8D6D0),
            bgCode = Color(0xFFE5E4DF),
            bgTerminal = Color(0xFF141519),
            borderSubtle = Color(0xFFCECBC3),
            borderStrong = Color(0xFFBCB8AE),
            borderFocus = Color(0xFFC2410C),
            textPrimary = Color(0xFF18181B),
            textSecondary = Color(0xFF4A4A52),
            textMuted = Color(0xFF66666E),
            textInverse = Color(0xFFEEEEEE),
            onAccent = Color(0xFFEEEEEE),
            textTerminal = Color(0xFFE4E4E7),
            accent = Color(0xFF9E512D),
            accentHover = Color(0xFF864323),
            accentSoft = Color(0xFFE5DCD6),
            accentBorder = Color(0xFFCBB8AC),
            statusOnline = Color(0xFF166534),
            statusOnlineBg = Color(0xFFDCE8DF),
            statusOnlineBorder = Color(0xFFB3CEBA),
            statusSleep = Color(0xFF92400E),
            statusSleepBg = Color(0xFFEAE1CE),
            statusSleepBorder = Color(0xFFD4C19B),
            statusOffline = Color(0xFF52525B),
            statusOfflineBg = Color(0xFFE0DFDB),
            statusOfflineBorder = Color(0xFFC9C7C0),
            statusDanger = Color(0xFF991B1B),
            statusDangerBg = Color(0xFFEBDADA),
            statusDangerBorder = Color(0xFFD6B2B2),
            bubbleOutBg = Color(0xFFE2D8D1),
            bubbleOutBorder = Color(0xFFCBB8AC),
            bubbleOutText = Color(0xFF18181B),
            bubbleInBg = Color(0xFFEEEEEE),
            bubbleInText = Color(0xFF18181B),
            notepadBg = Color(0xFFEEEEEE),
            notepadRule = Color(0xFFD6D3CB),
            notepadHeaderRule = Color(0x59C2410C),
            wallpaperLogoOpacity = 0.07f
        )

        return when (palette) {
            APColorPalette.Terracotta -> base
            APColorPalette.Nocturno -> base.copy(
                palette = APColorPalette.Nocturno,
                bgCanvas = Color(0xFFDFE4EA),
                bgSurface = Color(0xFFE8EAEE),
                bgSubtle = Color(0xFFE3E7EC),
                bgHover = Color(0xFFD8DEE6),
                bgActive = Color(0xFFCED6E0),
                bgCode = Color(0xFFDCE1E8),
                borderSubtle = Color(0xFFC2CBD6),
                borderStrong = Color(0xFFAAB6C5),
                borderFocus = Color(0xFF3E608D),
                accent = Color(0xFF446896),
                accentHover = Color(0xFF36557D),
                accentSoft = Color(0xFFD6DFEB),
                accentBorder = Color(0xFFAEC0D7),
                bubbleOutBg = Color(0xFFD5DFEB),
                bubbleOutBorder = Color(0xFFB2C3D8),
                bubbleInBg = Color(0xFFE8EAEE),
                notepadBg = Color(0xFFE8EAEE),
                notepadRule = Color(0xFFCDD4DE),
                notepadHeaderRule = Color(0x5C446896)
            )
            APColorPalette.NiceDay -> base.copy(
                palette = APColorPalette.NiceDay,
                bgCanvas = Color(0xFFE2E1D8),
                bgSurface = Color(0xFFECEBE4),
                bgSubtle = Color(0xFFE6E5DC),
                bgHover = Color(0xFFDCDACE),
                bgActive = Color(0xFFD3D0C2),
                bgCode = Color(0xFFE0DFD4),
                borderSubtle = Color(0xFFC9C7B9),
                borderStrong = Color(0xFFB6B3A2),
                borderFocus = Color(0xFF497A5E),
                accent = Color(0xFF497A5E),
                accentHover = Color(0xFF3B654D),
                accentSoft = Color(0xFFDBE5DD),
                accentBorder = Color(0xFFB5CBB9),
                statusSleep = Color(0xFF9A7D34),
                statusSleepBg = Color(0xFFEAE4CE),
                statusSleepBorder = Color(0xFFD4C89E),
                bubbleOutBg = Color(0xFFE2E5D7),
                bubbleOutBorder = Color(0xFFC4C9B2),
                bubbleInBg = Color(0xFFECEBE4),
                notepadBg = Color(0xFFECEBE4),
                notepadRule = Color(0xFFD3D1C3),
                notepadHeaderRule = Color(0x619A7D34)
            )
            APColorPalette.Slate -> base.copy(
                palette = APColorPalette.Slate,
                bgCanvas = Color(0xFFDFE4E4),
                bgSurface = Color(0xFFE9ECEC),
                bgSubtle = Color(0xFFE2E7E7),
                bgHover = Color(0xFFD6DDDD),
                bgActive = Color(0xFFCBD4D4),
                bgCode = Color(0xFFDCE2E2),
                borderSubtle = Color(0xFFC0CACA),
                borderStrong = Color(0xFFAAB7B8),
                borderFocus = Color(0xFF426E72),
                accent = Color(0xFF426E72),
                accentHover = Color(0xFF355A5E),
                accentSoft = Color(0xFFD6E3E4),
                accentBorder = Color(0xFFB0C9CB),
                bubbleOutBg = Color(0xFFD8E2E3),
                bubbleOutBorder = Color(0xFFB4C7C9),
                bubbleInBg = Color(0xFFE9ECEC),
                notepadBg = Color(0xFFE9ECEC),
                notepadRule = Color(0xFFCBD4D4),
                notepadHeaderRule = Color(0x5C426E72)
            )
        }
    }
}

val LocalAPColors = staticCompositionLocalOf {
    APThemeSpec.tokens(APColorPalette.Terracotta, APThemeMode.Dark)
}

val LocalAPSurfaceAlpha = staticCompositionLocalOf {
    APThemeSpec.DEFAULT_SURFACE_ALPHA
}

@Composable
fun APTheme(
    palette: APColorPalette = APColorPalette.Terracotta,
    mode: APThemeMode = APThemeMode.Dark,
    surfaceAlpha: Float = APThemeSpec.DEFAULT_SURFACE_ALPHA,
    content: @Composable () -> Unit
) {
    val tokens = APThemeSpec.tokens(palette, mode)
    val clampedAlpha = APThemeSpec.clampSurfaceAlpha(surfaceAlpha, tokens.isDark)

    val materialScheme = if (tokens.isDark) {
        darkColorScheme(
            primary = tokens.accent,
            onPrimary = tokens.onAccent,
            secondary = tokens.statusSleep,
            background = tokens.bgCanvas,
            onBackground = tokens.textPrimary,
            surface = tokens.bgSurface,
            onSurface = tokens.textPrimary,
            surfaceVariant = tokens.bgSubtle,
            onSurfaceVariant = tokens.textSecondary,
            outline = tokens.borderSubtle,
            error = tokens.statusDanger,
            onError = tokens.onAccent
        )
    } else {
        // M3: Explicitni lightColorScheme pro VSECHNY povrchove a on* sloty <= #EEEEEE (0 #FFFFFF z Material 3).
        lightColorScheme(
            primary = tokens.accent,
            onPrimary = tokens.onAccent,
            primaryContainer = tokens.accentSoft,
            onPrimaryContainer = tokens.textPrimary,
            inversePrimary = tokens.accentHover,
            secondary = tokens.statusSleep,
            onSecondary = tokens.onAccent,
            secondaryContainer = tokens.statusSleepBg,
            onSecondaryContainer = tokens.textPrimary,
            tertiary = tokens.statusOnline,
            onTertiary = tokens.onAccent,
            tertiaryContainer = tokens.statusOnlineBg,
            onTertiaryContainer = tokens.textPrimary,
            background = tokens.bgCanvas,
            onBackground = tokens.textPrimary,
            surface = tokens.bgSurface,
            onSurface = tokens.textPrimary,
            surfaceVariant = tokens.bgSubtle,
            onSurfaceVariant = tokens.textSecondary,
            surfaceTint = tokens.accent,
            inverseSurface = tokens.textPrimary,
            inverseOnSurface = tokens.textInverse,
            error = tokens.statusDanger,
            onError = tokens.onAccent,
            errorContainer = tokens.statusDangerBg,
            onErrorContainer = tokens.statusDanger,
            outline = tokens.borderSubtle,
            outlineVariant = tokens.borderStrong,
            scrim = tokens.textPrimary,
            surfaceBright = tokens.bgSurface,
            surfaceDim = tokens.bgHover,
            surfaceContainerLowest = tokens.bgSurface,
            surfaceContainerLow = tokens.bgSubtle,
            surfaceContainer = tokens.bgCanvas,
            surfaceContainerHigh = tokens.bgHover,
            surfaceContainerHighest = tokens.bgActive
        )
    }

    CompositionLocalProvider(
        LocalAPColors provides tokens,
        LocalAPSurfaceAlpha provides clampedAlpha
    ) {
        MaterialTheme(
            colorScheme = materialScheme,
            content = content
        )
    }
}
