package com.autumnpartials.apchat

import androidx.compose.ui.graphics.Color
import com.autumnpartials.apchat.design.APColorPalette
import com.autumnpartials.apchat.design.APThemeMode
import com.autumnpartials.apchat.design.APThemeSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class APThemePaletteTest {

    @Test
    fun darkTerracottaDefaultMatchesSpec() {
        val tokens = APThemeSpec.tokens(APColorPalette.Terracotta, APThemeMode.Dark)
        assertEquals(Color(0xFF121316), tokens.bgCanvas)
        assertEquals(Color(0xFF17181C), tokens.bgSurface)
        assertEquals(Color(0xFFB8643B), tokens.accent)
    }

    @Test
    fun allFourLightPalettesContainZeroPureWhiteAndRespectEEEEEEHardCeiling() {
        APColorPalette.entries.forEach { palette ->
            val light = APThemeSpec.tokens(palette, APThemeMode.Light)
            assertFalse("Light mode musí mít isDark == false", light.isDark)
            light.allColors().forEach { color ->
                assertFalse(
                    "Paleta ${palette.id} v Light režimu obsahuje čistou bílou #FFFFFF!",
                    APThemeSpec.isPureWhite(color)
                )
                assertFalse(
                    "Paleta ${palette.id} v Light režimu překračuje strop #EEEEEE: $color",
                    APThemeSpec.exceedsLightCeiling(color)
                )
            }
        }
    }

    @Test
    fun surfaceAlphaClampsProperlyForDarkAndLight() {
        assertEquals(0.72f, APThemeSpec.clampSurfaceAlpha(0.50f, isDark = true), 0.0001f)
        assertEquals(0.85f, APThemeSpec.clampSurfaceAlpha(0.85f, isDark = true), 0.0001f)
        assertEquals(1.00f, APThemeSpec.clampSurfaceAlpha(1.25f, isDark = true), 0.0001f)

        assertEquals(0.80f, APThemeSpec.clampSurfaceAlpha(0.65f, isDark = false), 0.0001f)
        assertEquals(0.90f, APThemeSpec.clampSurfaceAlpha(0.90f, isDark = false), 0.0001f)
        assertEquals(1.00f, APThemeSpec.clampSurfaceAlpha(1.10f, isDark = false), 0.0001f)
    }
}
