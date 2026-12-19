package com.autumnpartials.apchat.design

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp

enum class APWallpaperKind(val label: String) {
    Outline("AP Obrys (výchozí)"),
    Grid("Jemná mřížka"),
    Custom("Vlastní tapeta"),
    None("Bez tapety")
}

/**
 * DRY Komponenta #1: APWallpaperLayer
 * Korenovy obal vsech obrazovek APChat i APSSH.
 * Kresli jemny podkres (0.065 dark / 0.07 light) pod prusvitnymi kartami (`surfaceGlass`).
 */
@Composable
fun APWallpaperLayer(
    wallpaperKind: APWallpaperKind = APWallpaperKind.Outline,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val colors = LocalAPColors.current
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(colors.bgCanvas)
    ) {
        if (wallpaperKind != APWallpaperKind.None) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val tint = colors.textPrimary.copy(alpha = colors.wallpaperLogoOpacity)
                when (wallpaperKind) {
                    APWallpaperKind.Outline -> {
                        val center = Offset(size.width * 0.5f, size.height * 0.46f)
                        val radius = minOf(size.width, size.height) * 0.34f
                        val stroke = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round)
                        drawCircle(color = tint, radius = radius, center = center, style = stroke)
                        drawCircle(color = tint, radius = radius * 0.62f, center = center, style = stroke)
                        // Geometricka obrysova linie inspirovana AP logem
                        drawLine(
                            color = tint,
                            start = Offset(center.x - radius * 0.48f, center.y + radius * 0.42f),
                            end = Offset(center.x, center.y - radius * 0.55f),
                            strokeWidth = 2.dp.toPx(),
                            cap = StrokeCap.Round
                        )
                        drawLine(
                            color = tint,
                            start = Offset(center.x, center.y - radius * 0.55f),
                            end = Offset(center.x + radius * 0.48f, center.y + radius * 0.42f),
                            strokeWidth = 2.dp.toPx(),
                            cap = StrokeCap.Round
                        )
                    }
                    APWallpaperKind.Grid -> {
                        val step = 28.dp.toPx()
                        var x = 0f
                        while (x < size.width) {
                            drawLine(tint, Offset(x, 0f), Offset(x, size.height), strokeWidth = 1f)
                            x += step
                        }
                        var y = 0f
                        while (y < size.height) {
                            drawLine(tint, Offset(0f, y), Offset(size.width, y), strokeWidth = 1f)
                            y += step
                        }
                    }
                    APWallpaperKind.Custom -> {
                        val step = 42.dp.toPx()
                        var y = step
                        while (y < size.height) {
                            drawLine(
                                color = colors.accent.copy(alpha = colors.wallpaperLogoOpacity * 1.15f),
                                start = Offset(0f, y),
                                end = Offset(size.width, y - step * 0.4f),
                                strokeWidth = 1.5f
                            )
                            y += step
                        }
                    }
                    APWallpaperKind.None -> Unit
                }
            }
        }
        content()
    }
}
