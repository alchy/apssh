package com.autumnpartials.apchat.totp.enclave

import android.content.Context
import android.content.res.Configuration
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay
import java.util.Locale

internal enum class EnclavePalette(val id: String) {
    Terracotta("terracotta"),
    Nocturno("nocturno"),
    NiceDay("niceday"),
    Slate("slate")
}

internal enum class EnclaveWallpaper {
    Outline,
    Grid,
    Custom,
    None
}

@Immutable
internal data class EnclaveColors(
    val isDark: Boolean,
    val bgCanvas: Color,
    val bgSurface: Color,
    val bgSubtle: Color,
    val bgHover: Color,
    val bgActive: Color,
    val bgCode: Color,
    val bgTerminal: Color,
    val borderSubtle: Color,
    val borderStrong: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val onAccent: Color,
    val accent: Color,
    val accentSoft: Color,
    val accentBorder: Color,
    val statusOnline: Color,
    val statusOnlineBg: Color,
    val statusOnlineBorder: Color,
    val statusSleep: Color,
    val statusSleepBg: Color,
    val statusSleepBorder: Color,
    val statusDanger: Color,
    val statusDangerBg: Color,
    val statusDangerBorder: Color,
    val wallpaperLogoOpacity: Float
) {
    fun surfaceGlass(alpha: Float): Color {
        val min = if (isDark) 0.72f else 0.80f
        return bgSurface.copy(alpha = alpha.coerceIn(min, 1.0f))
    }
}

internal object EnclaveThemeTokens {
    fun resolve(palette: EnclavePalette, isLight: Boolean): EnclaveColors {
        if (!isLight) {
            val base = EnclaveColors(
                isDark = true,
                bgCanvas = Color(0xFF121316),
                bgSurface = Color(0xFF17181C),
                bgSubtle = Color(0xFF1C1E24),
                bgHover = Color(0xFF23262E),
                bgActive = Color(0xFF2B2E38),
                bgCode = Color(0xFF1B1D23),
                bgTerminal = Color(0xFF0B0C0F),
                borderSubtle = Color(0xFF262830),
                borderStrong = Color(0xFF343742),
                textPrimary = Color(0xFFEEEEEE),
                textSecondary = Color(0xFFA1A1AA),
                textMuted = Color(0xFF71717A),
                onAccent = Color(0xFFEEEEEE),
                accent = Color(0xFFB8643B),
                accentSoft = Color(0x24B8643B),
                accentBorder = Color(0x57B8643B),
                statusOnline = Color(0xFF5BB982),
                statusOnlineBg = Color(0x1C5BB982),
                statusOnlineBorder = Color(0x425BB982),
                statusSleep = Color(0xFFD9A756),
                statusSleepBg = Color(0x1CD9A756),
                statusSleepBorder = Color(0x42D9A756),
                statusDanger = Color(0xFFD97777),
                statusDangerBg = Color(0x1CD97777),
                statusDangerBorder = Color(0x42D97777),
                wallpaperLogoOpacity = 0.065f
            )
            return when (palette) {
                EnclavePalette.Terracotta -> base
                EnclavePalette.Nocturno -> base.copy(
                    bgCanvas = Color(0xFF0B1019),
                    bgSurface = Color(0xFF121926),
                    bgSubtle = Color(0xFF182132),
                    bgHover = Color(0xFF1E293D),
                    bgActive = Color(0xFF25334C),
                    bgCode = Color(0xFF141C2B),
                    borderSubtle = Color(0xFF202D42),
                    borderStrong = Color(0xFF2E405C),
                    accent = Color(0xFF5E84B5),
                    accentSoft = Color(0x295E84B5),
                    accentBorder = Color(0x5C5E84B5)
                )
                EnclavePalette.NiceDay -> base.copy(
                    bgCanvas = Color(0xFF121714),
                    bgSurface = Color(0xFF181F1B),
                    bgSubtle = Color(0xFF1F2823),
                    bgHover = Color(0xFF26312B),
                    bgActive = Color(0xFF2E3B34),
                    bgCode = Color(0xFF1B231E),
                    borderSubtle = Color(0xFF28352D),
                    borderStrong = Color(0xFF37483E),
                    accent = Color(0xFF5A8F70),
                    accentSoft = Color(0x295A8F70),
                    accentBorder = Color(0x5C5A8F70)
                )
                EnclavePalette.Slate -> base.copy(
                    bgCanvas = Color(0xFF131518),
                    bgSurface = Color(0xFF181C20),
                    bgSubtle = Color(0xFF1F2429),
                    bgHover = Color(0xFF262C33),
                    bgActive = Color(0xFF2E363E),
                    bgCode = Color(0xFF1B2024),
                    borderSubtle = Color(0xFF283037),
                    borderStrong = Color(0xFF37434D),
                    accent = Color(0xFF5C8A8E),
                    accentSoft = Color(0x295C8A8E),
                    accentBorder = Color(0x5C5C8A8E)
                )
            }
        } else {
            // Hard ceiling <= 0xFFEEEEEE (zero pure white)
            val base = EnclaveColors(
                isDark = false,
                bgCanvas = Color(0xFFE3E2DE),
                bgSurface = Color(0xFFEEEEEE),
                bgSubtle = Color(0xFFE8E7E3),
                bgHover = Color(0xFFDFDDD8),
                bgActive = Color(0xFFD8D6D0),
                bgCode = Color(0xFFE5E4DF),
                bgTerminal = Color(0xFF141519),
                borderSubtle = Color(0xFFCECBC3),
                borderStrong = Color(0xFFBCB8AE),
                textPrimary = Color(0xFF18181B),
                textSecondary = Color(0xFF4A4A52),
                textMuted = Color(0xFF66666E),
                onAccent = Color(0xFFEEEEEE),
                accent = Color(0xFF9E512D),
                accentSoft = Color(0xFFE5DCD6),
                accentBorder = Color(0xFFCBB8AC),
                statusOnline = Color(0xFF166534),
                statusOnlineBg = Color(0xFFDCE8DF),
                statusOnlineBorder = Color(0xFFB3CEBA),
                statusSleep = Color(0xFF92400E),
                statusSleepBg = Color(0xFFEAE1CE),
                statusSleepBorder = Color(0xFFD4C19B),
                statusDanger = Color(0xFF991B1B),
                statusDangerBg = Color(0xFFEBDADA),
                statusDangerBorder = Color(0xFFD6B2B2),
                wallpaperLogoOpacity = 0.07f
            )
            return when (palette) {
                EnclavePalette.Terracotta -> base
                EnclavePalette.Nocturno -> base.copy(
                    bgCanvas = Color(0xFFDFE4EA),
                    bgSurface = Color(0xFFE8EAEE),
                    bgSubtle = Color(0xFFE3E7EC),
                    bgHover = Color(0xFFD8DEE6),
                    bgActive = Color(0xFFCED6E0),
                    bgCode = Color(0xFFDCE1E8),
                    borderSubtle = Color(0xFFC2CBD6),
                    borderStrong = Color(0xFFAAB6C5),
                    accent = Color(0xFF446896),
                    accentSoft = Color(0xFFD6DFEB),
                    accentBorder = Color(0xFFAEC0D7)
                )
                EnclavePalette.NiceDay -> base.copy(
                    bgCanvas = Color(0xFFE2E1D8),
                    bgSurface = Color(0xFFECEBE4),
                    bgSubtle = Color(0xFFE6E5DC),
                    bgHover = Color(0xFFDCDACE),
                    bgActive = Color(0xFFD3D0C2),
                    bgCode = Color(0xFFE0DFD4),
                    borderSubtle = Color(0xFFC9C7B9),
                    borderStrong = Color(0xFFB6B3A2),
                    accent = Color(0xFF497A5E),
                    accentSoft = Color(0xFFDBE5DD),
                    accentBorder = Color(0xFFB5CBB9)
                )
                EnclavePalette.Slate -> base.copy(
                    bgCanvas = Color(0xFFDFE4E4),
                    bgSurface = Color(0xFFE9ECEC),
                    bgSubtle = Color(0xFFE2E7E7),
                    bgHover = Color(0xFFD6DDDD),
                    bgActive = Color(0xFFCBD4D4),
                    bgCode = Color(0xFFDCE2E2),
                    borderSubtle = Color(0xFFC0CACA),
                    borderStrong = Color(0xFFAAB7B8),
                    accent = Color(0xFF426E72),
                    accentSoft = Color(0xFFD6E3E4),
                    accentBorder = Color(0xFFB0C9CB)
                )
            }
        }
    }
}

internal val LocalEnclaveColors = staticCompositionLocalOf {
    EnclaveThemeTokens.resolve(EnclavePalette.Terracotta, isLight = false)
}

internal val LocalEnclaveAlpha = staticCompositionLocalOf { 0.90f }

internal fun createEnclaveLocalizedContext(base: Context, languageTag: String): Context {
    val lang = if (languageTag.equals("en", ignoreCase = true)) "en" else "cs"
    val locale = Locale.forLanguageTag(lang)
    val config = Configuration(base.resources.configuration)
    config.setLocale(locale)
    return base.createConfigurationContext(config)
}

@Composable
internal fun EnclaveTheme(
    palette: EnclavePalette,
    isLight: Boolean,
    surfaceAlpha: Float,
    languageTag: String,
    content: @Composable () -> Unit
) {
    val baseContext = LocalContext.current
    val localizedContext = remember(baseContext, languageTag) {
        createEnclaveLocalizedContext(baseContext, languageTag)
    }
    val tokens = remember(palette, isLight) { EnclaveThemeTokens.resolve(palette, isLight) }
    val clampedAlpha = surfaceAlpha.coerceIn(if (tokens.isDark) 0.72f else 0.80f, 1.0f)

    val scheme = if (tokens.isDark) {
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
        lightColorScheme(
            primary = tokens.accent,
            onPrimary = tokens.onAccent,
            primaryContainer = tokens.accentSoft,
            onPrimaryContainer = tokens.textPrimary,
            inversePrimary = tokens.accent,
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
            inverseOnSurface = tokens.onAccent,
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
        LocalContext provides localizedContext,
        LocalConfiguration provides localizedContext.resources.configuration,
        LocalEnclaveColors provides tokens,
        LocalEnclaveAlpha provides clampedAlpha
    ) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

@Composable
internal fun EnclaveWallpaperLayer(
    wallpaper: EnclaveWallpaper,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val colors = LocalEnclaveColors.current
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(colors.bgCanvas)
    ) {
        if (wallpaper != EnclaveWallpaper.None) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val tint = colors.textPrimary.copy(alpha = colors.wallpaperLogoOpacity)
                when (wallpaper) {
                    EnclaveWallpaper.Outline -> {
                        val center = Offset(size.width * 0.5f, size.height * 0.46f)
                        val radius = minOf(size.width, size.height) * 0.34f
                        val stroke = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round)
                        drawCircle(color = tint, radius = radius, center = center, style = stroke)
                        drawCircle(color = tint, radius = radius * 0.62f, center = center, style = stroke)
                    }
                    EnclaveWallpaper.Grid -> {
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
                    EnclaveWallpaper.Custom -> {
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
                    EnclaveWallpaper.None -> Unit
                }
            }
        }
        content()
    }
}

@Composable
internal fun EnclaveNavPill(
    label: String,
    onClick: () -> Unit,
    showBackChevron: Boolean = true,
    modifier: Modifier = Modifier
) {
    val colors = LocalEnclaveColors.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = colors.bgSubtle,
        border = BorderStroke(1.dp, colors.borderStrong),
        modifier = modifier
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            if (showBackChevron) {
                Text("‹", color = colors.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            }
            Text(label, color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
        }
    }
}

@Composable
internal fun EnclaveActionPill(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalEnclaveColors.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = colors.accentSoft,
        border = BorderStroke(1.dp, colors.accentBorder),
        modifier = modifier
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
    ) {
        Box(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(label, color = colors.accent, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
        }
    }
}

@Composable
internal fun EnclaveSearchHeader(
    query: String,
    onQueryChange: (String) -> Unit,
    placeholder: String,
    bottomSlot: (@Composable () -> Unit)? = null
) {
    val colors = LocalEnclaveColors.current
    val alpha = LocalEnclaveAlpha.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.surfaceGlass(alpha))
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 42.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(colors.bgSubtle)
                .border(1.dp, colors.borderSubtle, RoundedCornerShape(10.dp))
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(modifier = Modifier.weight(1f)) {
                if (query.isEmpty()) {
                    Text(placeholder, color = colors.textMuted, fontSize = 14.sp, maxLines = 1)
                }
                BasicTextField(
                    value = query,
                    onValueChange = onQueryChange,
                    singleLine = true,
                    textStyle = TextStyle(color = colors.textPrimary, fontSize = 14.sp),
                    cursorBrush = SolidColor(colors.accent),
                    modifier = Modifier.fillMaxWidth()
                )
            }
            if (query.isNotEmpty()) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(CircleShape)
                        .background(colors.bgHover)
                        .clickable { onQueryChange("") },
                    contentAlignment = Alignment.Center
                ) {
                    Text("✕", color = colors.textSecondary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
        bottomSlot?.invoke()
    }
}

@Composable
internal fun EnclaveMarqueeText(
    text: String,
    color: Color,
    fontSizeSp: Float,
    fontWeight: FontWeight = FontWeight.Medium,
    speedPxPerSec: Float = 30f,
    reducedMotion: Boolean = false
) {
    val scrollState = rememberScrollState()
    var containerWidthPx by remember { mutableIntStateOf(0) }
    var textWidthPx by remember { mutableIntStateOf(0) }
    val density = LocalDensity.current
    val gapPx = with(density) { 36.dp.toPx() }
    val overflows = textWidthPx > containerWidthPx && containerWidthPx > 0

    LaunchedEffect(text, overflows, reducedMotion, speedPxPerSec) {
        if (!overflows || reducedMotion || speedPxPerSec <= 0f) {
            scrollState.scrollTo(0)
            return@LaunchedEffect
        }
        val cyclePx = (textWidthPx + gapPx).toInt().coerceAtLeast(1)
        var offset = 0f
        while (true) {
            offset = (offset + (speedPxPerSec * 16f) / 1000f) % cyclePx
            scrollState.scrollTo(offset.toInt())
            delay(16L)
        }
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clipToBounds()
            .onSizeChanged { containerWidthPx = it.width }
    ) {
        if (!overflows || reducedMotion) {
            Text(
                text = text,
                color = color,
                fontSize = fontSizeSp.sp,
                fontWeight = fontWeight,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                onTextLayout = { textWidthPx = it.size.width }
            )
        } else {
            Row(modifier = Modifier.horizontalScroll(scrollState, enabled = false)) {
                Text(text, color = color, fontSize = fontSizeSp.sp, fontWeight = fontWeight, maxLines = 1, softWrap = false)
                Spacer(modifier = Modifier.width(36.dp))
                Text(text, color = color, fontSize = fontSizeSp.sp, fontWeight = fontWeight, maxLines = 1, softWrap = false)
            }
        }
    }
}

@Composable
internal fun EnclaveCodeCard(
    primaryTitle: String,
    secondarySubtitle: String,
    monoValue: String,
    accentBarColor: Color,
    onDeleteLeft: () -> Unit,
    onCopyRight: () -> Unit,
    copyLabel: String,
    reducedMotion: Boolean
) {
    val colors = LocalEnclaveColors.current
    val alpha = LocalEnclaveAlpha.current

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.surfaceGlass(alpha),
        border = BorderStroke(1.dp, colors.borderStrong),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp)
                    .background(accentBarColor)
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = colors.statusDangerBg,
                    border = BorderStroke(1.dp, colors.statusDangerBorder),
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(onClick = onDeleteLeft)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text("🗑", fontSize = 15.sp)
                    }
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    EnclaveMarqueeText(
                        text = primaryTitle,
                        color = colors.textPrimary,
                        fontSizeSp = 14f,
                        fontWeight = FontWeight.SemiBold,
                        speedPxPerSec = 32f,
                        reducedMotion = reducedMotion
                    )
                    if (secondarySubtitle.isNotBlank()) {
                        EnclaveMarqueeText(
                            text = secondarySubtitle,
                            color = colors.textSecondary,
                            fontSizeSp = 12f,
                            fontWeight = FontWeight.Normal,
                            speedPxPerSec = 24f,
                            reducedMotion = reducedMotion
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.End,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(onClick = onCopyRight)
                        .padding(horizontal = 6.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = monoValue,
                        color = colors.textPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.sp
                    )
                    Text(
                        text = copyLabel,
                        color = colors.accent,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
    }
}

@Composable
internal fun EnclaveBottomDock(
    label: String,
    onClick: () -> Unit
) {
    val colors = LocalEnclaveColors.current
    val alpha = LocalEnclaveAlpha.current
    Surface(
        color = colors.surfaceGlass(alpha),
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            Button(
                onClick = onClick,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 44.dp)
            ) {
                Text(label, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
internal fun EnclaveModal(
    title: String,
    onDismiss: () -> Unit,
    confirmLabel: String? = null,
    onConfirm: (() -> Unit)? = null,
    dismissLabel: String = "Cancel",
    isDestructive: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = LocalEnclaveColors.current
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.bgSurface,
            border = BorderStroke(1.dp, colors.borderStrong),
            modifier = Modifier
                .safeDrawingPadding()
                .imePadding()
                .padding(horizontal = 16.dp, vertical = 12.dp)
                .widthIn(max = 356.dp)
                .fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(title, color = colors.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                content()
                if (confirmLabel != null && onConfirm != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = onDismiss,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, colors.borderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.bgSubtle,
                                contentColor = colors.textPrimary
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 44.dp)
                        ) {
                            Text(dismissLabel, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        }
                        Button(
                            onClick = onConfirm,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (isDestructive) colors.statusDanger else colors.accent,
                                contentColor = colors.onAccent
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 44.dp)
                        ) {
                            Text(confirmLabel, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }
    }
}
