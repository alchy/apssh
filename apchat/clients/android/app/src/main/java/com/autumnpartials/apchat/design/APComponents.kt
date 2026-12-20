package com.autumnpartials.apchat.design

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import com.autumnpartials.apchat.R
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay

// ---------------------------------------------------------------------------
// 2. APGlobalVisibilityBar — oddeleny isInvisible vs isSleep + chronologicky budicek
// ---------------------------------------------------------------------------
data class APAlarmBadgeSummary(
    val id: String,
    val label: String,
    val formattedTime: String,
    val isRinging: Boolean
)

@Composable
fun APGlobalVisibilityBar(
    isInvisible: Boolean,
    isSleep: Boolean,
    nextActiveAlarm: APAlarmBadgeSummary?,
    sectionTitle: String,
    onToggleInvisible: () -> Unit,
    onOpenAlarm: (APAlarmBadgeSummary) -> Unit,
    onToggleSleep: () -> Unit,
    reducedMotion: Boolean = false,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current

    val blinkAlpha = if (nextActiveAlarm?.isRinging == true && !reducedMotion) {
        val transition = rememberInfiniteTransition(label = "alarmBadgeBlink")
        val anim by transition.animateFloat(
            initialValue = 1.0f,
            targetValue = 0.42f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 650, easing = LinearEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "alarmBlinkAlpha"
        )
        anim
    } else {
        1.0f
    }

    Surface(
        color = colors.surfaceGlass(surfaceAlpha),
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Vlevo: dedikovane tlacitko Online / Skryty (klik reaguje POUZE na tomto tlacitku)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (isInvisible) colors.statusOfflineBg else colors.statusOnlineBg,
                    border = BorderStroke(
                        1.dp,
                        if (isInvisible) colors.statusOfflineBorder else colors.statusOnlineBorder
                    ),
                    modifier = Modifier
                        .heightIn(min = 44.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .clickable(onClick = onToggleInvisible)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Text(
                            text = if (isInvisible) "○" else "●",
                            color = if (isInvisible) colors.statusOffline else colors.statusOnline,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = if (isInvisible) stringResource(R.string.vis_hidden) else stringResource(R.string.vis_online),
                            color = if (isInvisible) colors.statusOffline else colors.statusOnline,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1
                        )
                    }
                }

                // Chronologicky odznak nejblizsiho aktivniho / vyzvanejiciho budicku
                if (nextActiveAlarm != null) {
                    val isRinging = nextActiveAlarm.isRinging
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = if (isRinging) colors.statusDangerBg else colors.accentSoft,
                        border = BorderStroke(
                            1.dp,
                            if (isRinging) colors.statusDangerBorder else colors.accentBorder
                        ),
                        modifier = Modifier
                            .heightIn(min = 44.dp)
                            .graphicsLayer { alpha = blinkAlpha }
                            .clip(RoundedCornerShape(999.dp))
                            .clickable { onOpenAlarm(nextActiveAlarm) }
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 9.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = "⏰ ${nextActiveAlarm.formattedTime}",
                                color = if (isRinging) colors.statusDanger else colors.accent,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1
                            )
                        }
                    }
                }
            }

            // Uprostred: zivy nazev sekce s ellipsis (nikdy nepreteka pres bocni tlacitka)
            Text(
                text = sectionTitle.uppercase(),
                color = colors.textMuted,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.8.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )

            // Vpravo: nezavisly prepinac Sleep (nikdy neodhaluje isInvisible!)
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = if (isSleep) colors.statusSleepBg else colors.bgSubtle,
                border = BorderStroke(
                    1.dp,
                    if (isSleep) colors.statusSleepBorder else colors.borderSubtle
                ),
                modifier = Modifier
                    .heightIn(min = 44.dp)
                    .clip(RoundedCornerShape(999.dp))
                    .clickable(onClick = onToggleSleep)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = stringResource(R.string.vis_sleep),
                        color = if (isSleep) colors.statusSleep else colors.textSecondary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. APSearchHeader — vzdy s tlacitkem ✕ pro vymazani bez ztraty fokusu
// ---------------------------------------------------------------------------
@Composable
fun APSearchHeader(
    query: String,
    onQueryChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    bottomSlot: (@Composable () -> Unit)? = null
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current

    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.surfaceGlass(surfaceAlpha))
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
                    Text(
                        text = placeholder,
                        color = colors.textMuted,
                        fontSize = 14.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                BasicTextField(
                    value = query,
                    onValueChange = onQueryChange,
                    singleLine = true,
                    textStyle = TextStyle(
                        color = colors.textPrimary,
                        fontSize = 14.sp
                    ),
                    cursorBrush = SolidColor(colors.accent),
                    modifier = Modifier.fillMaxWidth()
                )
            }
            if (query.isNotEmpty()) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(colors.bgHover)
                        .clickable { onQueryChange("") },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "✕",
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
        bottomSlot?.invoke()
    }
}

// ---------------------------------------------------------------------------
// 4. APBottomActionDock — 44dp tlacitka v thumb zone nad dolnim menu
// ---------------------------------------------------------------------------
enum class APDockLayout {
    Single,
    Grid2,
    Stack2
}

data class APDockAction(
    val label: String,
    val onClick: () -> Unit,
    val enabled: Boolean = true
)

@Composable
fun APBottomActionDock(
    primaryAction: APDockAction,
    secondaryAction: APDockAction? = null,
    layout: APDockLayout = APDockLayout.Single,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current

    Surface(
        color = colors.surfaceGlass(surfaceAlpha),
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = modifier.fillMaxWidth()
    ) {
        when (layout) {
            APDockLayout.Single -> {
                Box(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                    APPrimaryDockButton(primaryAction, Modifier.fillMaxWidth())
                }
            }
            APDockLayout.Grid2 -> {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    APPrimaryDockButton(primaryAction, Modifier.weight(1f))
                    if (secondaryAction != null) {
                        APSecondaryDockButton(secondaryAction, Modifier.weight(1f))
                    }
                }
            }
            APDockLayout.Stack2 -> {
                // Sekundarni (nezvyraznene) tlacitko NAD hlavnim primarnim tlacitkem dole
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (secondaryAction != null) {
                        APSecondaryDockButton(secondaryAction, Modifier.fillMaxWidth())
                    }
                    APPrimaryDockButton(primaryAction, Modifier.fillMaxWidth())
                }
            }
        }
    }
}

@Composable
private fun APPrimaryDockButton(action: APDockAction, modifier: Modifier) {
    val colors = LocalAPColors.current
    Button(
        onClick = action.onClick,
        enabled = action.enabled,
        shape = RoundedCornerShape(10.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.accent,
            contentColor = colors.onAccent
        ),
        modifier = modifier.heightIn(min = 44.dp)
    ) {
        Text(
            text = action.label,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun APSecondaryDockButton(action: APDockAction, modifier: Modifier) {
    val colors = LocalAPColors.current
    OutlinedButton(
        onClick = action.onClick,
        enabled = action.enabled,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, colors.borderStrong),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = colors.bgSubtle,
            contentColor = colors.textPrimary
        ),
        modifier = modifier.heightIn(min = 44.dp)
    ) {
        Text(
            text = action.label,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

// ---------------------------------------------------------------------------
// 5. APNavPillButton & APActionPillButton (40dp zaoblene boxy)
// ---------------------------------------------------------------------------
@Composable
fun APNavPillButton(
    label: String,
    onClick: () -> Unit,
    showBackChevron: Boolean = true,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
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
                Text(
                    text = "‹",
                    color = colors.textPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
            }
            Text(
                text = label,
                color = colors.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1
            )
        }
    }
}

@Composable
fun APActionPillButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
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
            Text(
                text = label,
                color = colors.accent,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 6. APListCardRow — inline indikator ● / ☾ / ○ pred 1radkovym jmenem
// ---------------------------------------------------------------------------
enum class APPresenceMark {
    Online,
    Sleep,
    Offline
}

@Composable
fun APListCardRow(
    avatarInitials: String,
    presence: APPresenceMark,
    title: String,
    inlineTag: String? = null,
    subtitle: String = "",
    lastSeen: String? = null,
    isMuted: Boolean = false,
    trailingMeta: String? = null,
    unreadCount: Int = 0,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current

    val (markChar, markColor) = when (presence) {
        APPresenceMark.Online -> "●" to colors.statusOnline
        APPresenceMark.Sleep -> "☾" to colors.statusSleep
        APPresenceMark.Offline -> "○" to colors.statusOffline
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.surfaceGlass(surfaceAlpha),
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(colors.accentSoft)
                    .border(1.dp, colors.accentBorder, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = avatarInitials.take(2).uppercase(),
                    color = colors.accent,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Text(
                        text = markChar,
                        color = markColor,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = title,
                        color = colors.textPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (!inlineTag.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(4.dp),
                            color = colors.bgSubtle,
                            border = BorderStroke(1.dp, colors.borderSubtle)
                        ) {
                            Text(
                                text = inlineTag,
                                color = colors.textMuted,
                                fontSize = 10.sp,
                                maxLines = 1,
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                            )
                        }
                    }
                    if (isMuted) {
                        Text(
                            text = "🔇",
                            fontSize = 11.sp
                        )
                    }
                }
                val secondLine = when {
                    subtitle.isNotBlank() -> subtitle
                    presence == APPresenceMark.Offline && !lastSeen.isNullOrBlank() -> "Naposledy: $lastSeen"
                    else -> ""
                }
                if (secondLine.isNotBlank()) {
                    Text(
                        text = secondLine,
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (!trailingMeta.isNullOrBlank()) {
                    Text(
                        text = trailingMeta,
                        color = colors.textMuted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                if (unreadCount > 0) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = colors.accent
                    ) {
                        Text(
                            text = unreadCount.toString(),
                            color = colors.onAccent,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 7. APRoundedNoteCard & APLinedNotebookEditor
// ---------------------------------------------------------------------------
@Composable
fun APRoundedNoteCard(
    title: String,
    preview: String,
    updatedLabel: String,
    isChecklist: Boolean = false,
    onOpen: () -> Unit,
    onRequestDelete: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.surfaceGlass(surfaceAlpha),
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onOpen)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Destruktivni akce VZDY vlevo (mimo zonu praveho palce)
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = colors.statusDangerBg,
                border = BorderStroke(1.dp, colors.statusDangerBorder),
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(onClick = onRequestDelete)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(text = "🗑", fontSize = 14.sp)
                }
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(text = if (isChecklist) "☑" else "✎", color = colors.accent, fontSize = 13.sp)
                    Text(
                        text = title.ifBlank { "Bez názvu" },
                        color = colors.textPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (preview.isNotBlank()) {
                    Text(
                        text = preview,
                        color = colors.textSecondary,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Text(
                text = updatedLabel,
                color = colors.textMuted,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}

@Composable
fun APLinedNotebookEditor(
    title: String,
    onTitleChange: (String) -> Unit,
    body: String,
    onBodyChange: (String) -> Unit,
    concurrentConflictBanner: String? = null,
    onOpenRevisions: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.notepadBg,
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            if (!concurrentConflictBanner.isNullOrBlank()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.statusSleepBg)
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = concurrentConflictBanner,
                        color = colors.statusSleep,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    if (onOpenRevisions != null) {
                        Text(
                            text = "Revize",
                            color = colors.accent,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier
                                .padding(start = 8.dp)
                                .clickable(onClick = onOpenRevisions)
                        )
                    }
                }
            }

            BasicTextField(
                value = title,
                onValueChange = onTitleChange,
                singleLine = true,
                textStyle = TextStyle(
                    color = colors.textPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold
                ),
                cursorBrush = SolidColor(colors.accent),
                decorationBox = { inner ->
                    Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                        if (title.isEmpty()) {
                            Text("Název poznámky…", color = colors.textMuted, fontSize = 17.sp)
                        }
                        inner()
                    }
                }
            )

            // Dvojita tenka oddelovaci linka pod nadpisem
            HorizontalDivider(
                thickness = 1.dp,
                color = colors.notepadHeaderRule,
                modifier = Modifier.padding(horizontal = 14.dp)
            )
            Spacer(modifier = Modifier.height(2.dp))
            HorizontalDivider(
                thickness = 1.dp,
                color = colors.notepadHeaderRule,
                modifier = Modifier.padding(horizontal = 14.dp)
            )

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .verticalScroll(rememberScrollState())
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 280.dp)
                ) {
                    Canvas(modifier = Modifier.matchParentSize()) {
                        val step = 32.dp.toPx()
                        var y = step
                        while (y < size.height) {
                            drawLine(
                                color = colors.notepadRule,
                                start = Offset(0f, y),
                                end = Offset(size.width, y),
                                strokeWidth = 1.dp.toPx()
                            )
                            y += step
                        }
                    }
                    BasicTextField(
                        value = body,
                        onValueChange = onBodyChange,
                        textStyle = TextStyle(
                            color = colors.textPrimary,
                            fontSize = 15.sp,
                            lineHeight = 32.sp
                        ),
                        cursorBrush = SolidColor(colors.accent),
                        decorationBox = { inner ->
                            Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                                if (body.isEmpty()) {
                                    Text("Začněte psát…", color = colors.textMuted, fontSize = 15.sp)
                                }
                                inner()
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 280.dp)
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 8. APEnclaveCard + Dual-speed APMarqueeText (32 px/s vs 24 px/s)
// ---------------------------------------------------------------------------
object APMarqueeSpeeds {
    const val PRIMARY_PX_PER_SEC: Float = 32f
    const val SECONDARY_PX_PER_SEC: Float = 24f
}

/**
 * Souvisly plynuly marquee loop aktivovany JEN pri skutecnem preteceni textu
 * a respektujici nastaveni reducedMotion.
 */
@Composable
fun APMarqueeText(
    text: String,
    color: Color,
    fontSizeSp: Float,
    fontWeight: FontWeight = FontWeight.Medium,
    speedPxPerSec: Float = APMarqueeSpeeds.PRIMARY_PX_PER_SEC,
    reducedMotion: Boolean = false,
    modifier: Modifier = Modifier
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
        val frameMs = 16L
        val stepPx = (speedPxPerSec * frameMs) / 1000f
        var offset = 0f
        while (true) {
            offset = (offset + stepPx) % cyclePx
            scrollState.scrollTo(offset.toInt())
            delay(frameMs)
        }
    }

    Box(
        modifier = modifier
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
            Row(
                modifier = Modifier.horizontalScroll(scrollState, enabled = false),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = text,
                    color = color,
                    fontSize = fontSizeSp.sp,
                    fontWeight = fontWeight,
                    maxLines = 1,
                    softWrap = false
                )
                Spacer(modifier = Modifier.width(36.dp))
                Text(
                    text = text,
                    color = color,
                    fontSize = fontSizeSp.sp,
                    fontWeight = fontWeight,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

@Composable
fun APEnclaveCard(
    primaryTitle: String,
    secondarySubtitle: String,
    monoValue: String,
    accentBarColor: Color? = null,
    onDeleteLeft: (() -> Unit)? = null,
    onPrimaryTapRight: (() -> Unit)? = null,
    primaryActionLabel: String? = null,
    reducedMotion: Boolean = false,
    modifier: Modifier = Modifier,
    footerContent: (@Composable ColumnScope.() -> Unit)? = null
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current
    val barColor = accentBarColor ?: colors.accent

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.surfaceGlass(surfaceAlpha),
        border = BorderStroke(1.dp, colors.borderStrong),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            // 3dp horni stavovy prouzek
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp)
                    .background(barColor)
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (onDeleteLeft != null) {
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
                            Text(text = "🗑", fontSize = 15.sp)
                        }
                    }
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    APMarqueeText(
                        text = primaryTitle,
                        color = colors.textPrimary,
                        fontSizeSp = 14f,
                        fontWeight = FontWeight.SemiBold,
                        speedPxPerSec = APMarqueeSpeeds.PRIMARY_PX_PER_SEC,
                        reducedMotion = reducedMotion
                    )
                    if (secondarySubtitle.isNotBlank()) {
                        APMarqueeText(
                            text = secondarySubtitle,
                            color = colors.textSecondary,
                            fontSizeSp = 12f,
                            fontWeight = FontWeight.Normal,
                            speedPxPerSec = APMarqueeSpeeds.SECONDARY_PX_PER_SEC,
                            reducedMotion = reducedMotion
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.End,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .let { m -> if (onPrimaryTapRight != null) m.clickable(onClick = onPrimaryTapRight) else m }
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
                    if (!primaryActionLabel.isNullOrBlank()) {
                        Text(
                            text = primaryActionLabel,
                            color = colors.accent,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
            if (footerContent != null) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 12.dp, end = 12.dp, bottom = 10.dp),
                    content = footerContent
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 9. APChatBubble — vc. undeliveredBreathe animace, prilohy <= 8 MB / > 8 MB, key_changed
// ---------------------------------------------------------------------------
data class APAttachmentPreview(
    val filename: String,
    val sizeBytes: Long,
    val isVideo: Boolean = false,
    val verifiedSha256: Boolean = true,
    val exifStripped: Boolean = true,
    val savedToPrivateStorage: Boolean = true
) {
    val isBigTransfer: Boolean get() = sizeBytes > 8L * 1024L * 1024L
}

@Composable
fun APChatBubble(
    text: String,
    isOutgoing: Boolean,
    timestampLabel: String,
    delivered: Boolean = true,
    senderName: String? = null,
    attachment: APAttachmentPreview? = null,
    reducedMotion: Boolean = false,
    onPlayInlineVideo: (() -> Unit)? = null,
    onAcceptBigTransfer: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current

    // Jemne pomale "dychani" svetlosti pozadi (±10 %, cyklus 2.6s) pro nedorucene zpravy
    val breatheAlpha = if (!delivered && isOutgoing && !reducedMotion) {
        val transition = rememberInfiniteTransition(label = "undeliveredBreathe")
        val anim by transition.animateFloat(
            initialValue = 0.84f,
            targetValue = 1.0f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1300, easing = LinearEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "undeliveredAlpha"
        )
        anim
    } else {
        1.0f
    }

    val bubbleShape = if (isOutgoing) {
        RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp, bottomEnd = 4.dp, bottomStart = 16.dp)
    } else {
        RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp, bottomEnd = 16.dp, bottomStart = 4.dp)
    }

    val bg = (if (isOutgoing) colors.bubbleOutBg else colors.bubbleInBg).copy(alpha = breatheAlpha)
    val borderColor = if (isOutgoing) colors.bubbleOutBorder else colors.borderSubtle
    val textColor = if (isOutgoing) colors.bubbleOutText else colors.bubbleInText

    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = if (isOutgoing) Arrangement.End else Arrangement.Start
    ) {
        Surface(
            shape = bubbleShape,
            color = bg,
            border = BorderStroke(1.dp, borderColor),
            modifier = Modifier.widthIn(max = 310.dp)
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                if (!isOutgoing && !senderName.isNullOrBlank()) {
                    Text(
                        text = senderName,
                        color = colors.accent,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }

                if (attachment != null) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = colors.bgSubtle,
                        border = BorderStroke(1.dp, colors.borderSubtle),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = (if (attachment.isVideo) "▶ " else "📎 ") + attachment.filename,
                                color = colors.textPrimary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            val sizeMb = attachment.sizeBytes / (1024.0 * 1024.0)
                            val meta = buildString {
                                append(String.format("%.2f MB", sizeMb))
                                if (attachment.verifiedSha256) append(" · SHA-256 ✓")
                                if (attachment.exifStripped) append(" · EXIF strip")
                            }
                            Text(text = meta, color = colors.textMuted, fontSize = 11.sp)

                            if (attachment.isBigTransfer) {
                                Text(
                                    text = "BlobTransfer > 8 MB (rate-limit)",
                                    color = colors.statusSleep,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.clickable { onAcceptBigTransfer?.invoke() }
                                )
                            } else if (attachment.isVideo && attachment.savedToPrivateStorage && attachment.verifiedSha256) {
                                Text(
                                    text = "Přehrát inline (0600 privátní úložiště)",
                                    color = colors.accent,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.clickable { onPlayInlineVideo?.invoke() }
                                )
                            }
                        }
                    }
                }

                if (text.isNotBlank()) {
                    Text(
                        text = text,
                        color = textColor,
                        fontSize = 14.sp,
                        lineHeight = 20.sp
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (isOutgoing && !delivered) {
                        Text(
                            text = "⏳ čeká na doručení · ",
                            color = colors.textMuted,
                            fontSize = 10.sp
                        )
                    }
                    Text(
                        text = timestampLabel,
                        color = colors.textMuted,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }
    }
}

@Composable
fun APKeyChangedBanner(
    contactName: String,
    onVerifyQr: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = colors.statusSleepBg,
        border = BorderStroke(1.dp, colors.statusSleepBorder),
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "⚠ Identitní klíč kontaktu $contactName se změnil.",
                color = colors.statusSleep,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f)
            )
            APActionPillButton(
                label = "Ověřit QR",
                onClick = onVerifyQr,
                modifier = Modifier.padding(start = 8.dp)
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 10. APReadOnlyFieldCard — Read-Only + tlacitko Kopirovat vpravo
// ---------------------------------------------------------------------------
@Composable
fun APReadOnlyFieldCard(
    label: String,
    value: String,
    onCopy: ((String) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = colors.surfaceGlass(surfaceAlpha),
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = label.uppercase(),
                    color = colors.textMuted,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.6.sp
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = value.ifBlank { "—" },
                    color = colors.textPrimary,
                    fontSize = 14.sp
                )
            }
            if (value.isNotBlank() && onCopy != null) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = colors.bgSubtle,
                    border = BorderStroke(1.dp, colors.borderStrong),
                    modifier = Modifier
                        .heightIn(min = 44.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { onCopy(value) }
                ) {
                    Box(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = stringResource(R.string.common_copy),
                            color = colors.textPrimary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun APScrollableCopyId(
    value: String,
    onCopy: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val scrollState = rememberScrollState()
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = colors.bgCode,
        border = BorderStroke(1.dp, colors.borderSubtle),
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 10.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .horizontalScroll(scrollState)
            ) {
                Text(
                    text = value.ifBlank { "—" },
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    maxLines = 1,
                    softWrap = false
                )
            }
            if (value.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = colors.bgSurface,
                    border = BorderStroke(1.dp, colors.borderStrong),
                    modifier = Modifier
                        .heightIn(min = 34.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable { onCopy(value) }
                ) {
                    Box(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = stringResource(R.string.common_copy),
                            color = colors.textPrimary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 11. APSettingsCategoryList — 7 zaoblenych minHeight 58dp kategorii
// ---------------------------------------------------------------------------
data class APSettingsCategoryItem(
    val id: String,
    val icon: String,
    val title: String,
    val subtitle: String
)

@Composable
fun APSettingsCategoryList(
    categories: List<APSettingsCategoryItem>,
    onSelect: (APSettingsCategoryItem) -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        categories.forEach { cat ->
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.surfaceGlass(surfaceAlpha),
                border = BorderStroke(1.dp, colors.borderSubtle),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 58.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { onSelect(cat) }
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(text = cat.icon, fontSize = 18.sp)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = cat.title,
                            color = colors.textPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = cat.subtitle,
                            color = colors.textSecondary,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Text(
                        text = "›",
                        color = colors.textMuted,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 12. APInFrameModal — vycentrovany dialog maxWidth 344dp, 50/50 44dp tlacitka
// ---------------------------------------------------------------------------
@Composable
fun APInFrameModal(
    title: String,
    onDismiss: () -> Unit,
    confirmLabel: String? = null,
    onConfirm: (() -> Unit)? = null,
    dismissLabel: String = "Zrušit",
    isDestructive: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = LocalAPColors.current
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
                .widthIn(max = 344.dp)
                .fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = title,
                    color = colors.textPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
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
