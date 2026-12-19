package com.autumnpartials.apchat.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.APMainTab
import com.autumnpartials.apchat.bridge.TotpEnclavePort
import com.autumnpartials.apchat.design.APGlobalVisibilityBar
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APTheme
import com.autumnpartials.apchat.design.APWallpaperLayer
import com.autumnpartials.apchat.design.LocalAPColors
import com.autumnpartials.apchat.design.LocalAPSurfaceAlpha
import kotlinx.coroutines.delay

@Composable
fun APChatApp(
    viewModel: APChatViewModel,
    totpEnclave: TotpEnclavePort?,
    onSecureScreenChanged: (Boolean) -> Unit
) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    var dynamicSectionTitle by remember { mutableStateOf(state.activeTab.title) }

    LaunchedEffect(state.activeTab) {
        dynamicSectionTitle = state.activeTab.title
    }

    // Periodicky tick fronty budicku (1x za 5 s)
    LaunchedEffect(Unit) {
        while (true) {
            viewModel.tickAlarms(System.currentTimeMillis())
            delay(5000L)
        }
    }

    LaunchedEffect(state.toastMessage) {
        if (state.toastMessage != null) {
            delay(2400L)
            viewModel.clearToast()
        }
    }

    APTheme(
        palette = state.palette,
        mode = state.themeMode,
        surfaceAlpha = state.surfaceAlpha
    ) {
        val colors = LocalAPColors.current
        val surfaceAlpha = LocalAPSurfaceAlpha.current

        APWallpaperLayer(wallpaperKind = state.wallpaperKind) {
            Column(modifier = Modifier.fillMaxSize()) {
                // 1. Pevna horni lista viditelnosti + chronologicky budicek
                APGlobalVisibilityBar(
                    isInvisible = state.visibility.isInvisible,
                    isSleep = state.visibility.isSleep,
                    nextActiveAlarm = state.nextActiveAlarm?.toBadgeSummary(),
                    sectionTitle = dynamicSectionTitle,
                    onToggleInvisible = viewModel::toggleInvisible,
                    onOpenAlarm = { badge -> viewModel.openAlarmModal(badge.id) },
                    onToggleSleep = viewModel::toggleSleep,
                    reducedMotion = state.reducedMotion
                )

                // 2. Obsah aktualni zalozky
                Box(modifier = Modifier.weight(1f)) {
                    when (state.activeTab) {
                        APMainTab.Contacts -> ContactsScreen(
                            state = state,
                            onUpsertContact = viewModel::upsertContact,
                            onRemoveContact = viewModel::removeContact,
                            onCreateGroup = viewModel::createGroup,
                            onOpenChatWithContact = { viewModel.selectTab(APMainTab.Chats) },
                            onCopyText = { value ->
                                copyPlainText(context, value)
                                viewModel.showToast("Zkopírováno do schránky")
                            },
                            onSecureScreenChanged = onSecureScreenChanged
                        )

                        APMainTab.Chats -> ChatsScreen(
                            state = state,
                            onSendMessage = viewModel::sendMessage,
                            onSetMute = viewModel::setConversationMute,
                            onUpsertNote = viewModel::upsertNote,
                            onDeleteNote = viewModel::deleteNote,
                            onAddAlarm = viewModel::addAlarm,
                            onCancelAlarm = viewModel::cancelAlarm,
                            onAcknowledgeAlarm = viewModel::acknowledgeAlarm,
                            onSectionTitleChange = { dynamicSectionTitle = it }
                        )

                        APMainTab.Settings -> SettingsScreen(
                            state = state,
                            totpEnclave = totpEnclave,
                            onSetPalette = viewModel::setPalette,
                            onSetThemeMode = viewModel::setThemeMode,
                            onSetWallpaper = viewModel::setWallpaper,
                            onSetSurfaceAlpha = viewModel::setSurfaceAlpha,
                            onRegisterDevice = viewModel::registerDevice,
                            onRevokeDevice = viewModel::revokeDevice,
                            onNavigateToTotp = { viewModel.selectTab(APMainTab.Totp) },
                            onCopyText = { value ->
                                copyPlainText(context, value)
                                viewModel.showToast("Zkopírováno do schránky")
                            },
                            onSecureScreenChanged = onSecureScreenChanged
                        )

                        APMainTab.Totp -> TotpVaultScreen(
                            totpEnclave = totpEnclave,
                            autoLock = viewModel.totpAutoLock,
                            reducedMotion = state.reducedMotion,
                            onBackFromLocked = { viewModel.selectTab(APMainTab.Chats) },
                            onSecureScreenChanged = onSecureScreenChanged,
                            onToast = viewModel::showToast
                        )
                    }

                    if (!state.toastMessage.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = colors.bgActive,
                            border = BorderStroke(1.dp, colors.borderStrong),
                            modifier = Modifier
                                .align(Alignment.BottomCenter)
                                .padding(12.dp)
                        ) {
                            Text(
                                text = state.toastMessage!!,
                                color = colors.textPrimary,
                                fontSize = 12.sp,
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                            )
                        }
                    }
                }

                // 3. Spodni navigace v zavaznem poradi: Kontakty · Chaty · Nastaveni · TOTP
                Surface(
                    color = colors.surfaceGlass(surfaceAlpha),
                    border = BorderStroke(1.dp, colors.borderSubtle),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 6.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        APMainTab.entries.forEach { tab ->
                            val selected = state.activeTab == tab
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = if (selected) colors.accentSoft else colors.bgSubtle,
                                border = BorderStroke(
                                    1.dp,
                                    if (selected) colors.accentBorder else colors.borderSubtle
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 44.dp)
                                    .clickable { viewModel.selectTab(tab) }
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Text(
                                        text = tab.title,
                                        color = if (selected) colors.accent else colors.textSecondary,
                                        fontSize = 12.sp,
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                        maxLines = 1
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Modal vyzvanejiciho / aktivniho budicku z horni listy
        val alarm = state.ringingAlarmModal
        if (alarm != null) {
            APInFrameModal(
                title = "⏰ ${alarm.title}",
                onDismiss = viewModel::dismissAlarmModal
            ) {
                Text(
                    text = alarm.formattedTime(),
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = alarm.repeatSummary(),
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    OutlinedButton(
                        onClick = { viewModel.cancelAlarm(alarm.id) },
                        border = BorderStroke(1.dp, colors.statusDangerBorder),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = colors.statusDangerBg,
                            contentColor = colors.statusDanger
                        ),
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) { Text("Zrušit", fontSize = 12.sp) }

                    OutlinedButton(
                        onClick = { viewModel.snoozeAlarm(alarm.id) },
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) { Text("+5 min", fontSize = 12.sp) }

                    Button(
                        onClick = { viewModel.acknowledgeAlarm(alarm.id) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.accent,
                            contentColor = colors.onAccent
                        ),
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) { Text("Mám to ✓", fontSize = 12.sp) }
                }
            }
        }
    }
}

private fun copyPlainText(context: Context, value: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText("APChat", value))
}
