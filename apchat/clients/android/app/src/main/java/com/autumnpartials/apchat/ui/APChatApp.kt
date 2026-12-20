package com.autumnpartials.apchat.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.APChatViewModel
import com.autumnpartials.apchat.bridge.APMainTab
import com.autumnpartials.apchat.bridge.TotpEnclaveStatusPort
import com.autumnpartials.apchat.bridge.TotpEnclaveStatusSnapshot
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
    totpStatusPort: TotpEnclaveStatusPort?,
    onOpenTotpEnclave: () -> Unit,
    onSecureScreenChanged: (Boolean) -> Unit,
    onCleanupHardwareKeys: () -> Unit = {}
) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    var dynamicSectionTitle by remember { mutableStateOf(state.activeTab.title) }
    var showOnboardingWizard by remember { mutableStateOf(false) }
    var pendingSettingsCategoryId by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(state.activeTab) {
        dynamicSectionTitle = state.activeTab.title
        if (state.activeTab != APMainTab.Settings) {
            pendingSettingsCategoryId = null
        }
    }

    // Systemovy BackHandler pro modaly, pruvodce a navrat z jinych zalozek na Chaty
    BackHandler(
        enabled = state.ringingAlarmModal != null || showOnboardingWizard ||
            (state.isRegistered && state.activeTab != APMainTab.Chats)
    ) {
        when {
            state.ringingAlarmModal != null -> viewModel.dismissAlarmModal()
            showOnboardingWizard -> showOnboardingWizard = false
            state.isRegistered && state.activeTab != APMainTab.Chats -> viewModel.selectTab(APMainTab.Chats)
        }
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
            if (!state.isRegistered) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .safeDrawingPadding()
                        .imePadding()
                ) {
                    if (state.isCoreStarting) {
                        LinearProgressIndicator(
                            color = colors.accent,
                            trackColor = colors.bgSubtle,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    APDiagnosticsBanner(
                        diagnostics = state.diagnostics,
                        onRetryNetwork = viewModel::onNetworkChanged,
                        onOpenRelaySettings = { showOnboardingWizard = true },
                        onDismissKeystoreReason = viewModel::clearKeystoreDiagnostic,
                        onDismissStorageReason = viewModel::clearStorageDiagnostic
                    )
                    FirstRunOnboardingScreen(
                        onStartRegistration = { showOnboardingWizard = true },
                        onOpenTotpEnclave = onOpenTotpEnclave
                    )
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .safeDrawingPadding()
                        .imePadding()
                ) {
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

                    // 6stavova produkcni diagnostika (vc. nezaviratelneho cerveneho MITM banneru)
                    APDiagnosticsBanner(
                        diagnostics = state.diagnostics,
                        onRetryNetwork = viewModel::onNetworkChanged,
                        onOpenRelaySettings = {
                            pendingSettingsCategoryId = "relay"
                            viewModel.selectTab(APMainTab.Settings)
                        },
                        onDismissKeystoreReason = viewModel::clearKeystoreDiagnostic,
                        onDismissStorageReason = viewModel::clearStorageDiagnostic
                    )

                    // Aktivni E2EE hovor
                    val call = state.activeCall
                    if (call != null) {
                        Surface(
                            color = colors.statusOnlineBg,
                            border = BorderStroke(1.dp, colors.statusOnlineBorder),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 4.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "🎙 ${call.peerName} · ${call.statusLabel}",
                                    color = colors.statusOnline,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f)
                                )
                                OutlinedButton(
                                    onClick = viewModel::hangupCall,
                                    border = BorderStroke(1.dp, colors.statusDangerBorder),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = colors.statusDangerBg,
                                        contentColor = colors.statusDanger
                                    ),
                                    modifier = Modifier.heightIn(min = 44.dp)
                                ) {
                                    Text("Zavěsit", fontSize = 12.sp)
                                }
                            }
                        }
                    }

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
                                onSecureScreenChanged = onSecureScreenChanged,
                                onCreatePersonalInvite = viewModel::createPersonalInvite,
                                onSubmitInviteCode = viewModel::submitScannedOrManualInvite,
                                onConfirmInviteSafety = viewModel::confirmInviteSafetyCode,
                                onRejectInviteSafety = viewModel::rejectInviteSafetyCode,
                                onCancelPersonalInvite = viewModel::cancelPersonalInvite,
                                onStartCall = { contact -> viewModel.startCall(contact) }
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
                                onSectionTitleChange = { dynamicSectionTitle = it },
                                onVerifyKeyInContacts = { viewModel.selectTab(APMainTab.Contacts) }
                            )

                            APMainTab.Settings -> SettingsScreen(
                                state = state,
                                totpStatusPort = totpStatusPort,
                                onOpenTotpEnclave = onOpenTotpEnclave,
                                onSetPalette = viewModel::setPalette,
                                onSetThemeMode = viewModel::setThemeMode,
                                onSetWallpaper = viewModel::setWallpaper,
                                onSetSurfaceAlpha = viewModel::setSurfaceAlpha,
                                onRegisterDevice = viewModel::registerDevice,
                                onRevokeDevice = viewModel::revokeDevice,
                                onNavigateToTotp = onOpenTotpEnclave,
                                onCopyText = { value ->
                                    copyPlainText(context, value)
                                    viewModel.showToast("Zkopírováno do schránky")
                                },
                                onSecureScreenChanged = onSecureScreenChanged,
                                initialCategoryId = pendingSettingsCategoryId,
                                onKeystoreFailure = viewModel::reportKeystoreFailure,
                                onWipeDevice = { viewModel.wipeDevice(onCleanupHardwareKeys) }
                            )

                            APMainTab.Totp -> TotpEnclaveLauncherBridgeScreen(
                                status = state.totpStatus,
                                onOpenTotpEnclave = onOpenTotpEnclave,
                                onLockVault = viewModel::lockTotpEnclave,
                                onRefreshStatus = viewModel::refreshTotpEnclaveStatus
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
                                        .clickable {
                                            if (tab == APMainTab.Totp) {
                                                // TOTP UI bezi vyhradne v samostatne TotpEnclaveActivity (:totp)!
                                                viewModel.selectTab(APMainTab.Totp)
                                                onOpenTotpEnclave()
                                            } else {
                                                viewModel.selectTab(tab)
                                            }
                                        }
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
        }

        if (showOnboardingWizard && !state.isRegistered) {
            DeviceRegistrationWizard(
                realm = "apchat",
                totpStatusPort = totpStatusPort,
                onOpenTotpEnclave = onOpenTotpEnclave,
                onSecureScreenChanged = onSecureScreenChanged,
                onDismiss = { showOnboardingWizard = false },
                onCompleted = { device, primary, secondary ->
                    viewModel.registerDevice(device, primary, secondary)
                    showOnboardingWizard = false
                },
                onKeystoreFailure = viewModel::reportKeystoreFailure
            )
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

/**
 * Bez-tajemstvi karta v hlavnim procesu: zobrazuje pouze stav `:totp` enklavy z `ITotpEnclave.getStatusJson()`
 * a otevira samostatnou `TotpEnclaveActivity` (`android:process=":totp"`) pres explicitni interni `Intent`.
 */
@Composable
private fun TotpEnclaveLauncherBridgeScreen(
    status: TotpEnclaveStatusSnapshot,
    onOpenTotpEnclave: () -> Unit,
    onLockVault: () -> Unit,
    onRefreshStatus: () -> Unit
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current

    LaunchedEffect(Unit) {
        onRefreshStatus()
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surfaceGlass(surfaceAlpha),
            border = BorderStroke(1.dp, colors.borderStrong),
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 420.dp)
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = "Izolovaná TOTP enkláva (:totp)",
                    color = colors.textPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Veškeré TOTP kódy, PIN, biometrie, přidání otpauth:// i offline migrace (.aptotp / multi-QR) běží výhradně v samostatném OS procesu :totp s ochranou FLAG_SECURE a PR_SET_DUMPABLE = 0.",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 18.sp
                )

                val stateLabel = when {
                    status.unlocked -> "Odemčeno v procesu :totp"
                    status.vaultExists -> "Zamčeno (šifrovaný trezor připraven)"
                    else -> "Trezor zatím nebyl inicializován"
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.bgCode,
                    border = BorderStroke(1.dp, colors.borderSubtle),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "Stav enklávy: $stateLabel",
                            color = if (status.unlocked) colors.statusOnline else colors.textPrimary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        val remSec = status.remainingLockoutSec()
                        if (remSec > 0) {
                            Text(
                                text = "Lockout aktivní: $remSec s",
                                color = colors.statusSleep,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                        }
                    }
                }

                Button(
                    onClick = onOpenTotpEnclave,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 46.dp)
                ) {
                    Text(
                        text = "Otevřít izolovanou TOTP enklávu (:totp)",
                        fontWeight = FontWeight.SemiBold
                    )
                }

                if (status.unlocked) {
                    OutlinedButton(
                        onClick = onLockVault,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 44.dp)
                    ) {
                        Text("Zamknout trezor (:totp)", fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

private fun copyPlainText(context: Context, value: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText("APChat", value))
}

@Composable
private fun FirstRunOnboardingScreen(
    onStartRegistration: () -> Unit,
    onOpenTotpEnclave: () -> Unit
) {
    val colors = LocalAPColors.current
    val surfaceAlpha = LocalAPSurfaceAlpha.current

    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surfaceGlass(surfaceAlpha),
            border = BorderStroke(1.dp, colors.borderStrong),
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 420.dp)
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 28.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.accent,
                    modifier = Modifier.size(56.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text(
                            text = "AP",
                            color = colors.onAccent,
                            fontSize = 22.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                }

                Text(
                    text = "APChat",
                    color = colors.textPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold
                )

                Text(
                    text = "End-to-end šifrovaná komunikace s hardwarovými klíči P-256 v Android Keystore, nezávislými X25519 relay piny a fyzicky oddělenou TOTP enklávou (:totp).",
                    color = colors.textSecondary,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    textAlign = TextAlign.Center
                )

                Spacer(modifier = Modifier.height(6.dp))

                Button(
                    onClick = onStartRegistration,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 46.dp)
                ) {
                    Text(
                        text = "Spustit registraci zařízení",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }

                OutlinedButton(
                    onClick = onOpenTotpEnclave,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 44.dp)
                ) {
                    Text(
                        text = "Otevřít TOTP enklávu (:totp)",
                        fontSize = 13.sp
                    )
                }
            }
        }
    }
}
