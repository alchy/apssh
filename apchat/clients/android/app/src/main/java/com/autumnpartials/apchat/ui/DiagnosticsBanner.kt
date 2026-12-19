package com.autumnpartials.apchat.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.APDiagnosticsState
import com.autumnpartials.apchat.design.APActionPillButton
import com.autumnpartials.apchat.design.LocalAPColors
import kotlinx.coroutines.delay

/**
 * 6stavova produkcni diagnostika APChat:
 * 1. DNS / Offline
 * 2. Cerveny MITM banner pri X25519 pin mismatch — BEZ tlacitka „Ignorovat“!
 * 3. Zivy odpocet TOTP lockoutu z `retry_after`
 * 4. Indikator sekundarniho failoveru
 * 5. Duvod selhani HW Keystore (fail-closed)
 * 6. Poskozena DB / plny disk
 */
@Composable
fun APDiagnosticsBanner(
    diagnostics: APDiagnosticsState,
    onRetryNetwork: () -> Unit,
    onOpenRelaySettings: () -> Unit,
    onDismissKeystoreReason: () -> Unit,
    onDismissStorageReason: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    val hasActiveLockout = diagnostics.totpLockoutUntilMs > nowMs
    LaunchedEffect(diagnostics.totpLockoutUntilMs) {
        while (diagnostics.totpLockoutUntilMs > System.currentTimeMillis()) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
        nowMs = System.currentTimeMillis()
    }

    if (!diagnostics.hasAnyAlert(nowMs)) return

    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        // Stav 2 (nejvyssi priorita): Cerveny MITM banner BEZ tlacitka "Ignorovat"
        if (!diagnostics.mitmMismatchMessage.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.statusDangerBg,
                border = BorderStroke(1.5.dp, colors.statusDanger),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "⛔ KRITICKÉ VAROVÁNÍ MITM · X25519 PIN NESOUHLASÍ",
                        color = colors.statusDanger,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = diagnostics.mitmMismatchMessage,
                        color = colors.textPrimary,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                    // ZADNE tlacitko "Ignorovat" ani "Pokracovat"! Pouze bezpecna kontrola pinu.
                    APActionPillButton(
                        label = "Zkontrolovat X25519 pin v Nastavení",
                        onClick = onOpenRelaySettings,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }

        // Stav 6: Poskozena DB / plny disk
        if (!diagnostics.storageErrorReason.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.statusDangerBg,
                border = BorderStroke(1.dp, colors.statusDangerBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "💾 Chyba úložiště / databáze",
                            color = colors.statusDanger,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = diagnostics.storageErrorReason,
                            color = colors.textPrimary,
                            fontSize = 11.sp
                        )
                    }
                    OutlinedButton(
                        onClick = onDismissStorageReason,
                        modifier = Modifier.heightIn(min = 44.dp)
                    ) { Text("OK", fontSize = 12.sp) }
                }
            }
        }

        // Stav 5: Duvod selhani HW Keystore
        if (!diagnostics.keystoreFailureReason.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.statusDangerBg,
                border = BorderStroke(1.dp, colors.statusDangerBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "🔐 Selhání HW Keystore (fail-closed)",
                            color = colors.statusDanger,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = diagnostics.keystoreFailureReason,
                            color = colors.textPrimary,
                            fontSize = 11.sp
                        )
                    }
                    OutlinedButton(
                        onClick = onDismissKeystoreReason,
                        modifier = Modifier.heightIn(min = 44.dp)
                    ) { Text("OK", fontSize = 12.sp) }
                }
            }
        }

        // Stav 3: Zivy odpocet TOTP lockoutu z retry_after
        if (hasActiveLockout) {
            val remSec = ((diagnostics.totpLockoutUntilMs - nowMs + 999L) / 1000L).coerceAtLeast(1L)
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.statusSleepBg,
                border = BorderStroke(1.dp, colors.statusSleepBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "⏳ TOTP lockout aktivní — další pokus za ${remSec} s",
                        color = colors.statusSleep,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }

        // Stav 1: DNS / Offline
        if (diagnostics.isOffline) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.statusOfflineBg,
                border = BorderStroke(1.dp, colors.statusOfflineBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "○ Offline / DNS nedostupné",
                            color = colors.textPrimary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        if (diagnostics.offlineDetail.isNotBlank()) {
                            Text(
                                text = diagnostics.offlineDetail,
                                color = colors.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                    }
                    APActionPillButton(
                        label = "Zkusit znovu",
                        onClick = onRetryNetwork
                    )
                }
            }
        }

        // Stav 4: Indikator sekundarniho failoveru
        if (diagnostics.secondaryFailoverActive) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.statusSleepBg,
                border = BorderStroke(1.dp, colors.statusSleepBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "⇄ Aktivní sekundární failover relay" +
                            if (diagnostics.secondaryFailoverHost.isNotBlank()) {
                                " (${diagnostics.secondaryFailoverHost})"
                            } else "",
                        color = colors.statusSleep,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        }
    }
}
