package com.autumnpartials.apchat.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.APChatUiState
import com.autumnpartials.apchat.bridge.APRegisteredDevice
import com.autumnpartials.apchat.bridge.APRelayEndpoint
import com.autumnpartials.apchat.bridge.TotpEnclaveStatusPort
import com.autumnpartials.apchat.design.APActionPillButton
import com.autumnpartials.apchat.design.APColorPalette
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APNavPillButton
import com.autumnpartials.apchat.design.APReadOnlyFieldCard
import com.autumnpartials.apchat.design.APSettingsCategoryItem
import com.autumnpartials.apchat.design.APSettingsCategoryList
import com.autumnpartials.apchat.design.APThemeMode
import com.autumnpartials.apchat.design.APThemeSpec
import com.autumnpartials.apchat.design.APWallpaperKind
import com.autumnpartials.apchat.design.LocalAPColors

private val ANDROID_SETTINGS_CATEGORIES = listOf(
    APSettingsCategoryItem(
        id = "devices",
        icon = "📱",
        title = "Registrace & Moje zařízení",
        subtitle = "ECDSA P-256 klíče, seznam zařízení, průvodce registrací"
    ),
    APSettingsCategoryItem(
        id = "relay",
        icon = "🌐",
        title = "Připojení a Relay",
        subtitle = "Primární & Sekundární failover, nezávislé X25519 piny, P2P"
    ),
    APSettingsCategoryItem(
        id = "notifications",
        icon = "🔔",
        title = "Notifikace a Zvuky",
        subtitle = "Soukromí na zamčené obrazovce, zvuky pro 6 kategorií"
    ),
    APSettingsCategoryItem(
        id = "calls",
        icon = "🎙",
        title = "Hovory a Audio",
        subtitle = "Opus, Hudební PCM 48 kHz, adaptivní video, výstup audia"
    ),
    APSettingsCategoryItem(
        id = "privacy",
        icon = "🛡",
        title = "Soukromí a Bezpečnost",
        subtitle = "Viditelnost, Sleep, TOTP auto-lock, EXIF strip, vlastní atributy"
    ),
    APSettingsCategoryItem(
        id = "appearance",
        icon = "🎨",
        title = "Vzhled a Jazyk",
        subtitle = "Tmavý/Světlý motiv, 4 klidné palety, tapeta & průsvitnost"
    ),
    APSettingsCategoryItem(
        id = "backup",
        icon = "💾",
        title = "Záloha účtu & Přenos",
        subtitle = "Záloha chatového účtu (TOTP migrace výhradně v záložce TOTP)"
    )
)

@Composable
fun SettingsScreen(
    state: APChatUiState,
    totpStatusPort: TotpEnclaveStatusPort?,
    onOpenTotpEnclave: () -> Unit,
    onSetPalette: (APColorPalette) -> Unit,
    onSetThemeMode: (APThemeMode) -> Unit,
    onSetWallpaper: (APWallpaperKind) -> Unit,
    onSetSurfaceAlpha: (Float) -> Unit,
    onRegisterDevice: (APRegisteredDevice, APRelayEndpoint, APRelayEndpoint?) -> Unit,
    onRevokeDevice: (String) -> Unit,
    onNavigateToTotp: () -> Unit,
    onCopyText: (String) -> Unit,
    onSecureScreenChanged: (Boolean) -> Unit,
    initialCategoryId: String? = null,
    onKeystoreFailure: (String) -> Unit = {},
    onWipeDevice: () -> Unit = {}
) {
    val colors = LocalAPColors.current
    var selectedCategoryId by remember(initialCategoryId) { mutableStateOf(initialCategoryId) }
    var showRegistrationWizard by remember { mutableStateOf(false) }
    var confirmRevokeDevice by remember { mutableStateOf<APRegisteredDevice?>(null) }
    var confirmWipeDevice by remember { mutableStateOf(false) }

    BackHandler(
        enabled = showRegistrationWizard || confirmRevokeDevice != null ||
            confirmWipeDevice || selectedCategoryId != null
    ) {
        when {
            confirmWipeDevice -> confirmWipeDevice = false
            confirmRevokeDevice != null -> confirmRevokeDevice = null
            showRegistrationWizard -> showRegistrationWizard = false
            selectedCategoryId != null -> selectedCategoryId = null
        }
    }

    if (selectedCategoryId == null) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            item {
                APSettingsCategoryList(
                    categories = ANDROID_SETTINGS_CATEGORIES,
                    onSelect = { selectedCategoryId = it.id }
                )
            }
        }
    } else {
        val category = ANDROID_SETTINGS_CATEGORIES.first { it.id == selectedCategoryId }
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                APNavPillButton(label = "Nastavení", onClick = { selectedCategoryId = null })
                Text(
                    text = category.title,
                    color = colors.textPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }

            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                when (selectedCategoryId) {
                    "devices" -> {
                        item {
                            APActionPillButton(
                                label = "Spustit průvodce registrací zařízení (realm apchat)",
                                onClick = { showRegistrationWizard = true },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                        item {
                            Text(
                                text = "Moje registrovaná zařízení (device_list)",
                                color = colors.textMuted,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        state.devices.forEach { dev ->
                            item(key = dev.deviceIdHex) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = colors.bgSurface,
                                    border = BorderStroke(1.dp, colors.borderSubtle),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier.padding(12.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        // Destruktivni Odvolat VZDY vlevo + pres APInFrameModal
                                        if (!dev.isCurrentDevice) {
                                            OutlinedButton(
                                                onClick = { confirmRevokeDevice = dev },
                                                shape = RoundedCornerShape(8.dp),
                                                border = BorderStroke(1.dp, colors.statusDangerBorder),
                                                colors = ButtonDefaults.outlinedButtonColors(
                                                    containerColor = colors.statusDangerBg,
                                                    contentColor = colors.statusDanger
                                                ),
                                                modifier = Modifier.heightIn(min = 44.dp)
                                            ) {
                                                Text("Odvolat", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                            }
                                        }
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = dev.name,
                                                color = colors.textPrimary,
                                                fontSize = 14.sp,
                                                fontWeight = FontWeight.SemiBold
                                            )
                                            Text(
                                                text = "${dev.platform} · ${dev.lastActiveLabel}",
                                                color = colors.textSecondary,
                                                fontSize = 12.sp
                                            )
                                            Text(
                                                text = "ID: ${dev.deviceIdHex.take(16)}…",
                                                color = colors.textMuted,
                                                fontFamily = FontFamily.Monospace,
                                                fontSize = 11.sp
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    "relay" -> {
                        item {
                            APReadOnlyFieldCard(
                                label = "Primární Relay",
                                value = state.primaryRelay.hostPort,
                                onCopy = onCopyText
                            )
                        }
                        item {
                            APReadOnlyFieldCard(
                                label = "Primární X25519 service_key (nezávislý pin)",
                                value = state.primaryRelay.pinnedServiceKeyX25519Hex,
                                onCopy = onCopyText
                            )
                        }
                        item {
                            APReadOnlyFieldCard(
                                label = "Sekundární Relay (Active-Passive failover)",
                                value = state.secondaryRelay.hostPort,
                                onCopy = onCopyText
                            )
                        }
                        item {
                            APReadOnlyFieldCard(
                                label = "Sekundární X25519 service_key (nezávislý pin)",
                                value = state.secondaryRelay.pinnedServiceKeyX25519Hex,
                                onCopy = onCopyText
                            )
                        }
                    }

                    "notifications" -> {
                        val categories = listOf(
                            "1:1 zprávy", "Skupinové zprávy", "Příchozí hovor",
                            "Budík / Připomenutí", "Online alert (> 30 min offline)", "Bezpečnostní upozornění"
                        )
                        categories.forEach { catName ->
                            item {
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = colors.bgSurface,
                                    border = BorderStroke(1.dp, colors.borderSubtle),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier.padding(12.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(catName, color = colors.textPrimary, fontSize = 14.sp)
                                        Text("▶ Náhled", color = colors.accent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }
                        }
                    }

                    "calls" -> {
                        item { APReadOnlyFieldCard("Hlasový kodek", "Opus (adaptivní bitrate)") }
                        item { APReadOnlyFieldCard("Hudební režim", "Bezztrátový PCM 48 kHz (priorita audia před videem)") }
                        item { APReadOnlyFieldCard("Výchozí audio výstup", "Sluchátko / Bluetooth / Reproduktor") }
                    }

                    "privacy" -> {
                        item {
                            var exifStrip by remember { mutableStateOf(true) }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Automatické ořezání EXIF/GPS metadat", color = colors.textPrimary, fontSize = 14.sp)
                                Switch(checked = exifStrip, onCheckedChange = { exifStrip = it })
                            }
                        }
                        item {
                            APReadOnlyFieldCard(
                                label = "TOTP auto-lock politika",
                                value = "90 s nečinnosti + okamžitě při opuštění záložky nebo ON_STOP"
                            )
                        }
                        item {
                            APReadOnlyFieldCard(
                                label = "Globální schéma vlastních atributů",
                                value = state.customAttrSchema.joinToString(" · ")
                            )
                        }
                    }

                    "appearance" -> {
                        item {
                            Text("Režim motivu", color = colors.textMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                APThemeMode.entries.forEach { mode ->
                                    val selected = state.themeMode == mode
                                    APActionPillButton(
                                        label = (if (selected) "● " else "") + if (mode == APThemeMode.Dark) "Tmavý (#121316)" else "Světlý (≤ #EEEEEE)",
                                        onClick = { onSetThemeMode(mode) },
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                        }
                        item {
                            Text("Barevná paleta (4 klidné palety)", color = colors.textMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                APColorPalette.entries.forEach { palette ->
                                    val selected = state.palette == palette
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = if (selected) colors.accentSoft else colors.bgSurface,
                                        border = BorderStroke(1.dp, if (selected) colors.accentBorder else colors.borderSubtle),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .heightIn(min = 44.dp)
                                            .clickable { onSetPalette(palette) }
                                    ) {
                                        Text(
                                            text = (if (selected) "● " else "○ ") + palette.label,
                                            color = if (selected) colors.accent else colors.textPrimary,
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.Medium,
                                            modifier = Modifier.padding(12.dp)
                                        )
                                    }
                                }
                            }
                        }
                        item {
                            Text("Tapeta pozadí", color = colors.textMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                APWallpaperKind.entries.forEach { kind ->
                                    val selected = state.wallpaperKind == kind
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = if (selected) colors.accentSoft else colors.bgSurface,
                                        border = BorderStroke(1.dp, if (selected) colors.accentBorder else colors.borderSubtle),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .heightIn(min = 44.dp)
                                            .clickable { onSetWallpaper(kind) }
                                    ) {
                                        Text(
                                            text = (if (selected) "● " else "○ ") + kind.label,
                                            color = if (selected) colors.accent else colors.textPrimary,
                                            fontSize = 13.sp,
                                            modifier = Modifier.padding(10.dp)
                                        )
                                    }
                                }
                            }
                        }
                        item {
                            val minAlpha = if (state.themeMode == APThemeMode.Dark) {
                                APThemeSpec.MIN_SURFACE_ALPHA_DARK
                            } else {
                                APThemeSpec.MIN_SURFACE_ALPHA_LIGHT
                            }
                            Text(
                                text = "Průsvitnost karet: ${(state.surfaceAlpha * 100).toInt()} % (min ${(minAlpha * 100).toInt()} %)",
                                color = colors.textSecondary,
                                fontSize = 13.sp
                            )
                            Slider(
                                value = state.surfaceAlpha.coerceIn(minAlpha, 1.0f),
                                onValueChange = onSetSurfaceAlpha,
                                valueRange = minAlpha..1.0f
                            )
                        }
                    }

                    "backup" -> {
                        item {
                            APReadOnlyFieldCard(
                                label = "Záloha účtu APChat",
                                value = "Šifrovaná záloha lokálního adresáře a nastavení účtu."
                            )
                        }
                        item {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = colors.statusSleepBg,
                                border = BorderStroke(1.dp, colors.statusSleepBorder),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        text = "Izolace TOTP enklávy: Záloha a migrace TOTP (.aptotp, offline multi-QR) nikdy neběží z Nastavení chatu.",
                                        color = colors.statusSleep,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium
                                    )
                                    APActionPillButton(
                                        label = "Přejít do izolované záložky TOTP ›",
                                        onClick = onNavigateToTotp,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                }
                            }
                        }
                        item {
                            // Destruktivni wipe zarizeni VLEVO + potvrzovaci modal
                            Row(modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(
                                    onClick = { confirmWipeDevice = true },
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, colors.statusDangerBorder),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = colors.statusDangerBg,
                                        contentColor = colors.statusDanger
                                    ),
                                    modifier = Modifier.heightIn(min = 44.dp)
                                ) {
                                    Text("Bezpečně smazat zařízení (wipeDevice)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showRegistrationWizard) {
        DeviceRegistrationWizard(
            realm = "apchat",
            totpStatusPort = totpStatusPort,
            onOpenTotpEnclave = onOpenTotpEnclave,
            onSecureScreenChanged = onSecureScreenChanged,
            onDismiss = { showRegistrationWizard = false },
            onCompleted = { device, primary, secondary ->
                onRegisterDevice(device, primary, secondary)
                showRegistrationWizard = false
            },
            onKeystoreFailure = onKeystoreFailure
        )
    }

    if (confirmWipeDevice) {
        APInFrameModal(
            title = "Opravdu bezpečně smazat zařízení?",
            onDismiss = { confirmWipeDevice = false },
            confirmLabel = "Smazat (wipeDevice)",
            isDestructive = true,
            onConfirm = {
                confirmWipeDevice = false
                onWipeDevice()
            }
        ) {
            Text(
                text = "Provede se crypto-shred lokální šifrované databáze, odhlášení ze serveru, zamknutí :totp enklávy a smazání hardwarových klíčů z Android Keystore.",
                color = colors.textSecondary,
                fontSize = 13.sp
            )
        }
    }

    if (confirmRevokeDevice != null) {
        val target = confirmRevokeDevice!!
        APInFrameModal(
            title = "Opravdu odvolat zařízení?",
            onDismiss = { confirmRevokeDevice = null },
            confirmLabel = "Odvolat",
            isDestructive = true,
            onConfirm = {
                onRevokeDevice(target.deviceIdHex)
                confirmRevokeDevice = null
            }
        ) {
            Text(
                text = "Zařízení „${target.name}“ ztratí přístup k účtu APChat.",
                color = colors.textSecondary,
                fontSize = 13.sp
            )
        }
    }
}
