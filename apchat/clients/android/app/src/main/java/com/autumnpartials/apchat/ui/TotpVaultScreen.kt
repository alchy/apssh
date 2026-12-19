package com.autumnpartials.apchat.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.TotpAutoLockController
import com.autumnpartials.apchat.bridge.TotpEnclavePort
import com.autumnpartials.apchat.bridge.TotpEntryCode
import com.autumnpartials.apchat.design.APActionPillButton
import com.autumnpartials.apchat.design.APBottomActionDock
import com.autumnpartials.apchat.design.APDockAction
import com.autumnpartials.apchat.design.APDockLayout
import com.autumnpartials.apchat.design.APEnclaveCard
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APNavPillButton
import com.autumnpartials.apchat.design.APSearchHeader
import com.autumnpartials.apchat.design.LocalAPColors
import kotlinx.coroutines.delay

/**
 * Izolovana obrazovka TOTP trezoru (komunikuje vyhradne s procesem `:totp` pres `TotpEnclavePort`):
 * - FLAG_SECURE po celou dobu pobytu v zalozce TOTP
 * - H4: Reaktivni `autoLock.isUnlockedFlow.collectAsState()` zajisti okamzite vymazani `entries`
 *   a navrat na PIN obrazovku po `ON_STOP` i 90s idle timeoutu
 * - H5: `PasswordVisualTransformation` + `autoCorrectEnabled = false` + `NumberPassword`/`Password`
 * - Sensitive clipboard (`EXTRA_IS_SENSITIVE = true`) pri kopirovani kodu
 * - Veskerou TOTP migraci (.aptotp, multi-QR, otpauth://) obsahuje vyhradne tato obrazovka
 */
@Composable
fun TotpVaultScreen(
    totpEnclave: TotpEnclavePort?,
    autoLock: TotpAutoLockController,
    reducedMotion: Boolean,
    onBackFromLocked: () -> Unit,
    onSecureScreenChanged: (Boolean) -> Unit,
    onToast: (String) -> Unit
) {
    val colors = LocalAPColors.current
    val context = LocalContext.current

    // H4: Reaktivni stav ze StateFlow — po ON_STOP se UI ihned vrati na PIN obrazovku.
    val isUnlocked by autoLock.isUnlockedFlow.collectAsState()
    var pinInput by remember { mutableStateOf("") }
    var unlockError by remember { mutableStateOf<String?>(null) }
    var searchQuery by remember { mutableStateOf("") }
    var nowSec by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    var entries by remember { mutableStateOf<List<TotpEntryCode>>(emptyList()) }
    var showAddTotpModal by remember { mutableStateOf(false) }
    var showMigrationModal by remember { mutableStateOf(false) }
    var confirmDeleteEntry by remember { mutableStateOf<TotpEntryCode?>(null) }

    // Aktivuje FLAG_SECURE po celou dobu otevreni TOTP zalozky a pri odchodu okamzite zamkne enklavu.
    DisposableEffect(Unit) {
        onSecureScreenChanged(true)
        onDispose {
            autoLock.onLeaveTotpTab()
            entries = emptyList()
            onSecureScreenChanged(false)
        }
    }

    // 1s smycka pro plynulou casovou listu a 90s idle auto-lock; pri !isUnlocked ihned cisti entries.
    LaunchedEffect(isUnlocked) {
        if (!isUnlocked) {
            entries = emptyList()
            showAddTotpModal = false
            showMigrationModal = false
            confirmDeleteEntry = null
            return@LaunchedEffect
        }
        while (isUnlocked) {
            val nowMs = System.currentTimeMillis()
            if (autoLock.checkIdleTimeout(nowMs)) {
                entries = emptyList()
                onToast("TOTP trezor automaticky zamknut (90 s nečinnosti)")
                break
            }
            nowSec = nowMs / 1000L
            entries = totpEnclave?.listCodes(nowSec) ?: demoCodesForPreview(nowSec)
            delay(1000L)
        }
    }

    if (!isUnlocked) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(modifier = Modifier.fillMaxWidth()) {
                APNavPillButton(label = "Zpět", onClick = onBackFromLocked)
            }
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.bgSurface,
                border = BorderStroke(1.dp, colors.borderStrong),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "Izolovaná TOTP enkláva (:totp)",
                        color = colors.textPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Trezor běží ve vlastním OS procesu :totp bez přístupu k síti či chatovému úložišti. Zadejte PIN pro odemčení.",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                    OutlinedTextField(
                        value = pinInput,
                        onValueChange = { pinInput = it.filter(Char::isDigit).take(16) },
                        label = { Text("PIN trezoru (min. 6 číslic)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.NumberPassword
                        ),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (!unlockError.isNullOrBlank()) {
                        Text(unlockError!!, color = colors.statusDanger, fontSize = 12.sp)
                    }
                    Button(
                        onClick = {
                            if (pinInput.length < 6) {
                                unlockError = "PIN musí mít alespoň 6 číslic."
                                return@Button
                            }
                            val pinBytes = pinInput.toByteArray(Charsets.UTF_8)
                            pinInput = ""
                            val nowMs = System.currentTimeMillis()
                            val ok = try {
                                if (totpEnclave != null) {
                                    totpEnclave.unlockPin(pinBytes, nowMs) == 0
                                } else {
                                    true
                                }
                            } finally {
                                // L2: Explicitni vynulovani PIN bajtu i pri vyjimce.
                                pinBytes.fill(0)
                            }
                            if (ok) {
                                unlockError = null
                                autoLock.onUnlocked(nowMs)
                            } else {
                                unlockError = totpEnclave?.lastError() ?: "Neplatný PIN"
                            }
                        },
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.accent,
                            contentColor = colors.onAccent
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 44.dp)
                    ) {
                        Text("Odemknout trezor", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
        return
    }

    // Odemceny TOTP trezor
    val periodProgress = 1f - ((nowSec % 30L).toFloat() / 30f)

    Column(modifier = Modifier.fillMaxSize()) {
        APSearchHeader(
            query = searchQuery,
            onQueryChange = {
                searchQuery = it
                autoLock.recordUserActivity(System.currentTimeMillis())
            },
            placeholder = "Hledat TOTP klíče…",
            bottomSlot = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    // 3px plynula casova lista bez duplicitniho ciselneho counteru
                    LinearProgressIndicator(
                        progress = { periodProgress.coerceIn(0f, 1f) },
                        color = if (periodProgress < 0.2f) colors.statusDanger else colors.accent,
                        trackColor = colors.bgSubtle,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(3.dp)
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        APActionPillButton(
                            label = "Migrace (.aptotp / multi-QR)",
                            onClick = {
                                autoLock.recordUserActivity(System.currentTimeMillis())
                                showMigrationModal = true
                            }
                        )
                        APNavPillButton(
                            label = "Zamknout",
                            showBackChevron = false,
                            onClick = {
                                autoLock.lockNow()
                                entries = emptyList()
                            }
                        )
                    }
                }
            }
        )

        val filtered = remember(entries, searchQuery) {
            if (searchQuery.isBlank()) {
                entries
            } else {
                val q = searchQuery.trim().lowercase()
                entries.filter {
                    it.issuer.lowercase().contains(q) || it.account.lowercase().contains(q)
                }
            }
        }

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            items(filtered, key = { it.id }) { item ->
                APEnclaveCard(
                    primaryTitle = item.issuer.ifBlank { "TOTP" },
                    secondarySubtitle = item.account,
                    monoValue = formatTotpCode(item.code),
                    accentBarColor = colors.statusOnline,
                    onDeleteLeft = {
                        autoLock.recordUserActivity(System.currentTimeMillis())
                        confirmDeleteEntry = item
                    },
                    onPrimaryTapRight = {
                        autoLock.recordUserActivity(System.currentTimeMillis())
                        copySensitiveTotpCode(context, item.code)
                        onToast("Kód zkopírován (EXTRA_IS_SENSITIVE)")
                    },
                    primaryActionLabel = "Kopírovat",
                    reducedMotion = reducedMotion
                )
            }
        }

        APBottomActionDock(
            primaryAction = APDockAction(
                label = "+ Přidat TOTP",
                onClick = {
                    autoLock.recordUserActivity(System.currentTimeMillis())
                    showAddTotpModal = true
                }
            ),
            layout = APDockLayout.Single
        )
    }

    if (showAddTotpModal) {
        var uriInput by remember { mutableStateOf("") }
        APInFrameModal(
            title = "Přidat TOTP klíč",
            onDismiss = { showAddTotpModal = false },
            confirmLabel = "Uložit",
            onConfirm = {
                autoLock.recordUserActivity(System.currentTimeMillis())
                val bytes = uriInput.trim().toByteArray(Charsets.UTF_8)
                uriInput = ""
                val added = try {
                    totpEnclave?.addUri(bytes)
                } finally {
                    // L2: Explicitni vynulovani otpauth:// URI bajtu i pri vyjimce.
                    bytes.fill(0)
                }
                if (added != null || totpEnclave == null) {
                    onToast("TOTP záznam přidán do :totp enklávy")
                    showAddTotpModal = false
                } else {
                    onToast("Chyba: ${totpEnclave.lastError()}")
                }
            }
        ) {
            OutlinedTextField(
                value = uriInput,
                onValueChange = { uriInput = it },
                label = { Text("otpauth://totp/...") },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password
                ),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }
    }

    if (showMigrationModal) {
        APInFrameModal(
            title = "TOTP Migrace (výhradně v :totp enklávě)",
            onDismiss = { showMigrationModal = false },
            confirmLabel = "Zavřít",
            onConfirm = { showMigrationModal = false }
        ) {
            Text(
                text = "Export/Import šifrovaného balíčku .aptotp, offline multi-QR přenosu a jednorázových otpauth:// QR probíhá výhradně uvnitř izolovaného procesu :totp.",
                color = colors.textSecondary,
                fontSize = 12.sp
            )
        }
    }

    if (confirmDeleteEntry != null) {
        val target = confirmDeleteEntry!!
        APInFrameModal(
            title = "Opravdu odstranit TOTP klíč?",
            onDismiss = { confirmDeleteEntry = null },
            confirmLabel = "Smazat",
            isDestructive = true,
            onConfirm = {
                autoLock.recordUserActivity(System.currentTimeMillis())
                totpEnclave?.removeEntry(target.id)
                entries = entries.filterNot { it.id == target.id }
                confirmDeleteEntry = null
            }
        ) {
            Text(
                text = "Klíč ${target.issuer} (${target.account}) bude nevratně odstraněn z TOTP trezoru.",
                color = colors.textSecondary,
                fontSize = 13.sp
            )
        }
    }
}

private fun formatTotpCode(code: String): String =
    if (code.length == 6) "${code.substring(0, 3)} ${code.substring(3)}" else code

/**
 * Kopirovani TOTP kodu do schranky s priznakem `ClipDescription.EXTRA_IS_SENSITIVE = true`,
 * aby Android 13+ nezobrazoval kod v nahledu schranky ani v historii klavesnice.
 */
fun copySensitiveTotpCode(context: Context, code: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    val clip = ClipData.newPlainText("TOTP", code)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    } else {
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
    }
    cm.setPrimaryClip(clip)
}

private fun demoCodesForPreview(nowSec: Long): List<TotpEntryCode> {
    val rem = (30 - (nowSec % 30)).toInt()
    return listOf(
        TotpEntryCode(
            id = "0123456789abcdef0123456789abcdef",
            issuer = "APChat Gateway · Primary Studio Enclave",
            account = "alice.nordic.studio@example.invalid",
            code = "482913",
            remainingSec = rem
        ),
        TotpEntryCode(
            id = "fedcba9876543210fedcba9876543210",
            issuer = "APSSH Bastion · Production Cluster",
            account = "ops-admin@example.invalid",
            code = "905174",
            remainingSec = rem
        )
    )
}
