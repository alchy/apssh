package com.autumnpartials.apchat.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.TotpEnclavePort
import com.autumnpartials.apchat.bridge.TotpEntryCode
import com.autumnpartials.apchat.bridge.TotpMultiQrExport
import com.autumnpartials.apchat.bridge.TotpMultiQrProgress
import com.autumnpartials.apchat.design.APActionPillButton
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APNavPillButton
import com.autumnpartials.apchat.design.LocalAPColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Arrays
import java.util.Base64

private enum class MigrationRole {
    PhoneASource,
    PhoneBTarget
}

private enum class MigrationMethod {
    MultiQr,
    AptotpFile
}

/**
 * 5krokovy Zero-Brick pruvodce migraci Telefon A -> Telefon B (vyhradne uvnitr `:totp` zalozky):
 * 1. Volba role (Telefon A / Telefon B) a metody (Multi-QR / .aptotp)
 * 2. Priprava prenosu (PIN6 / 120-bit CSPRNG fraze)
 * 3. Prenos ramcu / .aptotp balicku (`K_qr` a `pin6` zpracovany uvnitr `:totp`)
 * 4. POVINNE overeni: porovnani 1. 6mistneho TOTP kodu na obou telefonech
 * 5. Dokonceni a volitelne bezpecne smazani Telefonu A (`wipeDevice()`) — destruktivni akce vlevo + modal
 */
@Composable
fun MigrationWizardModal(
    totpEnclave: TotpEnclavePort?,
    firstTotpEntry: TotpEntryCode?,
    onDismiss: () -> Unit,
    onWipePhoneA: () -> Unit,
    onToast: (String) -> Unit
) {
    val colors = LocalAPColors.current
    val scope = rememberCoroutineScope()

    var step by remember { mutableIntStateOf(1) }
    var role by remember { mutableStateOf(MigrationRole.PhoneASource) }
    var method by remember { mutableStateOf(MigrationMethod.MultiQr) }
    var isBusy by remember { mutableStateOf(false) }
    var statusError by remember { mutableStateOf<String?>(null) }
    var statusSuccess by remember { mutableStateOf<String?>(null) }

    // Citlive vstupy nulovane pri opusteni
    var pin6Input by remember { mutableStateOf("") }
    var qrKeyHexInput by remember { mutableStateOf("") }
    var passphraseInput by remember { mutableStateOf("") }
    var aptotpBase64Text by remember { mutableStateOf("") }

    // Vystup exportu na Telefonu A
    var multiQrExport by remember { mutableStateOf<TotpMultiQrExport?>(null) }
    var activeFrameIndex by remember { mutableIntStateOf(0) }

    // Prubeh importu na Telefonu B
    var multiQrProgress by remember { mutableStateOf<TotpMultiQrProgress?>(null) }
    var manualFrameInput by remember { mutableStateOf("") }
    var useManualScannerFallback by remember { mutableStateOf(false) }

    // Krok 4: povinne potvrzeni shody 1. 6mistneho TOTP kodu
    var firstCodeVerifiedChecked by remember { mutableStateOf(false) }
    // Krok 5: potvrzovaci modal pro wipeDevice
    var showConfirmWipeModal by remember { mutableStateOf(false) }

    fun clearSecrets() {
        pin6Input = ""
        qrKeyHexInput = ""
        passphraseInput = ""
        aptotpBase64Text = ""
        manualFrameInput = ""
        multiQrExport = null
    }

    DisposableEffect(Unit) {
        onDispose { clearSecrets() }
    }

    BackHandler(enabled = !showConfirmWipeModal) {
        if (step > 1) {
            step -= 1
            statusError = null
        } else {
            clearSecrets()
            onDismiss()
        }
    }

    APInFrameModal(
        title = "Migrace A → B (Zero-Brick · krok $step/5)",
        onDismiss = {
            clearSecrets()
            onDismiss()
        }
    ) {
        // 5segmentovy krokovac
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            for (i in 1..5) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(4.dp)
                        .clip(RoundedCornerShape(99.dp))
                        .background(if (i <= step) colors.accent else colors.borderSubtle)
                )
            }
        }

        if (isBusy) {
            LinearProgressIndicator(
                color = colors.accent,
                trackColor = colors.bgSubtle,
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                text = "Zpracovávám v izolované enklávě :totp…",
                color = colors.textSecondary,
                fontSize = 11.sp
            )
        }

        when (step) {
            1 -> {
                Text(
                    text = "Krok 1/5 · Role zařízení a způsob přenosu",
                    color = colors.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    APActionPillButton(
                        label = if (role == MigrationRole.PhoneASource) "● Telefon A (zdroj)" else "Telefon A (zdroj)",
                        onClick = { role = MigrationRole.PhoneASource },
                        modifier = Modifier.weight(1f)
                    )
                    APActionPillButton(
                        label = if (role == MigrationRole.PhoneBTarget) "● Telefon B (cíl)" else "Telefon B (cíl)",
                        onClick = { role = MigrationRole.PhoneBTarget },
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    APActionPillButton(
                        label = if (method == MigrationMethod.MultiQr) "● Offline Multi-QR" else "Offline Multi-QR",
                        onClick = { method = MigrationMethod.MultiQr },
                        modifier = Modifier.weight(1f)
                    )
                    APActionPillButton(
                        label = if (method == MigrationMethod.AptotpFile) "● Balíček .aptotp" else "Balíček .aptotp",
                        onClick = { method = MigrationMethod.AptotpFile },
                        modifier = Modifier.weight(1f)
                    )
                }
                Text(
                    text = "K_qr i 6místný PIN se zpracovávají uvnitř izolovaného procesu :totp. Starý telefon nikdy nemažte před ověřením 1. TOTP kódu na novém telefonu.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }

            2 -> {
                Text(
                    text = "Krok 2/5 · Příprava přenosu (${if (role == MigrationRole.PhoneASource) "Telefon A" else "Telefon B"})",
                    color = colors.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                if (method == MigrationMethod.MultiQr) {
                    OutlinedTextField(
                        value = pin6Input,
                        onValueChange = { pin6Input = it.filter(Char::isDigit).take(6) },
                        label = { Text("6místný přenosový PIN (pin6)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.NumberPassword
                        ),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (role == MigrationRole.PhoneBTarget) {
                        OutlinedTextField(
                            value = qrKeyHexInput,
                            onValueChange = { qrKeyHexInput = it.trim().take(64) },
                            label = { Text("Klíč K_qr z Telefonu A (64 hex)") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                } else {
                    OutlinedTextField(
                        value = passphraseInput,
                        onValueChange = { passphraseInput = it },
                        label = { Text("Přenosová fráze .aptotp (Argon2id + AES-256-GCM)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (role == MigrationRole.PhoneASource) {
                        OutlinedButton(
                            enabled = !isBusy,
                            onClick = {
                                if (totpEnclave == null) return@OutlinedButton
                                isBusy = true
                                statusError = null
                                scope.launch {
                                    val generated = withContext(Dispatchers.IO) {
                                        totpEnclave.generatePassphrase()
                                    }
                                    isBusy = false
                                    if (generated != null) {
                                        passphraseInput = String(generated, Charsets.UTF_8)
                                        Arrays.fill(generated, 0.toByte())
                                        onToast("Vygenerována 120-bit CSPRNG fráze")
                                    } else {
                                        statusError = totpEnclave.lastError().ifBlank { "Chyba generování fráze" }
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                        ) {
                            Text("Vygenerovat CSPRNG frázi (120 bitů)", fontSize = 12.sp)
                        }
                    } else {
                        OutlinedTextField(
                            value = aptotpBase64Text,
                            onValueChange = { aptotpBase64Text = it },
                            label = { Text("Obsah .aptotp (Base64)") },
                            maxLines = 4,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }

            3 -> {
                Text(
                    text = "Krok 3/5 · Přenos šifrovaných dat",
                    color = colors.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                if (role == MigrationRole.PhoneASource && method == MigrationMethod.MultiQr) {
                    val exp = multiQrExport
                    if (exp != null && exp.frames.isNotEmpty()) {
                        val safeIdx = activeFrameIndex.coerceIn(0, exp.frames.lastIndex)
                        Box(
                            modifier = Modifier.fillMaxWidth(),
                            contentAlignment = Alignment.Center
                        ) {
                            APQrCodeCard(payload = exp.frames[safeIdx], size = 190.dp)
                        }
                        Text(
                            text = "Rámec ${safeIdx + 1} / ${exp.frames.size} · Transfer ID: ${exp.transferId}",
                            color = colors.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp
                        )
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = colors.bgCode,
                            border = BorderStroke(1.dp, colors.borderSubtle),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "K_qr (zadejte na Telefonu B):\n${exp.qrKeyHex}",
                                color = colors.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                modifier = Modifier.padding(8.dp)
                            )
                        }
                        if (exp.frames.size > 1) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    enabled = safeIdx > 0,
                                    onClick = { activeFrameIndex = (safeIdx - 1).coerceAtLeast(0) },
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                ) { Text("‹ Předchozí", fontSize = 12.sp) }
                                OutlinedButton(
                                    enabled = safeIdx < exp.frames.lastIndex,
                                    onClick = { activeFrameIndex = (safeIdx + 1).coerceAtMost(exp.frames.lastIndex) },
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                ) { Text("Další ›", fontSize = 12.sp) }
                            }
                        }
                    } else {
                        Text(
                            text = "Žádné rámce k zobrazení. Vraťte se na krok 2 a vygenerujte přenos.",
                            color = colors.statusDanger,
                            fontSize = 12.sp
                        )
                    }
                } else if (role == MigrationRole.PhoneBTarget && method == MigrationMethod.MultiQr) {
                    val prog = multiQrProgress
                    if (prog != null) {
                        Text(
                            text = "Načteno rámců: ${prog.received} / ${prog.total}" +
                                if (prog.complete) " (kompletní ✓)" else "",
                            color = if (prog.complete) colors.statusOnline else colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (!useManualScannerFallback) {
                        APCameraQrScanner(
                            onQrScanned = { frame ->
                                if (totpEnclave == null || isBusy) return@APCameraQrScanner
                                isBusy = true
                                statusError = null
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        totpEnclave.multiQrFeed(frame)
                                    }
                                    isBusy = false
                                    if (res != null) {
                                        multiQrProgress = res
                                    } else {
                                        statusError = totpEnclave.lastError().ifBlank { "Neplatný multi-QR rámec" }
                                    }
                                }
                            },
                            onManualFallback = { useManualScannerFallback = true },
                            manualFallbackLabel = "Vložit Base45 rámec ručně"
                        )
                    } else {
                        OutlinedTextField(
                            value = manualFrameInput,
                            onValueChange = { manualFrameInput = it },
                            label = { Text("Base45 AQ1 rámec") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedButton(
                            enabled = !isBusy && manualFrameInput.isNotBlank(),
                            onClick = {
                                val frame = manualFrameInput.trim()
                                manualFrameInput = ""
                                if (totpEnclave == null) return@OutlinedButton
                                isBusy = true
                                statusError = null
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        totpEnclave.multiQrFeed(frame)
                                    }
                                    isBusy = false
                                    if (res != null) {
                                        multiQrProgress = res
                                    } else {
                                        statusError = totpEnclave.lastError().ifBlank { "Neplatný rámec" }
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                        ) { Text("Přidat rámec", fontSize = 12.sp) }
                    }
                } else {
                    // .aptotp export / import vysledek
                    if (role == MigrationRole.PhoneASource && aptotpBase64Text.isNotBlank()) {
                        Text(
                            text = "Šifrovaný balíček .aptotp připraven (${aptotpBase64Text.length} zn. Base64). Přeneste jej bezpečně do Telefonu B.",
                            color = colors.statusOnline,
                            fontSize = 12.sp
                        )
                    }
                    if (!statusSuccess.isNullOrBlank()) {
                        Text(statusSuccess!!, color = colors.statusOnline, fontSize = 12.sp)
                    }
                }
            }

            4 -> {
                // POVINNY Zero-Brick krok: porovnani 1. 6mistneho TOTP kodu na obou telefonech
                Text(
                    text = "Krok 4/5 · POVINNÉ ověření Zero-Brick",
                    color = colors.statusSleep,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Porovnejte 1. 6místný TOTP kód zobrazený na Telefonu A a Telefonu B. Bez potvrzení shody nelze nabídnout bezpečné smazání starého telefonu.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.bgCode,
                    border = BorderStroke(1.dp, colors.accentBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = firstTotpEntry?.let { "${it.issuer} (${it.account})" }
                                ?: "1. záznam v TOTP trezoru",
                            color = colors.textSecondary,
                            fontSize = 12.sp
                        )
                        val codeFormatted = firstTotpEntry?.code?.let { c ->
                            if (c.length == 6) "${c.substring(0, 3)} ${c.substring(3)}" else c
                        } ?: "--- ---"
                        Text(
                            text = codeFormatted,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 26.sp,
                            fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 2.sp
                        )
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 44.dp)
                        .clickable { firstCodeVerifiedChecked = !firstCodeVerifiedChecked },
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Checkbox(
                        checked = firstCodeVerifiedChecked,
                        onCheckedChange = { firstCodeVerifiedChecked = it }
                    )
                    Text(
                        text = "Potvrzuji, že 1. 6místný TOTP kód na Telefonu B přesně souhlasí s tímto kódem.",
                        color = colors.textPrimary,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            5 -> {
                Text(
                    text = "Krok 5/5 · Migrace ověřena",
                    color = colors.statusOnline,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = if (role == MigrationRole.PhoneASource) {
                        "Nový Telefon B generuje shodné TOTP kódy. Nyní můžete bezpečně smazat původní Telefon A (crypto-shred DB + odhlášení + smazání HW klíčů) nebo data ponechat."
                    } else {
                        "Import do Telefonu B je ověřen a dokončen. Nyní můžete na Telefonu A provést bezpečné smazání."
                    },
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
                if (role == MigrationRole.PhoneASource) {
                    // Destruktivni akce VZDY vlevo + potvrzovaci modal
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { showConfirmWipeModal = true },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, colors.statusDangerBorder),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.statusDangerBg,
                                contentColor = colors.statusDanger
                            ),
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                        ) {
                            Text("Smazat Telefon A", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                        Button(
                            onClick = {
                                clearSecrets()
                                onDismiss()
                            },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.accent,
                                contentColor = colors.onAccent
                            ),
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                        ) {
                            Text("Ponechat & zavřít", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        if (!statusError.isNullOrBlank()) {
            Text(statusError!!, color = colors.statusDanger, fontSize = 12.sp)
        }

        // Navigace mezi kroky 1..4 (a zavreni v kroku 5 pro Telefon B)
        if (step < 5 || role == MigrationRole.PhoneBTarget) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                APNavPillButton(
                    label = if (step == 1) "Zrušit" else "Zpět",
                    showBackChevron = step > 1,
                    onClick = {
                        if (step == 1) {
                            clearSecrets()
                            onDismiss()
                        } else {
                            step -= 1
                            statusError = null
                        }
                    },
                    modifier = Modifier.weight(1f)
                )
                Button(
                    enabled = !isBusy && (step != 4 || firstCodeVerifiedChecked),
                    onClick = {
                        statusError = null
                        when (step) {
                            1 -> step = 2
                            2 -> {
                                if (totpEnclave == null) {
                                    step = 3
                                    return@Button
                                }
                                if (method == MigrationMethod.MultiQr) {
                                    if (pin6Input.length != 6) {
                                        statusError = "Zadejte přesně 6místný PIN."
                                        return@Button
                                    }
                                    if (role == MigrationRole.PhoneASource) {
                                        val pinBytes = pin6Input.toByteArray(Charsets.UTF_8)
                                        isBusy = true
                                        scope.launch {
                                            val exp = withContext(Dispatchers.IO) {
                                                try {
                                                    totpEnclave.exportMultiQr(pinBytes)
                                                } finally {
                                                    Arrays.fill(pinBytes, 0.toByte())
                                                }
                                            }
                                            isBusy = false
                                            if (exp != null) {
                                                multiQrExport = exp
                                                activeFrameIndex = 0
                                                step = 3
                                            } else {
                                                statusError = totpEnclave.lastError().ifBlank { "Export multi-QR selhal" }
                                            }
                                        }
                                    } else {
                                        if (qrKeyHexInput.length != 64) {
                                            statusError = "Zadejte 64hex klíč K_qr z Telefonu A."
                                            return@Button
                                        }
                                        isBusy = true
                                        scope.launch {
                                            withContext(Dispatchers.IO) { totpEnclave.multiQrReset() }
                                            isBusy = false
                                            multiQrProgress = null
                                            step = 3
                                        }
                                    }
                                } else {
                                    if (passphraseInput.length < 8) {
                                        statusError = "Přenosová fráze musí mít alespoň 8 znaků."
                                        return@Button
                                    }
                                    val passBytes = passphraseInput.toByteArray(Charsets.UTF_8)
                                    isBusy = true
                                    scope.launch {
                                        if (role == MigrationRole.PhoneASource) {
                                            val exported = withContext(Dispatchers.IO) {
                                                try {
                                                    totpEnclave.exportAptotp(passBytes)
                                                } finally {
                                                    Arrays.fill(passBytes, 0.toByte())
                                                }
                                            }
                                            isBusy = false
                                            if (exported != null) {
                                                aptotpBase64Text = Base64.getEncoder().encodeToString(exported)
                                                step = 3
                                            } else {
                                                statusError = totpEnclave.lastError().ifBlank { "Export .aptotp selhal" }
                                            }
                                        } else {
                                            val rawData = try {
                                                Base64.getDecoder().decode(aptotpBase64Text.trim())
                                            } catch (_: Exception) {
                                                null
                                            }
                                            if (rawData == null || rawData.isEmpty()) {
                                                Arrays.fill(passBytes, 0.toByte())
                                                isBusy = false
                                                statusError = "Neplatný Base64 obsah balíčku .aptotp."
                                                return@launch
                                            }
                                            val summary = withContext(Dispatchers.IO) {
                                                try {
                                                    totpEnclave.importAptotp(rawData, passBytes)
                                                } finally {
                                                    Arrays.fill(passBytes, 0.toByte())
                                                }
                                            }
                                            isBusy = false
                                            if (summary != null) {
                                                statusSuccess = "Importováno ${summary.added} účtů (přeskočeno duplicit: ${summary.skippedDuplicates})."
                                                step = 3
                                            } else {
                                                statusError = totpEnclave.lastError().ifBlank { "Import .aptotp selhal" }
                                            }
                                        }
                                    }
                                }
                            }
                            3 -> {
                                if (role == MigrationRole.PhoneBTarget && method == MigrationMethod.MultiQr && totpEnclave != null) {
                                    val qrBytes = qrKeyHexInput.toByteArray(Charsets.UTF_8)
                                    val pinBytes = pin6Input.toByteArray(Charsets.UTF_8)
                                    isBusy = true
                                    scope.launch {
                                        val summary = withContext(Dispatchers.IO) {
                                            try {
                                                totpEnclave.multiQrFinalizeImport(qrBytes, pinBytes)
                                            } finally {
                                                Arrays.fill(qrBytes, 0.toByte())
                                                Arrays.fill(pinBytes, 0.toByte())
                                            }
                                        }
                                        isBusy = false
                                        if (summary != null) {
                                            onToast("Importováno ${summary.added} účtů z multi-QR")
                                            step = 4
                                        } else {
                                            statusError = totpEnclave.lastError().ifBlank {
                                                "Dokončení multi-QR importu selhalo (ověřte všechny rámce, K_qr a PIN6)."
                                            }
                                        }
                                    }
                                } else {
                                    step = 4
                                }
                            }
                            4 -> {
                                if (firstCodeVerifiedChecked) {
                                    step = 5
                                }
                            }
                            5 -> {
                                clearSecrets()
                                onDismiss()
                            }
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent
                    ),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                ) {
                    Text(
                        text = when (step) {
                            4 -> "Kód ověřen ›"
                            5 -> "Dokončit"
                            else -> "Další"
                        },
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
    }

    if (showConfirmWipeModal) {
        APInFrameModal(
            title = "Opravdu bezpečně smazat Telefon A?",
            onDismiss = { showConfirmWipeModal = false },
            confirmLabel = "Ano, smazat (wipeDevice)",
            isDestructive = true,
            onConfirm = {
                showConfirmWipeModal = false
                clearSecrets()
                onWipePhoneA()
                onDismiss()
            }
        ) {
            Text(
                text = "Provede se crypto-shred lokální šifrované databáze, odhlášení push notifikací, zamknutí :totp enklávy a smazání hardwarových klíčů z Android Keystore. Tuto akci nelze vrátit zpět.",
                color = colors.textSecondary,
                fontSize = 12.sp
            )
        }
    }
}
