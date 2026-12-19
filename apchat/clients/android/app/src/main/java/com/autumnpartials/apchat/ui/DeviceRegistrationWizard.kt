package com.autumnpartials.apchat.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.bridge.APRegisteredDevice
import com.autumnpartials.apchat.bridge.APRelayEndpoint
import com.autumnpartials.apchat.bridge.AndroidKeystoreAdapter
import com.autumnpartials.apchat.bridge.HardwareSecurityLevel
import com.autumnpartials.apchat.bridge.RegistrationMode
import com.autumnpartials.apchat.bridge.TotpEnclavePort
import com.autumnpartials.apchat.design.APActionPillButton
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APNavPillButton
import com.autumnpartials.apchat.design.LocalAPColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URI
import java.net.URLDecoder

private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")

internal fun isValidHostPort(value: String): Boolean {
    val trimmed = value.trim()
    if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return false
    val colonIdx = trimmed.lastIndexOf(':')
    if (colonIdx <= 0 || colonIdx == trimmed.lastIndex) return false
    val host = trimmed.substring(0, colonIdx)
    val portStr = trimmed.substring(colonIdx + 1)
    if (host.startsWith("[") && host.endsWith("]")) {
        if (host.length <= 2) return false
    } else if (host.contains(':') || host.isEmpty()) {
        return false
    }
    val port = portStr.toIntOrNull() ?: return false
    return port in 1..65535
}

internal fun isValidNonZeroX25519PinHex(value: String): Boolean {
    val trimmed = value.trim()
    if (!HEX_64_REGEX.matches(trimmed)) return false
    return trimmed.any { it != '0' }
}

internal fun extractOtpAuthIssuer(uri: String): String? {
    return try {
        val parsed = URI(uri.trim())
        if (!parsed.scheme.equals("otpauth", ignoreCase = true)) return null
        if (!parsed.host.equals("totp", ignoreCase = true)) return null

        val query = parsed.rawQuery.orEmpty()
        for (part in query.split('&')) {
            val eq = part.indexOf('=')
            if (eq > 0 && part.substring(0, eq).equals("issuer", ignoreCase = true)) {
                val decoded = URLDecoder.decode(part.substring(eq + 1), Charsets.UTF_8.name()).trim()
                if (decoded.isNotEmpty()) return decoded
            }
        }
        val rawPath = parsed.rawPath?.removePrefix("/") ?: return null
        val decodedPath = URLDecoder.decode(rawPath, Charsets.UTF_8.name())
        val colon = decodedPath.indexOf(':')
        if (colon > 0) decodedPath.substring(0, colon).trim().ifEmpty { null } else null
    } catch (_: Exception) {
        null
    }
}

/**
 * DRY Komponenta #13: APDeviceRegistrationWizard (4krokovy pruvodce).
 *
 * BEZPECNOSTNI PRAVIDLA:
 * - H5: Nastavuje `FLAG_SECURE = true` po celou dobu otevreni pruvodce; `totpSeedUri` a inline PIN
 *   pouzivaji `PasswordVisualTransformation` + `autoCorrectEnabled = false` + nulovani pri zruseni/`onDispose`.
 * - Realmy `apchat` a `apssh` jsou striktne oddelene (oddelene klice, profily i TOTP zaznamy s kontrolou `issuer`).
 * - Primarni i sekundarni relay maji kazdy VLASTNI nezavisly 32B nenulovy X25519 `service_key` (zadne TOFU).
 * - Krok 2 obsahuje inline PIN odemknuti/vytvoreni `:totp` enklavy (resi Catch-22) a fail-closed chovani.
 * - M6: V Kroku 3 generuje realny ECDSA P-256 klic pres `AndroidKeystoreAdapter(realm)` s fail-closed politikou
 *   a kanonickym `device_id = SHA-256("ap-device/1\0" || sec1_65B)`.
 */
@Composable
fun DeviceRegistrationWizard(
    realm: String,
    totpEnclave: TotpEnclavePort?,
    onSecureScreenChanged: (Boolean) -> Unit,
    onDismiss: () -> Unit,
    onCompleted: (APRegisteredDevice, APRelayEndpoint, APRelayEndpoint?) -> Unit,
    onKeystoreFailure: (String) -> Unit = {}
) {
    require(realm == "apchat" || realm == "apssh") { "Nepodporovaný realm: $realm" }
    val colors = LocalAPColors.current
    val scope = rememberCoroutineScope()

    var step by remember { mutableIntStateOf(1) }
    var regMode by remember { mutableStateOf(RegistrationMode.R1NewAccount) }
    var isBusy by remember { mutableStateOf(false) }
    var busyMessage by remember { mutableStateOf("") }

    // Krok 1: Primarni + Sekundarni relay (bez predvyplnenych dummy hodnot, jen placeholder)
    var primaryHost by remember { mutableStateOf("") }
    var primaryPinX25519 by remember { mutableStateOf("") }
    var secondaryHost by remember { mutableStateOf("") }
    var secondaryPinX25519 by remember { mutableStateOf("") }
    var step1Error by remember { mutableStateOf<String?>(null) }

    // Krok 2: Ucet & TOTP (delegace primo do TotpEnclavePort + inline PIN odemknuti)
    var accountName by remember { mutableStateOf("") }
    var totpSeedUri by remember { mutableStateOf("") }
    var inlinePinInput by remember { mutableStateOf("") }
    var enclaveUnlocked by remember(totpEnclave) { mutableStateOf(totpEnclave?.isUnlocked() == true) }
    var totpEnclaveStatus by remember { mutableStateOf<String?>(null) }
    var totpEnclaveIsError by remember { mutableStateOf(false) }
    var oneTimeTotpCode by remember { mutableStateOf("") }

    // Krok 3: ECDSA P-256 HW klic & nazev zarizeni
    var deviceName by remember { mutableStateOf("") }
    var generatedDeviceIdHex by remember { mutableStateOf("") }
    var hardwareLevelLabel by remember { mutableStateOf("Android Keystore (ECDSA P-256)") }
    var keystoreError by remember { mutableStateOf<String?>(null) }

    fun clearSensitiveFields() {
        totpSeedUri = ""
        inlinePinInput = ""
        oneTimeTotpCode = ""
    }

    fun handleDismiss() {
        clearSensitiveFields()
        onDismiss()
    }

    // H5: Aktivuje FLAG_SECURE po celou dobu otevreni pruvodce a maze citliva pole pri onDispose.
    DisposableEffect(Unit) {
        onSecureScreenChanged(true)
        onDispose {
            clearSensitiveFields()
            onSecureScreenChanged(false)
        }
    }

    fun validateStep1(): String? {
        if (!isValidHostPort(primaryHost)) {
            return "Zadejte platný primární relay ve formátu host:port (port 1–65535)."
        }
        if (!isValidNonZeroX25519PinHex(primaryPinX25519)) {
            return "Primární X25519 service_key musí mít 64 hex znaků a nesmí být nulový."
        }
        val hasSecHost = secondaryHost.isNotBlank()
        val hasSecPin = secondaryPinX25519.isNotBlank()
        if (hasSecHost || hasSecPin) {
            if (!isValidHostPort(secondaryHost)) {
                return "Sekundární relay musí být ve formátu host:port (port 1–65535)."
            }
            if (!isValidNonZeroX25519PinHex(secondaryPinX25519)) {
                return "Sekundární X25519 service_key musí mít 64 hex znaků a nesmí být nulový."
            }
            if (secondaryHost.trim().equals(primaryHost.trim(), ignoreCase = true)) {
                return "Sekundární relay nesmí být shodný s primárním."
            }
            if (secondaryPinX25519.trim().equals(primaryPinX25519.trim(), ignoreCase = true)) {
                return "Sekundární relay musí mít nezávislý X25519 klíč odlišný od primárního."
            }
        }
        return null
    }

    BackHandler {
        if (step > 1) {
            step -= 1
        } else {
            handleDismiss()
        }
    }

    APInFrameModal(
        title = "Registrace zařízení · realm [$realm]",
        onDismiss = ::handleDismiss
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (isBusy) {
                LinearProgressIndicator(
                    color = colors.accent,
                    trackColor = colors.bgSubtle,
                    modifier = Modifier.fillMaxWidth()
                )
                if (busyMessage.isNotBlank()) {
                    Text(
                        text = busyMessage,
                        color = colors.textSecondary,
                        fontSize = 11.sp
                    )
                }
            }

            // 4segmentovy krokovač
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                for (i in 1..4) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(4.dp)
                            .clip(RoundedCornerShape(99.dp))
                            .background(if (i <= step) colors.accent else colors.borderSubtle)
                    )
                }
            }

            when (step) {
                1 -> {
                    Text(
                        text = "Krok 1/4 · Režim R1/R2 & Relay (nezávislé X25519 piny)",
                        color = colors.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        APActionPillButton(
                            label = if (regMode == RegistrationMode.R1NewAccount) "● R1 Nový účet" else "R1 Nový účet",
                            onClick = { regMode = RegistrationMode.R1NewAccount },
                            modifier = Modifier.weight(1f)
                        )
                        APActionPillButton(
                            label = if (regMode == RegistrationMode.R2AddDevice) "● R2 Další zařízení" else "R2 Další zařízení",
                            onClick = { regMode = RegistrationMode.R2AddDevice },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    OutlinedTextField(
                        value = primaryHost,
                        onValueChange = {
                            primaryHost = it
                            step1Error = null
                        },
                        label = { Text("Primární relay (host:port)") },
                        placeholder = { Text("relay-primary.example.invalid:443") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = primaryPinX25519,
                        onValueChange = {
                            primaryPinX25519 = it
                            step1Error = null
                        },
                        label = { Text("Primární X25519 service_key (64 hex)") },
                        placeholder = { Text("64 hex znaků (32 B nenulový klíč)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = secondaryHost,
                        onValueChange = {
                            secondaryHost = it
                            step1Error = null
                        },
                        label = { Text("Sekundární failover relay (volitelné)") },
                        placeholder = { Text("relay-secondary.example.invalid:443") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = secondaryPinX25519,
                        onValueChange = {
                            secondaryPinX25519 = it
                            step1Error = null
                        },
                        label = { Text("Sekundární nezávislý X25519 pin") },
                        placeholder = { Text("64 hex znaků (nezávislý od primárního)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (!step1Error.isNullOrBlank()) {
                        Text(
                            text = step1Error!!,
                            color = colors.statusDanger,
                            fontSize = 12.sp
                        )
                    }
                }

                2 -> {
                    Text(
                        text = "Krok 2/4 · Účet & TOTP enkláva ($realm)",
                        color = colors.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    OutlinedTextField(
                        value = accountName,
                        onValueChange = { accountName = it },
                        label = { Text("Účet na Gateway") },
                        placeholder = { Text("alice@example.invalid") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    // Inline odemceni / vytvoreni PINu :totp enklavy (resi Catch-22 pri prvni registraci)
                    if (totpEnclave == null) {
                        Text(
                            text = "Izolovaná :totp enkláva není připojena (fail-closed).",
                            color = colors.statusDanger,
                            fontSize = 12.sp
                        )
                    } else if (!enclaveUnlocked) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = colors.bgSubtle,
                            border = BorderStroke(1.dp, colors.borderStrong),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = "TOTP enkláva (:totp) je zamčená — odemkněte ji nebo vytvořte PIN:",
                                    color = colors.textPrimary,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                OutlinedTextField(
                                    value = inlinePinInput,
                                    onValueChange = { inlinePinInput = it.filter(Char::isDigit).take(16) },
                                    label = { Text("PIN trezoru (min. 6 číslic)") },
                                    visualTransformation = PasswordVisualTransformation(),
                                    keyboardOptions = KeyboardOptions(
                                        autoCorrectEnabled = false,
                                        keyboardType = KeyboardType.NumberPassword
                                    ),
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    OutlinedButton(
                                        enabled = !isBusy,
                                        onClick = {
                                            if (inlinePinInput.length < 6) {
                                                totpEnclaveIsError = true
                                                totpEnclaveStatus = "PIN musí mít alespoň 6 číslic."
                                                return@OutlinedButton
                                            }
                                            val pinBytes = inlinePinInput.toByteArray(Charsets.UTF_8)
                                            inlinePinInput = ""
                                            isBusy = true
                                            busyMessage = "Odemykám :totp enklávu (PBKDF2 600k)…"
                                            scope.launch {
                                                val (rc, errMsg) = withContext(Dispatchers.IO) {
                                                    try {
                                                        val code = totpEnclave.unlockPin(pinBytes, System.currentTimeMillis())
                                                        code to if (code != 0) totpEnclave.lastError() else ""
                                                    } finally {
                                                        pinBytes.fill(0)
                                                    }
                                                }
                                                isBusy = false
                                                busyMessage = ""
                                                if (rc == 0) {
                                                    enclaveUnlocked = true
                                                    totpEnclaveIsError = false
                                                    totpEnclaveStatus = "TOTP enkláva odemčena."
                                                } else {
                                                    totpEnclaveIsError = true
                                                    totpEnclaveStatus = errMsg.ifBlank { "Neplatný PIN." }
                                                }
                                            }
                                        },
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                    ) {
                                        Text("Odemknout", fontSize = 12.sp)
                                    }
                                    OutlinedButton(
                                        enabled = !isBusy,
                                        onClick = {
                                            if (inlinePinInput.length < 6) {
                                                totpEnclaveIsError = true
                                                totpEnclaveStatus = "PIN musí mít alespoň 6 číslic."
                                                return@OutlinedButton
                                            }
                                            val pinBytes = inlinePinInput.toByteArray(Charsets.UTF_8)
                                            inlinePinInput = ""
                                            isBusy = true
                                            busyMessage = "Vytvářím šifrovaný TOTP trezor (PBKDF2 600k)…"
                                            scope.launch {
                                                val (ok, errMsg) = withContext(Dispatchers.IO) {
                                                    try {
                                                        val createRc = totpEnclave.createPin(pinBytes.copyOf())
                                                        val success = createRc == 0 &&
                                                            totpEnclave.unlockPin(pinBytes, System.currentTimeMillis()) == 0
                                                        success to if (!success) totpEnclave.lastError() else ""
                                                    } finally {
                                                        pinBytes.fill(0)
                                                    }
                                                }
                                                isBusy = false
                                                busyMessage = ""
                                                if (ok) {
                                                    enclaveUnlocked = true
                                                    totpEnclaveIsError = false
                                                    totpEnclaveStatus = "PIN vytvořen a TOTP enkláva odemčena."
                                                } else {
                                                    totpEnclaveIsError = true
                                                    totpEnclaveStatus = errMsg.ifBlank {
                                                        "Nepodařilo se vytvořit PIN."
                                                    }
                                                }
                                            }
                                        },
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                    ) {
                                        Text("Vytvořit PIN", fontSize = 12.sp)
                                    }
                                }
                            }
                        }
                    }

                    OutlinedTextField(
                        value = totpSeedUri,
                        onValueChange = { totpSeedUri = it },
                        label = { Text("otpauth://totp/... (přímo do :totp enklávy)") },
                        placeholder = { Text("otpauth://totp/$realm:ucet?secret=...&issuer=$realm") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.Password
                        ),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        enabled = !isBusy,
                        onClick = {
                            val uri = totpSeedUri.trim()
                            if (totpEnclave == null) {
                                totpSeedUri = ""
                                totpEnclaveIsError = true
                                totpEnclaveStatus = "Fail-closed: izolovaná :totp enkláva není dostupná."
                                return@OutlinedButton
                            }
                            if (!uri.startsWith("otpauth://totp/", ignoreCase = true)) {
                                totpEnclaveIsError = true
                                totpEnclaveStatus = "Zadejte platné otpauth://totp/... URI."
                                return@OutlinedButton
                            }
                            val issuer = extractOtpAuthIssuer(uri)
                            if (issuer == null || issuer.lowercase() != realm) {
                                totpEnclaveIsError = true
                                totpEnclaveStatus = "Issuer TOTP URI musí odpovídat realmu '$realm' (nalezeno: ${issuer ?: "chybí"})."
                                return@OutlinedButton
                            }
                            val bytes = uri.toByteArray(Charsets.UTF_8)
                            totpSeedUri = "" // Okamzite vymazani z UI pole
                            isBusy = true
                            busyMessage = "Ukládám TOTP klíč do :totp enklávy…"
                            scope.launch {
                                val (added, unlockedNow, errMsg) = withContext(Dispatchers.IO) {
                                    val res = try {
                                        totpEnclave.addUri(bytes)
                                    } finally {
                                        bytes.fill(0)
                                    }
                                    Triple(res, totpEnclave.isUnlocked(), if (res == null) totpEnclave.lastError() else "")
                                }
                                isBusy = false
                                busyMessage = ""
                                if (added != null) {
                                    totpEnclaveIsError = false
                                    totpEnclaveStatus = "1. TOTP záznam pro realm [$realm] uložen přímo do izolované :totp enklávy."
                                } else {
                                    enclaveUnlocked = unlockedNow
                                    totpEnclaveIsError = true
                                    totpEnclaveStatus = "Chyba :totp enklávy: $errMsg"
                                }
                            }
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, colors.accentBorder),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 44.dp)
                    ) {
                        Text(
                            "Uložit 1. TOTP záznam do :totp enklávy",
                            color = colors.accent,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (!totpEnclaveStatus.isNullOrBlank()) {
                        Text(
                            text = totpEnclaveStatus!!,
                            color = if (totpEnclaveIsError) colors.statusDanger else colors.statusOnline,
                            fontSize = 12.sp
                        )
                    }
                    OutlinedTextField(
                        value = oneTimeTotpCode,
                        onValueChange = { oneTimeTotpCode = it.filter(Char::isDigit).take(6) },
                        label = { Text("Jednorázový 6místný kód z TOTP enklávy") },
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.NumberPassword
                        ),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                3 -> {
                    Text(
                        text = "Krok 3/4 · Hardwarový klíč ECDSA P-256",
                        color = colors.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    OutlinedTextField(
                        value = deviceName,
                        onValueChange = { deviceName = it },
                        label = { Text("Název zařízení") },
                        placeholder = { Text("Android ($realm)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.bgSubtle,
                        border = BorderStroke(1.dp, colors.borderSubtle),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = "Algoritmus: ECDSA P-256 (Android Keystore / StrongBox)",
                                color = colors.textPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Politika: Fail-closed (softwarově emulovaný klíč je odmítnut). Alias: ap.$realm.device.ecdsa_p256.primary.",
                                color = colors.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                    }
                    if (!keystoreError.isNullOrBlank()) {
                        Text(
                            text = keystoreError!!,
                            color = colors.statusDanger,
                            fontSize = 12.sp
                        )
                    }
                }

                4 -> {
                    Text(
                        text = "Krok 4/4 · Registrace dokončena ($realm)",
                        color = colors.statusOnline,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.bgCode,
                        border = BorderStroke(1.dp, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                "Kanonický device_id ($realm · $hardwareLevelLabel):",
                                color = colors.textMuted,
                                fontSize = 11.sp
                            )
                            Text(
                                text = generatedDeviceIdHex,
                                color = colors.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }

            // Navigacni tlacitka 44dp
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                APNavPillButton(
                    label = if (step == 1) "Zrušit" else "Zpět",
                    onClick = { if (step == 1) handleDismiss() else step -= 1 },
                    showBackChevron = step > 1,
                    modifier = Modifier.weight(1f)
                )
                Button(
                    enabled = !isBusy,
                    onClick = {
                        when (step) {
                            1 -> {
                                val err = validateStep1()
                                if (err != null) {
                                    step1Error = err
                                } else {
                                    step1Error = null
                                    step = 2
                                }
                            }
                            2 -> {
                                totpSeedUri = ""
                                inlinePinInput = ""
                                step = 3
                            }
                            3 -> {
                                // Generovani HW ECDSA P-256 (+ API 31+ ECDH PURPOSE_AGREE_KEY) na Dispatchers.IO
                                isBusy = true
                                busyMessage = "Generuji hardwarové klíče v Android Keystore…"
                                keystoreError = null
                                scope.launch {
                                    val result = withContext(Dispatchers.IO) {
                                        runCatching {
                                            val adapter = AndroidKeystoreAdapter(realm)
                                            val hwKey = adapter.generateOrLoadHardwareKey()
                                            if (adapter.supportsHardwareKeyAgreement()) {
                                                runCatching { adapter.generateOrLoadAgreementKey() }
                                            }
                                            hwKey
                                        }
                                    }
                                    isBusy = false
                                    busyMessage = ""
                                    result.onSuccess { hwKey ->
                                        generatedDeviceIdHex = hwKey.deviceId.joinToString("") { "%02x".format(it) }
                                        hardwareLevelLabel = when (hwKey.securityLevel) {
                                            HardwareSecurityLevel.StrongBox -> "Android StrongBox (ECDSA P-256)"
                                            HardwareSecurityLevel.TrustedEnvironment -> "Android TEE (ECDSA P-256)"
                                            HardwareSecurityLevel.SoftwareRejected -> "Odmítnuto"
                                        }
                                        keystoreError = null
                                        step = 4
                                    }.onFailure { e ->
                                        val msg = when (e) {
                                            is SecurityException -> e.message ?: "Fail-closed: hardware Keystore není dostupný."
                                            else -> "Chyba Android Keystore: ${e.message}"
                                        }
                                        keystoreError = msg
                                        onKeystoreFailure(msg)
                                    }
                                }
                            }
                            4 -> {
                                val dev = APRegisteredDevice(
                                    deviceIdHex = generatedDeviceIdHex,
                                    name = deviceName.trim().ifBlank { "Android ($realm)" },
                                    platform = hardwareLevelLabel,
                                    isCurrentDevice = true,
                                    lastActiveLabel = "aktivní právě teď"
                                )
                                val primary = APRelayEndpoint(
                                    roleLabel = "Primární",
                                    hostPort = primaryHost.trim(),
                                    pinnedServiceKeyX25519Hex = primaryPinX25519.trim()
                                )
                                val secondary = if (secondaryHost.isNotBlank() && secondaryPinX25519.isNotBlank()) {
                                    APRelayEndpoint(
                                        roleLabel = "Sekundární (Active-Passive)",
                                        hostPort = secondaryHost.trim(),
                                        pinnedServiceKeyX25519Hex = secondaryPinX25519.trim()
                                    )
                                } else {
                                    null
                                }
                                clearSensitiveFields()
                                onCompleted(dev, primary, secondary)
                            }
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent
                    ),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 44.dp)
                ) {
                    Text(
                        text = if (step == 4) "Dokončit" else "Další",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
    }
}
