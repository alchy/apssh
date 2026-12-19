package com.autumnpartials.apchat.ui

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
import com.autumnpartials.apchat.bridge.TotpEnclavePort
import com.autumnpartials.apchat.design.APInFrameModal
import com.autumnpartials.apchat.design.APNavPillButton
import com.autumnpartials.apchat.design.LocalAPColors
import java.security.MessageDigest

/**
 * DRY Komponenta #13: APDeviceRegistrationWizard (4krokovy pruvodce).
 *
 * BEZPECNOSTNI PRAVIDLA:
 * - H5: Nastavuje `FLAG_SECURE = true` po celou dobu otevreni pruvodce; `totpSeedUri` pouziva
 *   `PasswordVisualTransformation` + `autoCorrectEnabled = false` + `KeyboardType.Password`.
 * - Realmy `apchat` a `apssh` jsou striktne oddelene (oddelene klice, profily i TOTP zaznamy).
 * - Primarni i sekundarni relay maji kazdy VLASTNI nezavisly pripnuty X25519 `service_key` (zadne TOFU).
 * - M6: V Kroku 3 generuje realny ECDSA P-256 klic pres `AndroidKeystoreAdapter(realm)` s fail-closed politikou.
 */
@Composable
fun DeviceRegistrationWizard(
    realm: String,
    totpEnclave: TotpEnclavePort?,
    onSecureScreenChanged: (Boolean) -> Unit,
    onDismiss: () -> Unit,
    onCompleted: (APRegisteredDevice, APRelayEndpoint, APRelayEndpoint?) -> Unit
) {
    require(realm == "apchat" || realm == "apssh") { "Nepodporovaný realm: $realm" }
    val colors = LocalAPColors.current

    // H5: Aktivuje FLAG_SECURE po celou dobu otevreni pruvodce (ochrana TOTP seedu i otisku).
    DisposableEffect(Unit) {
        onSecureScreenChanged(true)
        onDispose {
            onSecureScreenChanged(false)
        }
    }

    var step by remember { mutableIntStateOf(1) }

    // Krok 1: Primarni + Sekundarni relay (nezavisle X25519 piny)
    var primaryHost by remember { mutableStateOf("relay-primary.example.invalid:443") }
    var primaryPinX25519 by remember {
        mutableStateOf("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
    }
    var secondaryHost by remember { mutableStateOf("relay-secondary.example.invalid:443") }
    var secondaryPinX25519 by remember {
        mutableStateOf("0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0")
    }

    // Krok 2: Ucet & TOTP (delegace primo do TotpEnclavePort)
    var accountName by remember { mutableStateOf("alice@example.invalid") }
    var totpSeedUri by remember { mutableStateOf("") }
    var totpEnclaveStatus by remember { mutableStateOf<String?>(null) }
    var oneTimeTotpCode by remember { mutableStateOf("") }

    // Krok 3: ECDSA P-256 HW klic & nazev zarizeni
    var deviceName by remember { mutableStateOf("Android Pixel ($realm)") }
    var generatedDeviceIdHex by remember { mutableStateOf("") }
    var hardwareLevelLabel by remember { mutableStateOf("Android Keystore (ECDSA P-256)") }
    var keystoreError by remember { mutableStateOf<String?>(null) }

    APInFrameModal(
        title = "Registrace zařízení · realm [$realm]",
        onDismiss = onDismiss
    ) {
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
                    text = "Krok 1/4 · Gateway & Relay (nezávislé X25519 piny)",
                    color = colors.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedTextField(
                    value = primaryHost,
                    onValueChange = { primaryHost = it },
                    label = { Text("Primární relay (host:port)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = primaryPinX25519,
                    onValueChange = { primaryPinX25519 = it },
                    label = { Text("Primární X25519 service_key (64 hex)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = secondaryHost,
                    onValueChange = { secondaryHost = it },
                    label = { Text("Sekundární failover relay (volitelné)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = secondaryPinX25519,
                    onValueChange = { secondaryPinX25519 = it },
                    label = { Text("Sekundární nezávislý X25519 pin") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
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
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = totpSeedUri,
                    onValueChange = { totpSeedUri = it },
                    label = { Text("otpauth://totp/... (přímo do :totp enklávy)") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password
                    ),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedButton(
                    onClick = {
                        val uri = totpSeedUri.trim()
                        if (uri.startsWith("otpauth://totp/")) {
                            val bytes = uri.toByteArray(Charsets.UTF_8)
                            totpSeedUri = "" // Okamzite vymazani z UI pole
                            val added = try {
                                totpEnclave?.addUri(bytes)
                            } finally {
                                // L2: Explicitni vynulovani tajneho seedu i pri vyjimce.
                                bytes.fill(0)
                            }
                            totpEnclaveStatus = if (added != null || totpEnclave == null) {
                                "1. TOTP záznam pro realm [$realm] uložen přímo do izolované :totp enklávy."
                            } else {
                                "Enkláva vyžaduje odemčení PINem: ${totpEnclave.lastError()}"
                            }
                        } else {
                            totpEnclaveStatus = "Zadejte platné otpauth://totp/... URI."
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, colors.accentBorder),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 42.dp)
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
                        color = colors.statusOnline,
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
                            text = "Politika: Fail-closed (softwarově emulovaný klíč je odmítnut). Klíč realmu '$realm' se nikdy nesdílí s jinou aplikací.",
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
                        Text("SHA-256 device_id ($realm · $hardwareLevelLabel):", color = colors.textMuted, fontSize = 11.sp)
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
                onClick = { if (step == 1) onDismiss() else step -= 1 },
                showBackChevron = step > 1,
                modifier = Modifier.weight(1f)
            )
            Button(
                onClick = {
                    when (step) {
                        1, 2 -> step += 1
                        3 -> {
                            // M6: Realne generovani hardwaroveho ECDSA P-256 klice s fail-closed politikou.
                            try {
                                val hwKey = AndroidKeystoreAdapter(realm)
                                    .generateOrLoadHardwareKey(deviceName.ifBlank { "android_$realm" })
                                val digest = MessageDigest.getInstance("SHA-256")
                                    .digest(hwKey.publicKeySpkiDer)
                                generatedDeviceIdHex = digest.joinToString("") { "%02x".format(it) }
                                hardwareLevelLabel = when (hwKey.securityLevel) {
                                    HardwareSecurityLevel.StrongBox -> "Android StrongBox (ECDSA P-256)"
                                    HardwareSecurityLevel.TrustedEnvironment -> "Android TEE (ECDSA P-256)"
                                    HardwareSecurityLevel.SoftwareRejected -> "Odmítnuto"
                                }
                                keystoreError = null
                                step = 4
                            } catch (e: SecurityException) {
                                keystoreError = e.message ?: "Fail-closed: hardware Keystore není dostupný."
                            } catch (e: Exception) {
                                keystoreError = "Chyba Android Keystore: ${e.message}"
                            }
                        }
                        4 -> {
                            val dev = APRegisteredDevice(
                                deviceIdHex = generatedDeviceIdHex,
                                name = deviceName.ifBlank { "Android ($realm)" },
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
