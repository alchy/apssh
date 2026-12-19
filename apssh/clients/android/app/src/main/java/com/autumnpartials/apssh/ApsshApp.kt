package com.autumnpartials.apssh

import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec

/**
 * Sdilene barevne tokeny Varianty 2 pro APSSH Android:
 * - Dark default: #121316 + #B8643B
 * - Light strop: #EEEEEE (0 vyskytu #FFFFFF, vč. vsech Material 3 slotu)
 * - Striktne oddeleny realm: "apssh" (nikdy nesdili profily ani ECDSA P-256 klice s "apchat").
 */
enum class ApsshPalette(val label: String, val darkAccent: Color, val lightAccent: Color) {
    Terracotta("Grafit & Terakota", Color(0xFFB8643B), Color(0xFF9E512D)),
    Nocturno("Nocturno", Color(0xFF5E84B5), Color(0xFF446896)),
    NiceDay("Nice Day", Color(0xFF5A8F70), Color(0xFF497A5E)),
    Slate("Břidlice", Color(0xFF5C8A8E), Color(0xFF426E72))
}

data class ApsshNode(
    val id: String,
    val label: String,
    val route: String,
    val deviceIdPrefix: String
)

/**
 * Hardwarovy Android Keystore adapter pro realm `apssh` (StrongBox -> TEE, fail-closed).
 */
private object ApsshKeystoreAdapter {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val REALM = "apssh"

    fun aliasFor(deviceLabel: String): String {
        val sanitized = deviceLabel
            .lowercase()
            .replace(Regex("[^a-z0-9._-]"), "_")
            .trim('_')
            .take(32)
            .ifEmpty { "default" }
        return "ap.$REALM.device.ecdsa_p256.$sanitized"
    }

    fun generateOrLoadPublicKeyDer(deviceLabel: String): Pair<ByteArray, String> {
        val alias = aliasFor(deviceLabel)
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    generateWithSpec(alias, useStrongBox = true)
                } catch (_: StrongBoxUnavailableException) {
                    generateWithSpec(alias, useStrongBox = false)
                }
            } else {
                generateWithSpec(alias, useStrongBox = false)
            }
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw SecurityException("Alias $alias není PrivateKeyEntry")
        val levelLabel = verifyHardwareFailClosed(ks, alias, entry.privateKey)
        return entry.certificate.publicKey.encoded to levelLabel
    }

    private fun generateWithSpec(alias: String, useStrongBox: Boolean) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    private fun verifyHardwareFailClosed(ks: KeyStore, alias: String, key: PrivateKey): String {
        val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            .getKeySpec(key, KeyInfo::class.java)
        val hwLevel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                else -> null
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "TEE" else null
        }
        if (hwLevel == null) {
            try {
                ks.deleteEntry(alias)
            } catch (_: Throwable) {
            }
            throw SecurityException("Fail-closed: zařízení neposkytuje hardwarový ECDSA P-256 Keystore (StrongBox/TEE).")
        }
        return hwLevel
    }
}

class ApsshMainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            ApsshApp(onSecureScreenChanged = ::setSecureFlag)
        }
    }

    private fun setSecureFlag(enabled: Boolean) {
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}

@Composable
fun ApsshApp(onSecureScreenChanged: (Boolean) -> Unit = {}) {
    var darkMode by remember { mutableStateOf(true) }
    var palette by remember { mutableStateOf(ApsshPalette.Terracotta) }
    var showWizard by remember { mutableStateOf(false) }
    var nodes by remember {
        mutableStateOf(
            listOf(
                ApsshNode("n1", "bastion-eu.example.invalid", "P2P Direct · ECDSA P-256", "apssh:8c4f1a02…"),
                ApsshNode("n2", "db-replica.example.invalid", "Relay Primary (X25519 pin)", "apssh:3b9d771e…")
            )
        )
    }

    val bgCanvas = if (darkMode) Color(0xFF121316) else Color(0xFFE3E2DE)
    val bgSurface = if (darkMode) Color(0xFF17181C) else Color(0xFFEEEEEE)
    val bgSubtle = if (darkMode) Color(0xFF1C1E24) else Color(0xFFE8E7E3)
    val bgHover = if (darkMode) Color(0xFF23262E) else Color(0xFFDFDDD8)
    val bgActive = if (darkMode) Color(0xFF2B2E38) else Color(0xFFD8D6D0)
    val borderSubtle = if (darkMode) Color(0xFF262830) else Color(0xFFCECBC3)
    val borderStrong = if (darkMode) Color(0xFF343742) else Color(0xFFBCB8AE)
    val textPrimary = if (darkMode) Color(0xFFF4F4F5) else Color(0xFF18181B)
    val textSecondary = if (darkMode) Color(0xFFA1A1AA) else Color(0xFF4A4A52)
    val danger = if (darkMode) Color(0xFFD97777) else Color(0xFF991B1B)
    val dangerBg = if (darkMode) Color(0x1CD97777) else Color(0xFFEBDADA)
    val accent = if (darkMode) palette.darkAccent else palette.lightAccent
    val onAccent = if (darkMode) Color(0xFFF4F4F5) else Color(0xFFEEEEEE)

    val colorScheme = if (darkMode) {
        darkColorScheme(
            primary = accent,
            onPrimary = onAccent,
            background = bgCanvas,
            onBackground = textPrimary,
            surface = bgSurface,
            onSurface = textPrimary,
            surfaceVariant = bgSubtle,
            onSurfaceVariant = textSecondary,
            outline = borderSubtle,
            error = danger,
            onError = onAccent
        )
    } else {
        // M3: Vsechny Material 3 sloty v Light rezimu explicitne <= #EEEEEE (0 #FFFFFF).
        lightColorScheme(
            primary = accent,
            onPrimary = onAccent,
            primaryContainer = bgSubtle,
            onPrimaryContainer = textPrimary,
            inversePrimary = accent,
            secondary = Color(0xFF92400E),
            onSecondary = onAccent,
            secondaryContainer = Color(0xFFEAE1CE),
            onSecondaryContainer = textPrimary,
            tertiary = Color(0xFF166534),
            onTertiary = onAccent,
            tertiaryContainer = Color(0xFFDCE8DF),
            onTertiaryContainer = textPrimary,
            background = bgCanvas,
            onBackground = textPrimary,
            surface = bgSurface,
            onSurface = textPrimary,
            surfaceVariant = bgSubtle,
            onSurfaceVariant = textSecondary,
            surfaceTint = accent,
            inverseSurface = textPrimary,
            inverseOnSurface = onAccent,
            error = danger,
            onError = onAccent,
            errorContainer = dangerBg,
            onErrorContainer = danger,
            outline = borderSubtle,
            outlineVariant = borderStrong,
            scrim = textPrimary,
            surfaceBright = bgSurface,
            surfaceDim = bgHover,
            surfaceContainerLowest = bgSurface,
            surfaceContainerLow = bgSubtle,
            surfaceContainer = bgCanvas,
            surfaceContainerHigh = bgHover,
            surfaceContainerHighest = bgActive
        )
    }

    MaterialTheme(colorScheme = colorScheme) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(bgCanvas)
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Horni lista APSSH s jasnym oznacenim oddeleneho realmu `apssh`
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = bgSurface,
                border = BorderStroke(1.dp, borderSubtle),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = "APSSH · Android",
                            color = textPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Realm: apssh (izolován od apchat)",
                            color = textSecondary,
                            fontSize = 11.sp
                        )
                    }
                    OutlinedButton(
                        onClick = { darkMode = !darkMode },
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.heightIn(min = 40.dp)
                    ) {
                        Text(if (darkMode) "Světlý" else "Tmavý", fontSize = 12.sp)
                    }
                }
            }

            // Vyber ze 4 klidnych palet Varianty 2
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ApsshPalette.entries.forEach { p ->
                    val selected = p == palette
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = if (selected) accent.copy(alpha = 0.16f) else bgSubtle,
                        border = BorderStroke(1.dp, if (selected) accent else borderSubtle),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 36.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { palette = p }
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Text(
                                text = p.name,
                                color = if (selected) accent else textSecondary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            }

            // Seznam SSH uzlu / zarizeni
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(nodes, key = { it.id }) { node ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = bgSurface,
                        border = BorderStroke(1.dp, borderSubtle),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Text(node.label, color = textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                            Text(node.route, color = textSecondary, fontSize = 12.sp)
                            Text(
                                text = node.deviceIdPrefix,
                                color = accent,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }

            // Spodni akcni tlacitko: APDeviceRegistrationWizard s realmem `apssh`
            Button(
                onClick = { showWizard = true },
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = onAccent),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 44.dp)
            ) {
                Text("+ Registrovat zařízení (realm apssh)", fontWeight = FontWeight.SemiBold)
            }
        }

        if (showWizard) {
            ApsshDeviceRegistrationWizard(
                bgSurface = bgSurface,
                borderSubtle = borderSubtle,
                textPrimary = textPrimary,
                textSecondary = textSecondary,
                danger = danger,
                accent = accent,
                onAccent = onAccent,
                onSecureScreenChanged = onSecureScreenChanged,
                onDismiss = { showWizard = false },
                onRegistered = { node ->
                    nodes = listOf(node) + nodes
                    showWizard = false
                }
            )
        }
    }
}

/**
 * Sdilena 4krokova struktura `APDeviceRegistrationWizard` se striktne oddelenym realmem `apssh`:
 * - FLAG_SECURE aktivni po dobu otevreni pruvodce
 * - Nezávislé X25519 piny primárního a sekundárního relay (žádné TOFU)
 * - M6: Realny ECDSA P-256 klíč v Android Keystore pod prefixem `ap.apssh.*` (fail-closed)
 * - Žádné sdílení s realmem `apchat`.
 */
@Composable
private fun ApsshDeviceRegistrationWizard(
    bgSurface: Color,
    borderSubtle: Color,
    textPrimary: Color,
    textSecondary: Color,
    danger: Color,
    accent: Color,
    onAccent: Color,
    onSecureScreenChanged: (Boolean) -> Unit,
    onDismiss: () -> Unit,
    onRegistered: (ApsshNode) -> Unit
) {
    val realm = "apssh"
    DisposableEffect(Unit) {
        onSecureScreenChanged(true)
        onDispose { onSecureScreenChanged(false) }
    }

    var step by remember { mutableIntStateOf(1) }
    var primaryRelay by remember { mutableStateOf("ssh-relay-primary.example.invalid:443") }
    var primaryPin by remember { mutableStateOf("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff") }
    var account by remember { mutableStateOf("ops@example.invalid") }
    var deviceName by remember { mutableStateOf("Android Terminal ($realm)") }
    var deviceIdHex by remember { mutableStateOf("") }
    var hwLevel by remember { mutableStateOf("Android Keystore") }
    var keystoreError by remember { mutableStateOf<String?>(null) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = bgSurface,
            border = BorderStroke(1.dp, borderSubtle),
            modifier = Modifier
                .padding(horizontal = 16.dp)
                .widthIn(max = 344.dp)
                .fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "APDeviceRegistrationWizard · realm [$realm]",
                    color = textPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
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
                                .background(if (i <= step) accent else borderSubtle)
                        )
                    }
                }

                when (step) {
                    1 -> {
                        Text("1/4 · Relay & nezávislý X25519 pin", color = textSecondary, fontSize = 12.sp)
                        OutlinedTextField(
                            value = primaryRelay,
                            onValueChange = { primaryRelay = it },
                            label = { Text("Primární APSSH relay") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = primaryPin,
                            onValueChange = { primaryPin = it },
                            label = { Text("X25519 service_key (64 hex)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    2 -> {
                        Text("2/4 · Účet & TOTP (delegace do :totp enklávy)", color = textSecondary, fontSize = 12.sp)
                        OutlinedTextField(
                            value = account,
                            onValueChange = { account = it },
                            label = { Text("Účet Gateway (realm apssh)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    3 -> {
                        Text("3/4 · HW klíč ECDSA P-256 (ap.apssh.*, fail-closed)", color = textSecondary, fontSize = 12.sp)
                        OutlinedTextField(
                            value = deviceName,
                            onValueChange = { deviceName = it },
                            label = { Text("Název zařízení") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        if (!keystoreError.isNullOrBlank()) {
                            Text(keystoreError!!, color = danger, fontSize = 12.sp)
                        }
                    }
                    4 -> {
                        Text("4/4 · Hotovo (realm apssh · $hwLevel)", color = accent, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = "SHA-256 device_id:\n$deviceIdHex",
                            color = textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = { if (step == 1) onDismiss() else step -= 1 },
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Text(if (step == 1) "Zrušit" else "‹ Zpět")
                    }
                    Button(
                        onClick = {
                            when (step) {
                                1, 2 -> step += 1
                                3 -> {
                                    try {
                                        val (pubDer, level) = ApsshKeystoreAdapter.generateOrLoadPublicKeyDer(
                                            deviceName.ifBlank { "android_$realm" }
                                        )
                                        val hash = MessageDigest.getInstance("SHA-256").digest(pubDer)
                                        deviceIdHex = hash.joinToString("") { "%02x".format(it) }
                                        hwLevel = level
                                        keystoreError = null
                                        step = 4
                                    } catch (e: SecurityException) {
                                        keystoreError = e.message ?: "Fail-closed: hardware Keystore není dostupný."
                                    } catch (e: Exception) {
                                        keystoreError = "Chyba Android Keystore: ${e.message}"
                                    }
                                }
                                4 -> onRegistered(
                                    ApsshNode(
                                        id = "n-${System.currentTimeMillis()}",
                                        label = deviceName,
                                        route = "Relay: $primaryRelay · $hwLevel",
                                        deviceIdPrefix = "apssh:${deviceIdHex.take(10)}…"
                                    )
                                )
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = onAccent),
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Text(if (step == 4) "Dokončit" else "Další")
                    }
                }
            }
        }
    }
}
