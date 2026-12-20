package com.autumnpartials.apssh

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import java.io.File
import java.nio.CharBuffer
import java.util.Arrays

/**
 * 4 klidne barevne palety Varianty 2 pro APSSH Android:
 * - Dark default: #121316 + #B8643B
 * - Light tvrdy strop: <= #EEEEEE (0 vyskytu ciste bile #FFFFFF).
 */
enum class ApsshPalette(val id: String, val label: String, val darkAccent: Color, val lightAccent: Color) {
    Terracotta("terracotta", "Grafit & Terakota", Color(0xFFB8643B), Color(0xFF9E512D)),
    Nocturno("nocturno", "Nocturno", Color(0xFF5E84B5), Color(0xFF446896)),
    NiceDay("niceday", "Nice Day", Color(0xFF5A8F70), Color(0xFF497A5E)),
    Slate("slate", "Břidlice", Color(0xFF5C8A8E), Color(0xFF426E72))
}

data class ApsshThemeTokens(
    val isDark: Boolean,
    val bgCanvas: Color,
    val bgSurface: Color,
    val bgSubtle: Color,
    val bgHover: Color,
    val bgActive: Color,
    val bgTerminal: Color,
    val borderSubtle: Color,
    val borderStrong: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textTerminal: Color,
    val accent: Color,
    val onAccent: Color,
    val statusOnline: Color,
    val statusOnlineBg: Color,
    val statusWarning: Color,
    val statusWarningBg: Color,
    val danger: Color,
    val dangerBg: Color
) {
    fun allColors(): List<Color> = listOf(
        bgCanvas, bgSurface, bgSubtle, bgHover, bgActive, bgTerminal,
        borderSubtle, borderStrong, textPrimary, textSecondary, textTerminal,
        accent, onAccent, statusOnline, statusOnlineBg,
        statusWarning, statusWarningBg, danger, dangerBg
    )
}

object ApsshThemeSpec {
    const val LIGHT_MAX_CHANNEL: Int = 0xEE // #EEEEEE hard ceiling

    fun isPureWhite(color: Color): Boolean {
        val argb = color.toArgb()
        val r = (argb ushr 16) and 0xFF
        val g = (argb ushr 8) and 0xFF
        val b = argb and 0xFF
        return r == 0xFF && g == 0xFF && b == 0xFF
    }

    fun exceedsLightCeiling(color: Color): Boolean {
        val argb = color.toArgb()
        val r = (argb ushr 16) and 0xFF
        val g = (argb ushr 8) and 0xFF
        val b = argb and 0xFF
        return r > LIGHT_MAX_CHANNEL || g > LIGHT_MAX_CHANNEL || b > LIGHT_MAX_CHANNEL
    }

    fun tokens(palette: ApsshPalette, darkMode: Boolean): ApsshThemeTokens {
        return if (darkMode) {
            ApsshThemeTokens(
                isDark = true,
                bgCanvas = Color(0xFF121316),
                bgSurface = Color(0xFF17181C),
                bgSubtle = Color(0xFF1C1E24),
                bgHover = Color(0xFF23262E),
                bgActive = Color(0xFF2B2E38),
                bgTerminal = Color(0xFF0B0C0F),
                borderSubtle = Color(0xFF262830),
                borderStrong = Color(0xFF343742),
                textPrimary = Color(0xFFF4F4F5),
                textSecondary = Color(0xFFA1A1AA),
                textTerminal = Color(0xFFE4E4E7),
                accent = palette.darkAccent,
                onAccent = Color(0xFFF4F4F5),
                statusOnline = Color(0xFF5BB982),
                statusOnlineBg = Color(0x1C5BB982),
                statusWarning = Color(0xFFD9A756),
                statusWarningBg = Color(0x1CD9A756),
                danger = Color(0xFFD97777),
                dangerBg = Color(0x1CD97777)
            )
        } else {
            ApsshThemeTokens(
                isDark = false,
                bgCanvas = Color(0xFFE3E2DE),
                bgSurface = Color(0xFFEEEEEE),
                bgSubtle = Color(0xFFE8E7E3),
                bgHover = Color(0xFFDFDDD8),
                bgActive = Color(0xFFD8D6D0),
                bgTerminal = Color(0xFF141519),
                borderSubtle = Color(0xFFCECBC3),
                borderStrong = Color(0xFFBCB8AE),
                textPrimary = Color(0xFF18181B),
                textSecondary = Color(0xFF4A4A52),
                textTerminal = Color(0xFFE4E4E7),
                accent = palette.lightAccent,
                onAccent = Color(0xFFEEEEEE),
                statusOnline = Color(0xFF166534),
                statusOnlineBg = Color(0xFFDCE8DF),
                statusWarning = Color(0xFF92400E),
                statusWarningBg = Color(0xFFEAE1CE),
                danger = Color(0xFF991B1B),
                dangerBg = Color(0xFFEBDADA)
            )
        }
    }
}

enum class ApsshMainTab(val title: String) {
    Devices("Zařízení"),
    Terminal("Terminál"),
    Routes("Mapa cest"),
    Settings("Nastavení")
}

internal val APSSH_HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")

internal fun isValidApsshHostPort(value: String): Boolean {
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

internal fun isValidApsshNonZeroX25519PinHex(value: String): Boolean {
    val trimmed = value.trim()
    if (!APSSH_HEX_64_REGEX.matches(trimmed)) return false
    return trimmed.any { it != '0' }
}

/** Prevede pole znaku hesla primo na UTF-8 ByteArray a okamzite vynuluje vstupni CharArray. */
internal fun encodeAndWipePasswordChars(chars: CharArray): ByteArray {
    if (chars.isEmpty()) return ByteArray(0)
    val byteBuf = Charsets.UTF_8.encode(CharBuffer.wrap(chars))
    Arrays.fill(chars, '\u0000')
    val out = ByteArray(byteBuf.remaining())
    byteBuf.get(out)
    if (byteBuf.hasArray()) {
        Arrays.fill(byteBuf.array(), 0.toByte())
    }
    return out
}

class ApsshMainActivity : ComponentActivity() {

    private lateinit var controller: ApsshController
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Trvala ochrana okna FLAG_SECURE (terminalovy vystup, parovaci kody, hesla).
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        val profileDir = File(filesDir, "apssh_profile").apply {
            if (!exists()) mkdirs()
        }
        val coreAdapter: ApsshCorePort = try {
            LiveApsshCoreAdapter()
        } catch (_: UnsatisfiedLinkError) {
            FallbackApsshCoreAdapter()
        } catch (_: Throwable) {
            FallbackApsshCoreAdapter()
        }

        controller = ApsshController(
            corePort = coreAdapter,
            profileDirPath = profileDir.absolutePath
        )
        controller.initializeProfile()
        registerNetworkCallback()

        setContent {
            ApsshApp(controller = controller)
        }
    }

    override fun onDestroy() {
        unregisterNetworkCallback()
        controller.close()
        super.onDestroy()
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                controller.onNetworkChanged()
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                controller.onNetworkChanged()
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            connectivityManager = cm
            networkCallback = cb
        } catch (_: Throwable) {
        }
    }

    private fun unregisterNetworkCallback() {
        val cm = connectivityManager
        val cb = networkCallback
        connectivityManager = null
        networkCallback = null
        if (cm != null && cb != null) {
            try {
                cm.unregisterNetworkCallback(cb)
            } catch (_: Throwable) {
            }
        }
    }
}

@Composable
fun ApsshApp(controller: ApsshController) {
    val state by controller.state.collectAsState()
    var darkMode by remember { mutableStateOf(true) }
    var palette by remember { mutableStateOf(ApsshPalette.Terracotta) }
    var activeTab by remember { mutableStateOf(ApsshMainTab.Devices) }
    var confirmRevokeTarget by remember { mutableStateOf<ApsshAccountDevice?>(null) }

    val tokens = remember(palette, darkMode) { ApsshThemeSpec.tokens(palette, darkMode) }

    val colorScheme = if (tokens.isDark) {
        darkColorScheme(
            primary = tokens.accent,
            onPrimary = tokens.onAccent,
            background = tokens.bgCanvas,
            onBackground = tokens.textPrimary,
            surface = tokens.bgSurface,
            onSurface = tokens.textPrimary,
            surfaceVariant = tokens.bgSubtle,
            onSurfaceVariant = tokens.textSecondary,
            outline = tokens.borderSubtle,
            error = tokens.danger,
            onError = tokens.onAccent
        )
    } else {
        // Vsechny Material 3 sloty v Light rezimu explicitne <= #EEEEEE (0 #FFFFFF).
        lightColorScheme(
            primary = tokens.accent,
            onPrimary = tokens.onAccent,
            primaryContainer = tokens.bgSubtle,
            onPrimaryContainer = tokens.textPrimary,
            inversePrimary = tokens.accent,
            secondary = tokens.statusWarning,
            onSecondary = tokens.onAccent,
            secondaryContainer = tokens.statusWarningBg,
            onSecondaryContainer = tokens.textPrimary,
            tertiary = tokens.statusOnline,
            onTertiary = tokens.onAccent,
            tertiaryContainer = tokens.statusOnlineBg,
            onTertiaryContainer = tokens.textPrimary,
            background = tokens.bgCanvas,
            onBackground = tokens.textPrimary,
            surface = tokens.bgSurface,
            onSurface = tokens.textPrimary,
            surfaceVariant = tokens.bgSubtle,
            onSurfaceVariant = tokens.textSecondary,
            surfaceTint = tokens.accent,
            inverseSurface = tokens.textPrimary,
            inverseOnSurface = tokens.onAccent,
            error = tokens.danger,
            onError = tokens.onAccent,
            errorContainer = tokens.dangerBg,
            onErrorContainer = tokens.danger,
            outline = tokens.borderSubtle,
            outlineVariant = tokens.borderStrong,
            scrim = tokens.textPrimary,
            surfaceBright = tokens.bgSurface,
            surfaceDim = tokens.bgHover,
            surfaceContainerLowest = tokens.bgSurface,
            surfaceContainerLow = tokens.bgSubtle,
            surfaceContainer = tokens.bgCanvas,
            surfaceContainerHigh = tokens.bgHover,
            surfaceContainerHighest = tokens.bgActive
        )
    }

    MaterialTheme(colorScheme = colorScheme) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(tokens.bgCanvas)
                .safeDrawingPadding()
                .imePadding()
        ) {
            // Horni stavova lista s oznacenim realmu `apssh`, role `client` a stavu linky
            Surface(
                color = tokens.bgSurface,
                border = BorderStroke(1.dp, tokens.borderSubtle),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "APSSH · Android (role: client)",
                            color = tokens.textPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                        val linkSummary = when {
                            state.isConnected && state.registrationState == "registered" -> "● Připojeno · Účet aktivní"
                            state.isConnected -> "● Připojeno k relay (neregistrováno)"
                            state.linkPhase == "connecting" -> "◌ Připojování k relay…"
                            else -> "○ Odpojeno · realm apssh"
                        }
                        Text(
                            text = linkSummary,
                            color = if (state.isConnected) tokens.statusOnline else tokens.textSecondary,
                            fontSize = 11.sp
                        )
                    }
                    OutlinedButton(
                        onClick = { darkMode = !darkMode },
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.heightIn(min = 44.dp)
                    ) {
                        Text(if (darkMode) "Světlý" else "Tmavý", fontSize = 12.sp)
                    }
                }
            }

            if (state.isBusy) {
                LinearProgressIndicator(
                    color = tokens.accent,
                    trackColor = tokens.bgSubtle,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            // Nezaviratelny MITM banner pri pin_mismatch_mitm (BEZ tlacitka Ignorovat!)
            if (!state.pinMismatchMitmMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = tokens.dangerBg,
                    border = BorderStroke(1.5.dp, tokens.danger),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "⛔ KRITICKÉ VAROVÁNÍ MITM · X25519 PIN NESOUHLASÍ",
                            color = tokens.danger,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Text(
                            text = state.pinMismatchMitmMessage!!,
                            color = tokens.textPrimary,
                            fontSize = 12.sp,
                            lineHeight = 17.sp
                        )
                        Button(
                            onClick = { activeTab = ApsshMainTab.Settings },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = tokens.accent,
                                contentColor = tokens.onAccent
                            ),
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 44.dp)
                        ) {
                            Text("Zkontrolovat X25519 pin v Nastavení", fontSize = 12.sp)
                        }
                    }
                }
            }

            if (!state.keystoreFailureMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = tokens.dangerBg,
                    border = BorderStroke(1.dp, tokens.danger),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 4.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "🔐 ${state.keystoreFailureMessage}",
                            color = tokens.danger,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedButton(
                            onClick = controller::clearKeystoreBanner,
                            modifier = Modifier.heightIn(min = 44.dp)
                        ) { Text("OK", fontSize = 12.sp) }
                    }
                }
            }

            if (!state.statusBannerMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = tokens.bgSubtle,
                    border = BorderStroke(1.dp, tokens.borderStrong),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 4.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = state.statusBannerMessage!!,
                            color = tokens.textPrimary,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedButton(
                            onClick = controller::clearStatusBanner,
                            modifier = Modifier.heightIn(min = 44.dp)
                        ) { Text("OK", fontSize = 12.sp) }
                    }
                }
            }

            // Obsah aktivni zalozky
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp)
            ) {
                when (activeTab) {
                    ApsshMainTab.Devices -> ApsshDevicesTab(
                        state = state,
                        tokens = tokens,
                        onApprove = controller::approvePendingDevice,
                        onReject = controller::rejectPendingDevice,
                        onOpenTerminalForDevice = { devId ->
                            controller.selectExecDevice(devId)
                            activeTab = ApsshMainTab.Terminal
                        },
                        onRequestRevoke = { dev -> confirmRevokeTarget = dev },
                        onOpenSettings = { activeTab = ApsshMainTab.Settings },
                        onRefresh = controller::refreshNow
                    )

                    ApsshMainTab.Terminal -> ApsshTerminalTab(
                        state = state,
                        tokens = tokens,
                        onSelectDevice = controller::selectExecDevice,
                        onExecCommand = controller::runRemoteCommand,
                        onEndAccess = controller::endRemoteAccess
                    )

                    ApsshMainTab.Routes -> ApsshRoutesTab(
                        state = state,
                        tokens = tokens
                    )

                    ApsshMainTab.Settings -> ApsshSettingsTab(
                        state = state,
                        tokens = tokens,
                        palette = palette,
                        onSelectPalette = { palette = it },
                        onConnectRelay = controller::configureAndConnect,
                        onDisconnectRelay = controller::disconnectRelay,
                        onStartRegistration = controller::startRegistration,
                        onCompleteRegistration = controller::completeRegistration,
                        onCancelRegistration = controller::cancelRegistration,
                        onStartPairing = controller::startPairing,
                        onConfirmPairingTotp = controller::confirmPairingTotp,
                        onConfirmPairingCode = controller::confirmPairingCode,
                        onDiscardPairing = controller::discardPairing
                    )
                }
            }

            // Spodni 4zalozkova navigace
            Surface(
                color = tokens.bgSurface,
                border = BorderStroke(1.dp, tokens.borderSubtle),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(6.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    ApsshMainTab.entries.forEach { tab ->
                        val selected = tab == activeTab
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (selected) tokens.accent.copy(alpha = 0.16f) else tokens.bgSubtle,
                            border = BorderStroke(
                                1.dp,
                                if (selected) tokens.accent else tokens.borderSubtle
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 44.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .clickable { activeTab = tab }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Text(
                                    text = tab.title,
                                    color = if (selected) tokens.accent else tokens.textSecondary,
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

        // Potvrzovaci modal pro okamzite odvolani zarizeni (destruktivni akce vlevo)
        val revokeTarget = confirmRevokeTarget
        if (revokeTarget != null) {
            Dialog(
                onDismissRequest = { confirmRevokeTarget = null },
                properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
            ) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = tokens.bgSurface,
                    border = BorderStroke(1.dp, tokens.borderStrong),
                    modifier = Modifier
                        .fillMaxWidth()
                        .widthIn(max = 360.dp)
                        .padding(16.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(
                            text = "Opravdu okamžitě odvolat zařízení?",
                            color = tokens.textPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Zařízení „${revokeTarget.name}“ (${revokeTarget.deviceIdHex.take(16)}…) bude ihned odebráno z podepsaného seznamu účtu a relay ukončí jeho spojení.",
                            color = tokens.textSecondary,
                            fontSize = 12.sp
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = {
                                    val id = revokeTarget.deviceIdHex
                                    confirmRevokeTarget = null
                                    controller.revokeDevice(id)
                                },
                                border = BorderStroke(1.dp, tokens.danger),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = tokens.dangerBg,
                                    contentColor = tokens.danger
                                ),
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                            ) {
                                Text("Odvolat", fontWeight = FontWeight.Bold)
                            }
                            Button(
                                onClick = { confirmRevokeTarget = null },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = tokens.accent,
                                    contentColor = tokens.onAccent
                                ),
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                            ) {
                                Text("Zrušit")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ApsshDevicesTab(
    state: ApsshUiState,
    tokens: ApsshThemeTokens,
    onApprove: (String) -> Unit,
    onReject: (String) -> Unit,
    onOpenTerminalForDevice: (String) -> Unit,
    onRequestRevoke: (ApsshAccountDevice) -> Unit,
    onOpenSettings: () -> Unit,
    onRefresh: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Cekajici zadosti R2 ke schvaleni timto telefonem
        if (state.pendingApprovals.isNotEmpty()) {
            item {
                Text(
                    text = "Žádosti o přidání zařízení ke schválení (R2)",
                    color = tokens.statusWarning,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
            }
            items(state.pendingApprovals, key = { it.pairingIdHex }) { req ->
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = tokens.bgSurface,
                    border = BorderStroke(1.5.dp, tokens.accent),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "${req.deviceName} (${req.deviceClass})",
                            color = tokens.textPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold
                        )
                        if (req.clientAddress.isNotBlank()) {
                            Text(
                                text = "Adresa od relay (neověřeno): ${req.clientAddress}",
                                color = tokens.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Text(
                            text = "Porovnejte plný 256bitový párovací kód (64 hex) s obrazovkou nového zařízení:",
                            color = tokens.textSecondary,
                            fontSize = 11.sp
                        )
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = tokens.bgSubtle,
                            border = BorderStroke(1.dp, tokens.borderStrong),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = req.formattedPairingCode(),
                                color = tokens.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                modifier = Modifier.padding(8.dp)
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            // Destruktivni Odmitnout VLEVO
                            OutlinedButton(
                                onClick = { onReject(req.pairingIdHex) },
                                border = BorderStroke(1.dp, tokens.danger),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = tokens.dangerBg,
                                    contentColor = tokens.danger
                                ),
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                            ) {
                                Text("Odmítnout", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                            Button(
                                onClick = { onApprove(req.pairingIdHex) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = tokens.accent,
                                    contentColor = tokens.onAccent
                                ),
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                            ) {
                                Text("Kód souhlasí · Schválit", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Zařízení v účtu (${state.devices.size})",
                    color = tokens.textSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedButton(
                    onClick = onRefresh,
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.heightIn(min = 44.dp)
                ) {
                    Text("Obnovit", fontSize = 12.sp)
                }
            }
        }

        if (state.devices.isEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = tokens.bgSurface,
                    border = BorderStroke(1.dp, tokens.borderSubtle),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = "Žádné registrované zařízení",
                            color = tokens.textPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Nastavte primární relay s připnutým 64hex X25519 klíčem a zaregistrujte účet (R1) nebo připojte tento telefon k existujícímu účtu (R2).",
                            color = tokens.textSecondary,
                            fontSize = 12.sp
                        )
                        Button(
                            onClick = onOpenSettings,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = tokens.accent,
                                contentColor = tokens.onAccent
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                        ) {
                            Text("Přejít do Nastavení & Párování")
                        }
                    }
                }
            }
        } else {
            items(state.devices, key = { it.deviceIdHex }) { dev ->
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = tokens.bgSurface,
                    border = BorderStroke(1.dp, tokens.borderSubtle),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = (if (dev.online) "● " else "○ ") + dev.name +
                                    if (dev.isThisDevice) " (toto zařízení)" else "",
                                color = if (dev.online) tokens.statusOnline else tokens.textPrimary,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = dev.deviceClass,
                                color = tokens.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Text(
                            text = "device_id: ${dev.deviceIdHex}",
                            color = tokens.accent,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp
                        )
                        if (!dev.isThisDevice) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                // Destruktivni Odvolat VZDY VLEVO
                                OutlinedButton(
                                    onClick = { onRequestRevoke(dev) },
                                    border = BorderStroke(1.dp, tokens.danger),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = tokens.dangerBg,
                                        contentColor = tokens.danger
                                    ),
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                ) {
                                    Text("Odvolat", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                }
                                Button(
                                    onClick = { onOpenTerminalForDevice(dev.deviceIdHex) },
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = tokens.accent,
                                        contentColor = tokens.onAccent
                                    ),
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                ) {
                                    Text("Terminál (exec)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ApsshTerminalTab(
    state: ApsshUiState,
    tokens: ApsshThemeTokens,
    onSelectDevice: (String) -> Unit,
    onExecCommand: (String, String, ByteArray?) -> Unit,
    onEndAccess: (String) -> Unit
) {
    val remoteDevices = remember(state.devices) { state.devices.filterNot { it.isThisDevice } }
    var commandText by remember { mutableStateOf("") }
    var passwordField by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(
            text = "Vzdálené spuštění SSH příkazu (apssh_device_exec · E2EE)",
            color = tokens.textPrimary,
            fontSize = 14.sp,
            fontWeight = FontWeight.Bold
        )

        if (remoteDevices.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = tokens.bgSurface,
                border = BorderStroke(1.dp, tokens.borderSubtle),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "V účtu zatím není žádný vzdálený počítač pro spuštění příkazu.",
                    color = tokens.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(14.dp)
                )
            }
        } else {
            // Vyber ciloveho pocitace
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                remoteDevices.forEach { dev ->
                    val selected = dev.deviceIdHex == state.selectedExecDeviceIdHex
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = if (selected) tokens.accent.copy(alpha = 0.18f) else tokens.bgSubtle,
                        border = BorderStroke(1.dp, if (selected) tokens.accent else tokens.borderSubtle),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 44.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onSelectDevice(dev.deviceIdHex) }
                    ) {
                        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(6.dp)) {
                            Text(
                                text = (if (dev.online) "● " else "○ ") + dev.name,
                                color = if (selected) tokens.accent else tokens.textPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1
                            )
                        }
                    }
                }
            }

            OutlinedTextField(
                value = commandText,
                onValueChange = { commandText = it },
                label = { Text("Příkaz pro shell cíle") },
                placeholder = { Text("uname -a && uptime") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = passwordField,
                onValueChange = { passwordField = it },
                label = { Text("Přístupové heslo cíle (pouze při 1. spojení, neukládá se)") },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password
                ),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            val targetId = state.selectedExecDeviceIdHex.ifBlank { remoteDevices.first().deviceIdHex }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    enabled = !state.isBusy,
                    onClick = { onEndAccess(targetId) },
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                ) {
                    Text("Ukončit oprávnění", fontSize = 12.sp)
                }
                Button(
                    enabled = !state.isBusy && commandText.isNotBlank(),
                    onClick = {
                        val pwBytes = if (passwordField.isNotEmpty()) {
                            val chars = passwordField.toCharArray()
                            passwordField = ""
                            encodeAndWipePasswordChars(chars)
                        } else {
                            null
                        }
                        onExecCommand(targetId, commandText, pwBytes)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = tokens.accent,
                        contentColor = tokens.onAccent
                    ),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                ) {
                    Text("Spustit příkaz", fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // Terminalovy vystup posledniho prikazu
        val outcome = state.lastExecOutcome
        if (outcome != null) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = tokens.bgTerminal,
                border = BorderStroke(
                    1.dp,
                    if (outcome.ok) tokens.borderStrong else tokens.danger
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    val headerText = if (outcome.ok) {
                        "exit_status=${outcome.exitStatus ?: "null"}" +
                            (if (outcome.usedPassword) " · heslo ověřeno" else " · relace z paměti cíle") +
                            (if (outcome.outputTruncated) " · [zkráceno]" else "")
                    } else {
                        "CHYBA: ${outcome.errorReason}"
                    }
                    Text(
                        text = headerText,
                        color = if (outcome.ok) tokens.statusOnline else tokens.danger,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                    if (outcome.hostKeyFingerprint.isNotBlank()) {
                        Text(
                            text = "Klíč hostitele (Zero-TOFU): ${outcome.hostKeyFingerprint}",
                            color = tokens.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp
                        )
                    }
                    if (outcome.stdoutText.isNotEmpty()) {
                        Text(
                            text = outcome.stdoutText,
                            color = tokens.textTerminal,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp
                        )
                    }
                    if (outcome.stderrText.isNotEmpty()) {
                        Text(
                            text = outcome.stderrText,
                            color = tokens.danger,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ApsshRoutesTab(
    state: ApsshUiState,
    tokens: ApsshThemeTokens
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = tokens.bgSurface,
                border = BorderStroke(1.dp, tokens.borderSubtle),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "Mapa cest · Telefon (${state.deviceName})",
                        color = tokens.textPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Primární relay: ${state.primaryRelay.ifBlank { "nenastaveno" }} · X25519 pin: ${state.primaryPinHex.take(16).ifBlank { "—" }}…",
                        color = tokens.textSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                    if (state.secondaryRelay.isNotBlank()) {
                        Text(
                            text = "Sekundární failover: ${state.secondaryRelay} · X25519 pin: ${state.secondaryPinHex.take(16)}…",
                            color = tokens.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp
                        )
                    }
                }
            }
        }

        if (state.routes.isEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = tokens.bgSurface,
                    border = BorderStroke(1.dp, tokens.borderSubtle),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Žádné vzdálené uzly v účtu pro zobrazení síťové trasy.",
                        color = tokens.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(14.dp)
                    )
                }
            }
        } else {
            items(state.routes, key = { it.deviceIdHex }) { route ->
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = tokens.bgSurface,
                    border = BorderStroke(1.dp, tokens.borderSubtle),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "${state.deviceName}  ⇄  ${route.deviceName}",
                            color = tokens.textPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = route.transportModeLabel,
                            color = if (route.online) tokens.statusOnline else tokens.textSecondary,
                            fontSize = 12.sp
                        )
                        Text(
                            text = "Uzel / koncový bod: ${route.endpointDetail} (pin: ${route.pinnedKeyShortHex}…)",
                            color = tokens.accent,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ApsshSettingsTab(
    state: ApsshUiState,
    tokens: ApsshThemeTokens,
    palette: ApsshPalette,
    onSelectPalette: (ApsshPalette) -> Unit,
    onConnectRelay: (String, String, String, String, String, String) -> Unit,
    onDisconnectRelay: () -> Unit,
    onStartRegistration: (String) -> Unit,
    onCompleteRegistration: (ByteArray) -> Unit,
    onCancelRegistration: () -> Unit,
    onStartPairing: (String) -> Unit,
    onConfirmPairingTotp: (ByteArray) -> Unit,
    onConfirmPairingCode: () -> Unit,
    onDiscardPairing: () -> Unit
) {
    var deviceName by remember(state.deviceName) { mutableStateOf(state.deviceName) }
    var primaryRelay by remember(state.primaryRelay) { mutableStateOf(state.primaryRelay) }
    var primaryPin by remember(state.primaryPinHex) { mutableStateOf(state.primaryPinHex) }
    var secondaryRelay by remember(state.secondaryRelay) { mutableStateOf(state.secondaryRelay) }
    var secondaryPin by remember(state.secondaryPinHex) { mutableStateOf(state.secondaryPinHex) }
    var relayValidationError by remember { mutableStateOf<String?>(null) }

    var emailInput by remember { mutableStateOf("") }
    var totpCodeInput by remember { mutableStateOf("") }
    var rMode by remember { mutableStateOf("R2") } // R1 | R2

    fun validateRelays(): String? {
        if (!isValidApsshHostPort(primaryRelay)) {
            return "Zadejte platný primární relay ve formátu host:port (např. relay.example.test:443)."
        }
        if (!isValidApsshNonZeroX25519PinHex(primaryPin)) {
            return "Primární X25519 service_key musí mít 64 hex znaků a nesmí být nulový."
        }
        if (secondaryRelay.isNotBlank() || secondaryPin.isNotBlank()) {
            if (!isValidApsshHostPort(secondaryRelay)) {
                return "Sekundární relay musí být ve formátu host:port."
            }
            if (!isValidApsshNonZeroX25519PinHex(secondaryPin)) {
                return "Sekundární X25519 service_key musí mít 64 hex znaků a nesmí být nulový."
            }
            if (secondaryRelay.trim().equals(primaryRelay.trim(), ignoreCase = true)) {
                return "Sekundární relay nesmí být shodný s primárním."
            }
            if (secondaryPin.trim().equals(primaryPin.trim(), ignoreCase = true)) {
                return "Sekundární relay musí mít nezávislý X25519 klíč odlišný od primárního."
            }
        }
        return null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Klidne palety Varianty 2
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = tokens.bgSurface,
            border = BorderStroke(1.dp, tokens.borderSubtle),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Klidné palety Varianty 2 (strop ≤ #EEEEEE)",
                    color = tokens.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ApsshPalette.entries.forEach { p ->
                        val selected = p == palette
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = if (selected) tokens.accent.copy(alpha = 0.16f) else tokens.bgSubtle,
                            border = BorderStroke(1.dp, if (selected) tokens.accent else tokens.borderSubtle),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 44.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { onSelectPalette(p) }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Text(
                                    text = p.name,
                                    color = if (selected) tokens.accent else tokens.textSecondary,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                }
            }
        }

        // 2. Relay & Zero-TOFU X25519 piny
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = tokens.bgSurface,
            border = BorderStroke(1.dp, tokens.borderSubtle),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Relay & Zero-TOFU X25519 piny (realm apssh)",
                    color = tokens.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
                if (state.selfDeviceIdHex.isNotBlank()) {
                    Text(
                        text = "HW klíče (${state.keyStoreName.ifBlank { "Android Keystore P-256" }}):\n${state.selfDeviceIdHex}",
                        color = tokens.accent,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp
                    )
                }
                OutlinedTextField(
                    value = deviceName,
                    onValueChange = { deviceName = it },
                    label = { Text("Název tohoto telefonu") },
                    placeholder = { Text("Android (apssh)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = primaryRelay,
                    onValueChange = {
                        primaryRelay = it
                        relayValidationError = null
                    },
                    label = { Text("Primární relay (host:port)") },
                    placeholder = { Text("relay.example.test:443") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = primaryPin,
                    onValueChange = {
                        primaryPin = it
                        relayValidationError = null
                    },
                    label = { Text("Primární X25519 service_key (64 hex)") },
                    placeholder = { Text("64 hex znaků (32 B nenulový klíč)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = secondaryRelay,
                    onValueChange = {
                        secondaryRelay = it
                        relayValidationError = null
                    },
                    label = { Text("Sekundární failover relay (volitelné)") },
                    placeholder = { Text("relay2.example.test:443") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = secondaryPin,
                    onValueChange = {
                        secondaryPin = it
                        relayValidationError = null
                    },
                    label = { Text("Sekundární nezávislý X25519 pin") },
                    placeholder = { Text("64 hex znaků (nezávislý od primárního)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (!relayValidationError.isNullOrBlank()) {
                    Text(relayValidationError!!, color = tokens.danger, fontSize = 12.sp)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (state.isConnected) {
                        OutlinedButton(
                            onClick = onDisconnectRelay,
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                        ) {
                            Text("Odpojit")
                        }
                    }
                    Button(
                        enabled = !state.isBusy,
                        onClick = {
                            val err = validateRelays()
                            if (err != null) {
                                relayValidationError = err
                            } else {
                                relayValidationError = null
                                onConnectRelay(
                                    deviceName,
                                    primaryRelay,
                                    primaryPin,
                                    secondaryRelay,
                                    secondaryPin,
                                    state.directMode
                                )
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = tokens.accent,
                            contentColor = tokens.onAccent
                        ),
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Text("Uložit piny & Připojit")
                    }
                }
            }
        }

        // 3. R1 Registrace uctu / R2 Pridani tohoto telefonu k uctu
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = tokens.bgSurface,
            border = BorderStroke(1.dp, tokens.borderSubtle),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Účet & Párování zařízení (R1 / R2)",
                    color = tokens.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
                if (state.safetyCodeDisplay.isNotBlank()) {
                    Text(
                        text = "Bezpečnostní kód účtu (256 bitů):\n${state.safetyCodeDisplay}",
                        color = tokens.statusOnline,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    OutlinedButton(
                        onClick = { rMode = "R1" },
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Text(if (rMode == "R1") "● R1 Nový účet" else "R1 Nový účet", fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = { rMode = "R2" },
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Text(if (rMode == "R2") "● R2 Přidat telefon" else "R2 Přidat telefon", fontSize = 12.sp)
                    }
                }

                OutlinedTextField(
                    value = emailInput,
                    onValueChange = { emailInput = it },
                    label = { Text("E-mail účtu (realm apssh)") },
                    placeholder = { Text("ops@example.test") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Button(
                    enabled = !state.isBusy && state.isConnected && emailInput.isNotBlank(),
                    onClick = {
                        if (rMode == "R1") onStartRegistration(emailInput) else onStartPairing(emailInput)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = tokens.accent,
                        contentColor = tokens.onAccent
                    ),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                ) {
                    Text(
                        if (!state.isConnected) {
                            "Nejprve připojte zařízení k relay výše"
                        } else if (rMode == "R1") {
                            "Zahájit R1 registraci účtu"
                        } else {
                            "Zahájit R2 přidání tohoto telefonu"
                        },
                        fontSize = 12.sp
                    )
                }

                OutlinedTextField(
                    value = totpCodeInput,
                    onValueChange = { totpCodeInput = it.filter(Char::isDigit).take(6) },
                    label = { Text("6místný TOTP kód ověřovače") },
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
                        onClick = {
                            totpCodeInput = ""
                            if (rMode == "R1") onCancelRegistration() else onDiscardPairing()
                        },
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Text("Zrušit krok", fontSize = 12.sp)
                    }
                    Button(
                        enabled = !state.isBusy && totpCodeInput.length == 6,
                        onClick = {
                            val bytes = encodeAndWipePasswordChars(totpCodeInput.toCharArray())
                            totpCodeInput = ""
                            if (rMode == "R1") {
                                onCompleteRegistration(bytes)
                            } else {
                                onConfirmPairingTotp(bytes)
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = tokens.accent,
                            contentColor = tokens.onAccent
                        ),
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Text("Potvrdit TOTP", fontSize = 12.sp)
                    }
                }

                if (state.pairingCodeDisplay.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = tokens.bgSubtle,
                        border = BorderStroke(1.dp, tokens.accent),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "Párovací kód R2 (64 hex — porovnejte se schvalujícím zařízením):",
                                color = tokens.textPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = state.pairingCodeDisplay,
                                color = tokens.accent,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                            Button(
                                enabled = !state.isBusy,
                                onClick = onConfirmPairingCode,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = tokens.accent,
                                    contentColor = tokens.onAccent
                                ),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                            ) {
                                Text("Párovací kód souhlasí · Potvrdit")
                            }
                        }
                    }
                }
            }
        }
    }
}
