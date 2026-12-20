package com.autumnpartials.apchat.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.changedToUpIgnoreConsumed
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.autumnpartials.apchat.bridge.BiometricTotpUnlocker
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Arrays
import kotlin.math.hypot

enum class TotpAuthMode {
    Pin,
    Pattern
}

/**
 * Zakoduje sekvenci bodu 3x3 gesta (`0..8`) primo do bajtoveho pole cistych ASCII cislic `'0'..'9'`
 * bez vytvareni docasneho `String` (prefix `'9'` + cislice `'0'..'8'` pro kazdy uzel, delka `7..10`).
 * 100 % kompatibilni s `TotpVault::isValidPin()` (`'0'..'9'`, 6..32 znaku).
 * Vyzaduje alespon 6 unikatnich bodu pro bezpecnou entropii.
 */
fun encodePatternCredential(nodes: List<Int>): ByteArray? {
    if (nodes.size !in 6..9) return null
    if (nodes.any { it !in 0..8 }) return null
    if (nodes.distinct().size != nodes.size) return null
    val out = ByteArray(1 + nodes.size)
    out[0] = '9'.code.toByte()
    for (i in nodes.indices) {
        out[i + 1] = ('0'.code + nodes[i]).toByte()
    }
    return out
}

/**
 * Vraci preskoceny mezibod na mrizce 3x3 pri prime care mezi `from` a `to`
 * (napr. `0 -> 2` vraci `1`, `0 -> 8` vraci `4`, `2 -> 6` vraci `4`), jinak `null`.
 */
fun intermediatePatternNode(from: Int, to: Int): Int? {
    if (from !in 0..8 || to !in 0..8 || from == to) return null
    val r1 = from / 3
    val c1 = from % 3
    val r2 = to / 3
    val c2 = to % 3
    if ((r1 + r2) % 2 != 0 || (c1 + c2) % 2 != 0) return null
    val mid = ((r1 + r2) / 2) * 3 + ((c1 + c2) / 2)
    return if (mid != from && mid != to) mid else null
}

/**
 * Izolovana obrazovka TOTP trezoru (bezi primo v procesu `:totp` uvnitr `TotpEnclaveActivity`):
 * - Trvaly FLAG_SECURE po celou dobu otevreni aktivity `:totp`
 * - H4: Reaktivni `autoLock.isUnlockedFlow.collectAsState()` + `ON_STOP` observer zajisti okamzite
 *   vymazani `entries`, `pendingBiometricSecret`, `pendingConfirmPattern` i rozpracovanych PINu
 * - H5: `PasswordVisualTransformation` + `autoCorrectEnabled = false` + `NumberPassword`/`Password`
 * - Zadna metoda nepredava `nowMs`/`nowSec` — cas cte primo C++ enklava ze `system_clock`
 * - Podporuje vsechny 3 metody odemceni/vytvoreni:
 *   1. Otisk prstu (`BiometricPrompt` + `CryptoObject` AES-256-GCM v AndroidKeyStore, auto-prompt)
 *   2. PIN (min. 6 cislic, 2x potvrzeni pri vytvoreni)
 *   3. Gesto (3x3 body, min. 6 bodu, 2x potvrzeni pri vytvoreni, doplnovani mezibodu)
 * - Sensitive clipboard (`EXTRA_IS_SENSITIVE = true`) pri kopirovani kodu
 * - Veskerou TOTP migraci (.aptotp, multi-QR, otpauth://) obsahuje vyhradne proces `:totp`
 */
@Composable
fun TotpVaultScreen(
    totpEnclave: TotpEnclavePort?,
    autoLock: TotpAutoLockController,
    reducedMotion: Boolean,
    onBackFromLocked: () -> Unit,
    onSecureScreenChanged: (Boolean) -> Unit,
    onToast: (String) -> Unit,
    onWipeDevice: () -> Unit = {},
    onTotpLockoutChanged: (Int) -> Unit = {}
) {
    val colors = LocalAPColors.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val fragmentActivity = context as? FragmentActivity
    val coroutineScope = rememberCoroutineScope()

    // H4: Reaktivni stav ze StateFlow — po ON_STOP se UI ihned vrati na zamcenou obrazovku.
    val isUnlocked by autoLock.isUnlockedFlow.collectAsState()
    var authMode by remember { mutableStateOf(TotpAuthMode.Pin) }
    var isCreateMode by remember { mutableStateOf(false) }
    var showConfirmResetVaultModal by remember { mutableStateOf(false) }
    var isKdfBusy by remember { mutableStateOf(false) }
    var lockoutRemainingSec by remember { mutableIntStateOf(0) }
    var pinInput by remember { mutableStateOf("") }
    var confirmPinInput by remember { mutableStateOf("") }
    var pendingConfirmPattern by remember { mutableStateOf<ByteArray?>(null) }
    var unlockError by remember { mutableStateOf<String?>(null) }
    var searchQuery by remember { mutableStateOf("") }
    var nowSec by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    var entries by remember { mutableStateOf<List<TotpEntryCode>>(emptyList()) }
    var showAddTotpModal by remember { mutableStateOf(false) }
    var showMigrationModal by remember { mutableStateOf(false) }
    var confirmDeleteEntry by remember { mutableStateOf<TotpEntryCode?>(null) }

    val canUseBiometry = remember(context) { BiometricTotpUnlocker.isBiometricAvailable(context) }
    var biometryEnrolled by remember(context) { mutableStateOf(BiometricTotpUnlocker.isEnrolled(context)) }
    var biometricAutoPrompted by remember { mutableStateOf(false) }
    var pendingBiometricSecret by remember { mutableStateOf<ByteArray?>(null) }

    // Zivy odpocet TOTP lockoutu (diagnostika stav 3)
    LaunchedEffect(lockoutRemainingSec) {
        if (lockoutRemainingSec > 0) {
            delay(1000L)
            lockoutRemainingSec = (lockoutRemainingSec - 1).coerceAtLeast(0)
        }
    }

    // Pri otevreni zamcene obrazovky nacte aktualni stav backoffu na Dispatchers.IO
    LaunchedEffect(isUnlocked, totpEnclave) {
        if (!isUnlocked && totpEnclave != null) {
            val status = withContext(Dispatchers.IO) { totpEnclave.backoffStatus() }
            val rem = status.remainingLockoutSec()
            lockoutRemainingSec = rem
            if (rem > 0) {
                onTotpLockoutChanged(rem)
            }
        }
    }

    BackHandler(
        enabled = !isUnlocked || showAddTotpModal || showMigrationModal ||
            confirmDeleteEntry != null || showConfirmResetVaultModal
    ) {
        when {
            showConfirmResetVaultModal -> showConfirmResetVaultModal = false
            confirmDeleteEntry != null -> confirmDeleteEntry = null
            showAddTotpModal -> showAddTotpModal = false
            showMigrationModal -> showMigrationModal = false
            !isUnlocked -> onBackFromLocked()
        }
    }

    fun wipePendingBiometricSecret() {
        pendingBiometricSecret?.fill(0)
        pendingBiometricSecret = null
    }

    fun wipePendingConfirmPattern() {
        pendingConfirmPattern?.fill(0)
        pendingConfirmPattern = null
    }

    fun wipeTransientSecrets() {
        wipePendingBiometricSecret()
        wipePendingConfirmPattern()
        pinInput = ""
        confirmPinInput = ""
    }

    fun triggerBiometricUnlock() {
        val activity = fragmentActivity ?: return
        unlockError = null
        BiometricTotpUnlocker.unlockWithBiometry(
            activity = activity,
            onPinDecrypted = { decryptedSecret ->
                val secretCopy = decryptedSecret.copyOf()
                isKdfBusy = true
                coroutineScope.launch {
                    val nowMs = System.currentTimeMillis()
                    val (ok, errMsg, backoffRem) = withContext(Dispatchers.IO) {
                        try {
                            if (totpEnclave != null) {
                                val unlocked = totpEnclave.unlockPin(secretCopy) == 0
                                val rem = if (!unlocked) totpEnclave.backoffStatus().remainingLockoutSec() else 0
                                Triple(unlocked, if (!unlocked) totpEnclave.lastError() else "", rem)
                            } else {
                                Triple(true, "", 0)
                            }
                        } finally {
                            Arrays.fill(secretCopy, 0.toByte())
                        }
                    }
                    isKdfBusy = false
                    if (ok) {
                        unlockError = null
                        lockoutRemainingSec = 0
                        autoLock.onUnlocked(nowMs)
                    } else {
                        lockoutRemainingSec = backoffRem
                        if (backoffRem > 0) onTotpLockoutChanged(backoffRem)
                        unlockError = errMsg.ifBlank {
                            "Biometrické odemčení trezoru selhalo. Zadejte prosím PIN nebo gesto."
                        }
                    }
                }
            },
            onError = { err ->
                biometryEnrolled = BiometricTotpUnlocker.isEnrolled(context)
                unlockError = err
            },
            onCancelled = {
                // Tichy prechod na PIN/gesto bez cervene chyby
                unlockError = null
            }
        )
    }

    // Aktivuje FLAG_SECURE po celou dobu otevreni TOTP zalozky a pri odchodu okamzite zamkne enklavu.
    DisposableEffect(Unit) {
        onSecureScreenChanged(true)
        onDispose {
            wipeTransientSecrets()
            autoLock.onLeaveTotpTab()
            entries = emptyList()
            onSecureScreenChanged(false)
        }
    }

    // Okamzite nulovani docasnych tajemstvi v RAM pri prechodu aplikace na pozadi (ON_STOP).
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                wipeTransientSecrets()
                entries = emptyList()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    // 1s smycka pro plynulou casovou listu a 90s idle auto-lock; pri !isUnlocked ihned cisti RAM.
    LaunchedEffect(isUnlocked) {
        if (!isUnlocked) {
            wipeTransientSecrets()
            entries = emptyList()
            showAddTotpModal = false
            showMigrationModal = false
            confirmDeleteEntry = null
            biometryEnrolled = BiometricTotpUnlocker.isEnrolled(context)
            return@LaunchedEffect
        }
        biometricAutoPrompted = false
        while (isUnlocked) {
            val nowMs = System.currentTimeMillis()
            if (autoLock.checkIdleTimeout(nowMs)) {
                wipeTransientSecrets()
                entries = emptyList()
                onToast("TOTP trezor automaticky zamknut (90 s nečinnosti)")
                break
            }
            nowSec = nowMs / 1000L
            entries = if (totpEnclave != null) {
                withContext(Dispatchers.IO) { totpEnclave.listCodes() }
            } else {
                demoCodesForPreview(nowSec)
            }
            delay(1000L)
        }
    }

    // Automaticke vyvolani biometrie pri otevreni zamceneho trezoru s aktivni biometrii.
    LaunchedEffect(isUnlocked, isCreateMode, biometryEnrolled) {
        if (!isUnlocked && !isCreateMode && canUseBiometry && biometryEnrolled &&
            fragmentActivity != null && !biometricAutoPrompted
        ) {
            biometricAutoPrompted = true
            triggerBiometricUnlock()
        }
    }

    fun submitSecretCredential(secretBytes: ByteArray, createNew: Boolean) {
        val nowMs = System.currentTimeMillis()
        val secretForBiometry = if (canUseBiometry && (!biometryEnrolled || createNew) && fragmentActivity != null) {
            secretBytes.copyOf()
        } else {
            null
        }
        val secretWorkCopy = secretBytes.copyOf()
        Arrays.fill(secretBytes, 0.toByte())

        // 600k PBKDF2 unlockPin/createPin bezi vyhradne na Dispatchers.IO (bez ANR)
        isKdfBusy = true
        unlockError = null
        coroutineScope.launch {
            val (ok, errMsg, backoffRem) = withContext(Dispatchers.IO) {
                try {
                    if (totpEnclave != null) {
                        val success = if (createNew) {
                            val createRc = totpEnclave.createPin(secretWorkCopy.copyOf())
                            createRc == 0 && totpEnclave.unlockPin(secretWorkCopy) == 0
                        } else {
                            totpEnclave.unlockPin(secretWorkCopy) == 0
                        }
                        val rem = if (!success) totpEnclave.backoffStatus().remainingLockoutSec() else 0
                        Triple(success, if (!success) totpEnclave.lastError() else "", rem)
                    } else {
                        Triple(true, "", 0)
                    }
                } finally {
                    Arrays.fill(secretWorkCopy, 0.toByte())
                }
            }
            isKdfBusy = false

            if (ok) {
                unlockError = null
                lockoutRemainingSec = 0
                isCreateMode = false
                wipePendingConfirmPattern()
                if (createNew) {
                    BiometricTotpUnlocker.clearEnrollment(context)
                    biometryEnrolled = false
                }
                if (secretForBiometry != null) {
                    wipePendingBiometricSecret()
                    pendingBiometricSecret = secretForBiometry
                }
                autoLock.onUnlocked(nowMs)
                if (createNew) {
                    onToast("Zabezpečení TOTP trezoru bylo nastaveno")
                }
            } else {
                secretForBiometry?.fill(0)
                lockoutRemainingSec = backoffRem
                if (backoffRem > 0) {
                    onTotpLockoutChanged(backoffRem)
                }
                unlockError = errMsg.ifBlank {
                    if (createNew) "Nepodařilo se nastavit zabezpečení trezoru" else "Neplatný PIN nebo gesto"
                }
            }
        }
    }

    if (!isUnlocked) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                APNavPillButton(label = "Zpět", onClick = onBackFromLocked)
                APActionPillButton(
                    label = if (isCreateMode) "Přepnout na odemčení" else "Vytvořit nový PIN/Gesto",
                    onClick = {
                        isCreateMode = !isCreateMode
                        unlockError = null
                        pinInput = ""
                        confirmPinInput = ""
                        wipePendingConfirmPattern()
                    }
                )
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
                        text = if (isCreateMode) {
                            "Nastavení zabezpečení TOTP (:totp)"
                        } else {
                            "Izolovaná TOTP enkláva (:totp)"
                        },
                        color = colors.textPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = if (isCreateMode) {
                            "Zvolte číselný PIN (min. 6 číslic) nebo gesto (min. 6 bodů na mřížce 3×3) a potvrďte jej druhým zadáním."
                        } else {
                            "Trezor běží ve vlastním OS procesu :totp bez přístupu k síti či chatovému úložišti. Odemkněte PINem, gestem nebo otiskem prstu."
                        },
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )

                    if (isKdfBusy) {
                        LinearProgressIndicator(
                            color = colors.accent,
                            trackColor = colors.bgSubtle,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text(
                            text = "Odvozování klíče v :totp enklávě (PBKDF2 600k iterací)…",
                            color = colors.textSecondary,
                            fontSize = 11.sp
                        )
                    }

                    if (lockoutRemainingSec > 0) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = colors.statusSleepBg,
                            border = BorderStroke(1.dp, colors.statusSleepBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "⏳ Trezor dočasně uzamčen — další pokus za $lockoutRemainingSec s",
                                color = colors.statusSleep,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                            )
                        }
                    }

                    // Prepinac PIN | Gesto (3x3)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val pinSelected = authMode == TotpAuthMode.Pin
                        val patternSelected = authMode == TotpAuthMode.Pattern
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (pinSelected) colors.accentSoft else colors.bgSubtle,
                            border = BorderStroke(
                                1.dp,
                                if (pinSelected) colors.accentBorder else colors.borderSubtle
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 44.dp)
                                .clickable {
                                    authMode = TotpAuthMode.Pin
                                    unlockError = null
                                    wipePendingConfirmPattern()
                                }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Text(
                                    text = "PIN",
                                    color = if (pinSelected) colors.accent else colors.textSecondary,
                                    fontSize = 13.sp,
                                    fontWeight = if (pinSelected) FontWeight.Bold else FontWeight.Medium
                                )
                            }
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (patternSelected) colors.accentSoft else colors.bgSubtle,
                            border = BorderStroke(
                                1.dp,
                                if (patternSelected) colors.accentBorder else colors.borderSubtle
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 44.dp)
                                .clickable {
                                    authMode = TotpAuthMode.Pattern
                                    unlockError = null
                                    pinInput = ""
                                    confirmPinInput = ""
                                }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Text(
                                    text = "Gesto (3×3)",
                                    color = if (patternSelected) colors.accent else colors.textSecondary,
                                    fontSize = 13.sp,
                                    fontWeight = if (patternSelected) FontWeight.Bold else FontWeight.Medium
                                )
                            }
                        }
                    }

                    if (authMode == TotpAuthMode.Pin) {
                        OutlinedTextField(
                            value = pinInput,
                            onValueChange = { pinInput = it.filter(Char::isDigit).take(16) },
                            label = {
                                Text(
                                    if (isCreateMode) "Nový PIN trezoru (min. 6 číslic)"
                                    else "PIN trezoru (min. 6 číslic)"
                                )
                            },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(
                                autoCorrectEnabled = false,
                                keyboardType = KeyboardType.NumberPassword
                            ),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        if (isCreateMode) {
                            OutlinedTextField(
                                value = confirmPinInput,
                                onValueChange = { confirmPinInput = it.filter(Char::isDigit).take(16) },
                                label = { Text("Potvrďte nový PIN trezoru") },
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(
                                    autoCorrectEnabled = false,
                                    keyboardType = KeyboardType.NumberPassword
                                ),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                        if (!unlockError.isNullOrBlank()) {
                            Text(unlockError!!, color = colors.statusDanger, fontSize = 12.sp)
                        }
                        Button(
                            enabled = !isKdfBusy && lockoutRemainingSec == 0,
                            onClick = {
                                if (pinInput.length < 6) {
                                    unlockError = "PIN musí mít alespoň 6 číslic."
                                    return@Button
                                }
                                if (isCreateMode && pinInput != confirmPinInput) {
                                    unlockError = "Zadané PINy se neshodují."
                                    confirmPinInput = ""
                                    return@Button
                                }
                                val pinBytes = pinInput.toByteArray(Charsets.UTF_8)
                                pinInput = ""
                                confirmPinInput = ""
                                submitSecretCredential(pinBytes, createNew = isCreateMode)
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
                            Text(
                                text = if (isCreateMode) "Vytvořit PIN a odemknout" else "Odemknout trezor",
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    } else {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = when {
                                    isCreateMode && pendingConfirmPattern != null ->
                                        "Nakreslete nové gesto ještě jednou pro potvrzení"
                                    isCreateMode ->
                                        "Nakreslete nové gesto spojující alespoň 6 bodů"
                                    else ->
                                        "Nakreslete gesto spojující alespoň 6 bodů"
                                },
                                color = colors.textSecondary,
                                fontSize = 12.sp
                            )
                            PatternLockGrid(
                                onPatternComplete = { nodes ->
                                    val encoded = encodePatternCredential(nodes)
                                    if (encoded == null) {
                                        unlockError = "Gesto musí spojit alespoň 6 různých bodů."
                                        return@PatternLockGrid
                                    }
                                    if (!isCreateMode) {
                                        submitSecretCredential(encoded, createNew = false)
                                    } else {
                                        val first = pendingConfirmPattern
                                        if (first == null) {
                                            pendingConfirmPattern = encoded
                                            unlockError = null
                                        } else {
                                            val matched = try {
                                                first.contentEquals(encoded)
                                            } finally {
                                                wipePendingConfirmPattern()
                                            }
                                            if (matched) {
                                                submitSecretCredential(encoded, createNew = true)
                                            } else {
                                                encoded.fill(0)
                                                unlockError = "Gesta se neshodují. Nakreslete nové gesto znovu."
                                            }
                                        }
                                    }
                                }
                            )
                            if (isCreateMode && pendingConfirmPattern != null) {
                                OutlinedButton(
                                    onClick = {
                                        wipePendingConfirmPattern()
                                        unlockError = null
                                    },
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.heightIn(min = 44.dp)
                                ) {
                                    Text("Začít gesto znovu", fontSize = 12.sp)
                                }
                            }
                            if (!unlockError.isNullOrBlank()) {
                                Text(unlockError!!, color = colors.statusDanger, fontSize = 12.sp)
                            }
                        }
                    }

                    // Hardwarove odemceni otiskem prstu (Class 3 BIOMETRIC_STRONG)
                    if (!isCreateMode && canUseBiometry && biometryEnrolled && fragmentActivity != null) {
                        OutlinedButton(
                            onClick = { triggerBiometricUnlock() },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, colors.accentBorder),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 44.dp)
                        ) {
                            Text(
                                text = "Odemknout otiskem",
                                color = colors.accent,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    if (isCreateMode && totpEnclave != null) {
                        Row(modifier = Modifier.fillMaxWidth()) {
                            OutlinedButton(
                                enabled = !isKdfBusy,
                                onClick = { showConfirmResetVaultModal = true },
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, colors.statusDangerBorder),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = colors.statusDangerBg,
                                    contentColor = colors.statusDanger
                                ),
                                modifier = Modifier.heightIn(min = 44.dp)
                            ) {
                                Text(
                                    text = "Resetovat TOTP trezor",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                }
            }
        }

        if (showConfirmResetVaultModal) {
            APInFrameModal(
                title = "Opravdu resetovat TOTP trezor?",
                onDismiss = { showConfirmResetVaultModal = false },
                confirmLabel = "Smazat trezor",
                isDestructive = true,
                onConfirm = {
                    showConfirmResetVaultModal = false
                    isKdfBusy = true
                    coroutineScope.launch {
                        val rc = withContext(Dispatchers.IO) {
                            totpEnclave?.resetVault() ?: 0
                        }
                        isKdfBusy = false
                        biometryEnrolled = false
                        lockoutRemainingSec = 0
                        if (rc == 0) {
                            unlockError = null
                            onToast("TOTP trezor byl bezpečně resetován. Nastavte nový PIN nebo gesto.")
                        } else {
                            unlockError = totpEnclave?.lastError()?.ifBlank { "Reset trezoru selhal." }
                        }
                    }
                }
            ) {
                Text(
                    text = "Soubor šifrovaného TOTP trezoru v procesu :totp i jeho KeyPort klíč budou bezpečně přepsány a smazány. Všechny neexportované TOTP klíče budou ztraceny.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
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
                                wipeTransientSecrets()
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

    // Nabidka aktivace hardwarove biometrie po uspesnem odemceni PINem/gestem
    val secretToEnroll = pendingBiometricSecret
    if (secretToEnroll != null && canUseBiometry && !biometryEnrolled && fragmentActivity != null) {
        APInFrameModal(
            title = "Aktivovat odemykání otiskem prstu?",
            onDismiss = { wipePendingBiometricSecret() },
            confirmLabel = "Povolit otisk",
            onConfirm = {
                autoLock.recordUserActivity(System.currentTimeMillis())
                val bytes = secretToEnroll.copyOf()
                wipePendingBiometricSecret()
                BiometricTotpUnlocker.enrollPinForBiometry(
                    activity = fragmentActivity,
                    pinBytes = bytes,
                    onSuccess = {
                        biometryEnrolled = true
                        onToast("Odemčení otiskem aktivováno (AndroidKeyStore)")
                    },
                    onError = { err ->
                        onToast("Biometrie neaktivována: $err")
                    }
                )
            }
        ) {
            Text(
                text = "Váš PIN/gesto bude zašifrováno hardwarovým klíčem AES-256-GCM (BIOMETRIC_STRONG) v AndroidKeyStore. Přidání nového otisku v systému klíč automaticky zneplatní.",
                color = colors.textSecondary,
                fontSize = 12.sp
            )
        }
    }

    if (showAddTotpModal) {
        var uriInput by remember { mutableStateOf("") }
        var scanMode by remember { mutableStateOf(false) }

        fun submitOtpAuthBytes(bytes: ByteArray) {
            autoLock.recordUserActivity(System.currentTimeMillis())
            if (totpEnclave == null) {
                bytes.fill(0)
                onToast("TOTP záznam přidán do :totp enklávy")
                showAddTotpModal = false
                return
            }
            coroutineScope.launch {
                val (added, err) = withContext(Dispatchers.IO) {
                    val res = try {
                        totpEnclave.addUri(bytes)
                    } finally {
                        bytes.fill(0)
                    }
                    res to if (res == null) totpEnclave.lastError() else ""
                }
                if (added != null) {
                    entries = withContext(Dispatchers.IO) { totpEnclave.listCodes() }
                    onToast("TOTP záznam přidán do :totp enklávy")
                    showAddTotpModal = false
                } else {
                    onToast("Chyba: $err")
                }
            }
        }

        APInFrameModal(
            title = "Přidat TOTP klíč (:totp)",
            onDismiss = {
                uriInput = ""
                showAddTotpModal = false
            },
            confirmLabel = if (scanMode) null else "Uložit",
            onConfirm = if (scanMode) null else ({
                val bytes = uriInput.trim().toByteArray(Charsets.UTF_8)
                uriInput = ""
                submitOtpAuthBytes(bytes)
            })
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                APActionPillButton(
                    label = if (!scanMode) "● Zadat URI" else "Zadat URI",
                    onClick = { scanMode = false },
                    modifier = Modifier.weight(1f)
                )
                APActionPillButton(
                    label = if (scanMode) "● Skenovat QR" else "Skenovat QR",
                    onClick = { scanMode = true },
                    modifier = Modifier.weight(1f)
                )
            }
            if (scanMode) {
                APCameraQrScanner(
                    onQrScanned = { scanned ->
                        val bytes = scanned.trim().toByteArray(Charsets.UTF_8)
                        submitOtpAuthBytes(bytes)
                    },
                    onManualFallback = { scanMode = false },
                    manualFallbackLabel = "Zadat otpauth:// URI ručně"
                )
            } else {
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
    }

    if (showMigrationModal) {
        MigrationWizardModal(
            totpEnclave = totpEnclave,
            firstTotpEntry = entries.firstOrNull(),
            onDismiss = { showMigrationModal = false },
            onWipePhoneA = onWipeDevice,
            onToast = onToast
        )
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

/**
 * Kompaktni mrizka 3x3 (body 0..8) pro kresleni gesta prstem.
 * - Pouziva `rememberUpdatedState` proti stale closure v `pointerInput(Unit)`.
 * - Pouziva `awaitEachGesture` + `awaitFirstDown(requireUnconsumed = false)` s explicitnim `consume()`,
 *   aby nedochazelo ke ztrate 1. bodu ani konfliktu s nadrazenym `verticalScroll`.
 * - Automaticky doplnuje preskoceny mezibod (`intermediatePatternNode`).
 */
@Composable
fun PatternLockGrid(
    onPatternComplete: (List<Int>) -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalAPColors.current
    val currentOnPatternComplete by rememberUpdatedState(onPatternComplete)
    val visited = remember { mutableStateListOf<Int>() }
    var currentPointer by remember { mutableStateOf<Offset?>(null) }

    fun nodeCenter(index: Int, width: Float, height: Float): Offset {
        val row = index / 3
        val col = index % 3
        val cellW = width / 3f
        val cellH = height / 3f
        return Offset(cellW * (col + 0.5f), cellH * (row + 0.5f))
    }

    fun hitNode(pos: Offset, width: Float, height: Float): Int? {
        val hitRadius = minOf(width, height) / 3f * 0.36f
        for (i in 0..8) {
            val c = nodeCenter(i, width, height)
            if (hypot((pos.x - c.x).toDouble(), (pos.y - c.y).toDouble()) <= hitRadius) {
                return i
            }
        }
        return null
    }

    Canvas(
        modifier = modifier
            .size(220.dp)
            .pointerInput(Unit) {
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    down.consume()
                    visited.clear()
                    currentPointer = down.position
                    hitNode(down.position, size.width.toFloat(), size.height.toFloat())?.let {
                        visited.add(it)
                    }

                    var finishedNormally = false
                    while (true) {
                        val event = awaitPointerEvent()
                        val change = event.changes.firstOrNull { it.id == down.id } ?: break
                        if (change.changedToUpIgnoreConsumed()) {
                            change.consume()
                            finishedNormally = true
                            break
                        }
                        if (!change.pressed) {
                            break
                        }
                        change.consume()
                        val pos = change.position
                        currentPointer = pos
                        val hit = hitNode(pos, size.width.toFloat(), size.height.toFloat())
                        if (hit != null && hit !in visited) {
                            visited.lastOrNull()?.let { prev ->
                                intermediatePatternNode(prev, hit)?.let { mid ->
                                    if (mid !in visited) {
                                        visited.add(mid)
                                    }
                                }
                            }
                            visited.add(hit)
                        }
                    }

                    currentPointer = null
                    val result = visited.toList()
                    visited.clear()
                    if (finishedNormally && result.isNotEmpty()) {
                        currentOnPatternComplete(result)
                    }
                }
            }
    ) {
        val w = size.width
        val h = size.height
        val lineStroke = 5.dp.toPx()

        // Spojovaci cara mezi navstivenymi body
        for (i in 0 until visited.size - 1) {
            val start = nodeCenter(visited[i], w, h)
            val end = nodeCenter(visited[i + 1], w, h)
            drawLine(
                color = colors.accent,
                start = start,
                end = end,
                strokeWidth = lineStroke,
                cap = StrokeCap.Round
            )
        }

        // Ziva cara k aktualni pozici prstu
        val ptr = currentPointer
        if (ptr != null && visited.isNotEmpty()) {
            val last = nodeCenter(visited.last(), w, h)
            drawLine(
                color = colors.accent.copy(alpha = 0.65f),
                start = last,
                end = ptr,
                strokeWidth = lineStroke,
                cap = StrokeCap.Round
            )
        }

        // 3x3 body
        val outerRadius = 18.dp.toPx()
        val innerRadius = 6.dp.toPx()
        for (i in 0..8) {
            val center = nodeCenter(i, w, h)
            val isSelected = i in visited
            drawCircle(
                color = if (isSelected) colors.accentSoft else colors.bgSubtle,
                radius = outerRadius,
                center = center
            )
            drawCircle(
                color = if (isSelected) colors.accent else colors.borderStrong,
                radius = outerRadius,
                center = center,
                style = Stroke(width = 2.dp.toPx())
            )
            drawCircle(
                color = if (isSelected) colors.accent else colors.textSecondary,
                radius = if (isSelected) innerRadius * 1.25f else innerRadius,
                center = center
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
            account = "alice@example.test",
            code = "482913",
            remainingSec = rem
        ),
        TotpEntryCode(
            id = "fedcba9876543210fedcba9876543210",
            issuer = "APSSH Bastion · Relay Cluster",
            account = "ops-admin@example.test",
            code = "905174",
            remainingSec = rem
        )
    )
}
