package com.autumnpartials.apchat.totp.enclave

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
import androidx.compose.ui.res.stringResource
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
import com.autumnpartials.apchat.totp.contract.SensitiveClipboard
import com.autumnpartials.apchat.totp.contract.TotpAutoLockController
import com.autumnpartials.apchat.totp.contract.TotpEntryCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Arrays
import kotlin.math.hypot

internal enum class TotpAuthMode {
    Pin,
    Pattern
}

/**
 * Encodes a 3x3 pattern (`0..8`, 6..9 distinct nodes) directly into ASCII digit bytes `'0'..'9'`
 * (`'9'` prefix + node digits) without intermediate `String`.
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
 * Production isolated TOTP Vault UI inside `:totp-enclave` (`android:process=":totp"`):
 * - C-02: Zero demo/mock fallback! If `!totpEnclave.isVaultReady`, fails closed with sanitized error screen.
 * - M-38: Live CameraX QR scanning for BOTH single `otpauth://totp/...` AND continuous `1/N..N/N` Multi-QR.
 * - M-32: Copies codes via `SensitiveClipboard` (`EXTRA_IS_SENSITIVE = true` + 30s auto-clear).
 */
@Composable
internal fun TotpVaultScreen(
    totpEnclave: TotpEnclavePort,
    autoLock: TotpAutoLockController,
    reducedMotion: Boolean,
    wizardSetupMode: Boolean = false,
    autofillMode: Boolean = false,
    gatewayHostHint: String = "",
    accountIdHint: String = "",
    onBackFromLocked: () -> Unit,
    onWizardSetupCompleted: () -> Unit = {},
    onAutofillReady: () -> Unit = {},
    onRetryInit: () -> Unit = {},
    onToast: (String) -> Unit,
    onWipeDevice: () -> Unit = {}
) {
    val colors = LocalEnclaveColors.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val fragmentActivity = context as? FragmentActivity
    val coroutineScope = rememberCoroutineScope()

    // C-02: Fail closed if native TOTP library or Android Keystore KEK failed!
    if (!totpEnclave.isVaultReady) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(20.dp),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.statusDangerBg,
                border = BorderStroke(1.5.dp, colors.statusDanger),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = stringResource(R.string.totp_fatal_title),
                        color = colors.statusDanger,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = totpEnclave.lastError().ifBlank {
                            "Hardware Keystore or libapchat_totp_jni initialization failed (fail-closed)."
                        },
                        color = colors.textPrimary,
                        fontSize = 12.sp
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = onBackFromLocked,
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                        ) { Text(stringResource(R.string.totp_back)) }
                        Button(
                            onClick = onRetryInit,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.accent,
                                contentColor = colors.onAccent
                            ),
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                        ) { Text(stringResource(R.string.totp_retry_btn)) }
                    }
                }
            }
        }
        return
    }

    val isUnlocked by autoLock.isUnlockedFlow.collectAsState()
    var authMode by remember { mutableStateOf(TotpAuthMode.Pin) }
    var isCreateMode by remember { mutableStateOf(!totpEnclave.vaultExists()) }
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
    var initialMigrationFrame by remember { mutableStateOf<String?>(null) }
    var confirmDeleteEntry by remember { mutableStateOf<TotpEntryCode?>(null) }

    val canUseBiometry = remember(context) { BiometricTotpUnlocker.isBiometricAvailable(context) }
    var biometryEnrolled by remember(context) { mutableStateOf(BiometricTotpUnlocker.isEnrolled(context)) }
    var biometricAutoPrompted by remember { mutableStateOf(false) }
    var pendingBiometricSecret by remember { mutableStateOf<ByteArray?>(null) }

    LaunchedEffect(lockoutRemainingSec) {
        if (lockoutRemainingSec > 0) {
            delay(1000L)
            lockoutRemainingSec = (lockoutRemainingSec - 1).coerceAtLeast(0)
        }
    }

    LaunchedEffect(isUnlocked) {
        if (!isUnlocked) {
            val status = withContext(Dispatchers.IO) { totpEnclave.backoffStatus() }
            lockoutRemainingSec = status.remainingLockoutSec()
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
            showMigrationModal -> {
                showMigrationModal = false
                initialMigrationFrame = null
            }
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

    fun refreshEntriesAsync() {
        coroutineScope.launch {
            entries = withContext(Dispatchers.IO) { totpEnclave.listCodes() }
        }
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
                            val unlocked = totpEnclave.unlockPin(secretCopy) == 0
                            val rem = if (!unlocked) totpEnclave.backoffStatus().remainingLockoutSec() else 0
                            Triple(unlocked, if (!unlocked) totpEnclave.lastError() else "", rem)
                        } finally {
                            Arrays.fill(secretCopy, 0.toByte())
                        }
                    }
                    isKdfBusy = false
                    if (ok) {
                        unlockError = null
                        lockoutRemainingSec = 0
                        autoLock.onUnlocked(nowMs)
                        if (autofillMode) {
                            onAutofillReady()
                        }
                    } else {
                        lockoutRemainingSec = backoffRem
                        unlockError = errMsg.ifBlank { "Biometric unlock failed." }
                    }
                }
            },
            onError = { err ->
                biometryEnrolled = BiometricTotpUnlocker.isEnrolled(context)
                unlockError = err
            },
            onCancelled = { unlockError = null }
        )
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && !TotpEnclaveService.hasActiveAutofillLease()) {
                wipeTransientSecrets()
                entries = emptyList()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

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
                onToast("TOTP vault auto-locked (90 s idle)")
                break
            }
            nowSec = nowMs / 1000L
            entries = withContext(Dispatchers.IO) { totpEnclave.listCodes() }
            delay(1000L)
        }
    }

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
        val secretForBiometry = if (canUseBiometry && (!biometryEnrolled || createNew) && fragmentActivity != null && !autofillMode) {
            secretBytes.copyOf()
        } else {
            null
        }
        val secretWorkCopy = secretBytes.copyOf()
        Arrays.fill(secretBytes, 0.toByte())

        isKdfBusy = true
        unlockError = null
        coroutineScope.launch {
            val (ok, errMsg, backoffRem) = withContext(Dispatchers.IO) {
                try {
                    val success = if (createNew) {
                        val createRc = totpEnclave.createPin(secretWorkCopy.copyOf())
                        createRc == 0 && totpEnclave.unlockPin(secretWorkCopy) == 0
                    } else {
                        totpEnclave.unlockPin(secretWorkCopy) == 0
                    }
                    val rem = if (!success) totpEnclave.backoffStatus().remainingLockoutSec() else 0
                    Triple(success, if (!success) totpEnclave.lastError() else "", rem)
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
                if (autofillMode) {
                    val loaded = withContext(Dispatchers.IO) { totpEnclave.listCodes() }
                    if (loaded.isNotEmpty()) {
                        onAutofillReady()
                    }
                }
            } else {
                secretForBiometry?.fill(0)
                lockoutRemainingSec = backoffRem
                unlockError = errMsg.ifBlank { "Invalid PIN or pattern" }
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
                EnclaveNavPill(label = stringResource(R.string.totp_back), onClick = onBackFromLocked)
                EnclaveActionPill(
                    label = if (isCreateMode) {
                        stringResource(R.string.totp_switch_to_unlock)
                    } else {
                        stringResource(R.string.totp_create_new_pin_pattern)
                    },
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
                            stringResource(R.string.totp_setup_title)
                        } else {
                            stringResource(R.string.totp_locked_title)
                        },
                        color = colors.textPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = if (isCreateMode) {
                            stringResource(R.string.totp_setup_desc)
                        } else {
                            stringResource(R.string.totp_locked_desc)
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
                            text = stringResource(R.string.totp_kdf_deriving),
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
                                text = stringResource(R.string.totp_lockout_banner, lockoutRemainingSec),
                                color = colors.statusSleep,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val pinSelected = authMode == TotpAuthMode.Pin
                        val patternSelected = authMode == TotpAuthMode.Pattern
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (pinSelected) colors.accentSoft else colors.bgSubtle,
                            border = BorderStroke(1.dp, if (pinSelected) colors.accentBorder else colors.borderSubtle),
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
                                    text = stringResource(R.string.totp_mode_pin),
                                    color = if (pinSelected) colors.accent else colors.textSecondary,
                                    fontSize = 13.sp,
                                    fontWeight = if (pinSelected) FontWeight.Bold else FontWeight.Medium
                                )
                            }
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (patternSelected) colors.accentSoft else colors.bgSubtle,
                            border = BorderStroke(1.dp, if (patternSelected) colors.accentBorder else colors.borderSubtle),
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
                                    text = stringResource(R.string.totp_mode_pattern),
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
                                    if (isCreateMode) stringResource(R.string.totp_new_pin_label)
                                    else stringResource(R.string.totp_pin_label)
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
                                label = { Text(stringResource(R.string.totp_confirm_pin_label)) },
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
                                    unlockError = "PIN must contain at least 6 digits."
                                    return@Button
                                }
                                if (isCreateMode && pinInput != confirmPinInput) {
                                    unlockError = "PINs do not match."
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
                                text = if (isCreateMode) {
                                    stringResource(R.string.totp_create_unlock_btn)
                                } else {
                                    stringResource(R.string.totp_unlock_btn)
                                },
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    } else {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            PatternLockGrid(
                                onPatternComplete = { nodes ->
                                    val encoded = encodePatternCredential(nodes)
                                    if (encoded == null) {
                                        unlockError = "Connect at least 6 distinct dots."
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
                                                unlockError = "Patterns did not match. Draw again."
                                            }
                                        }
                                    }
                                }
                            )
                            if (!unlockError.isNullOrBlank()) {
                                Text(unlockError!!, color = colors.statusDanger, fontSize = 12.sp)
                            }
                        }
                    }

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
                                text = stringResource(R.string.totp_unlock_biometry_btn),
                                color = colors.accent,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    if (isCreateMode && totpEnclave.vaultExists()) {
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
                                    text = stringResource(R.string.totp_reset_vault_btn),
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
            EnclaveModal(
                title = stringResource(R.string.totp_reset_modal_title),
                onDismiss = { showConfirmResetVaultModal = false },
                confirmLabel = stringResource(R.string.totp_reset_modal_confirm),
                dismissLabel = stringResource(R.string.totp_cancel_btn),
                isDestructive = true,
                onConfirm = {
                    showConfirmResetVaultModal = false
                    isKdfBusy = true
                    coroutineScope.launch {
                        val rc = withContext(Dispatchers.IO) { totpEnclave.resetVault() }
                        isKdfBusy = false
                        biometryEnrolled = false
                        lockoutRemainingSec = 0
                        if (rc == 0) {
                            unlockError = null
                            onToast("TOTP vault reset ✓")
                        } else {
                            unlockError = totpEnclave.lastError()
                        }
                    }
                }
            ) {
                Text(
                    text = stringResource(R.string.totp_reset_modal_desc),
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
        }
        return
    }

    // Unlocked TOTP vault
    val periodProgress = 1f - ((nowSec % 30L).toFloat() / 30f)
    val copiedToastMsg = stringResource(R.string.totp_copied_sensitive)

    Column(modifier = Modifier.fillMaxSize()) {
        if (wizardSetupMode || autofillMode) {
            Surface(
                color = colors.statusOnlineBg,
                border = BorderStroke(1.dp, colors.statusOnlineBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Button(
                        onClick = {
                            if (autofillMode) onAutofillReady() else onWizardSetupCompleted()
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.accent,
                            contentColor = colors.onAccent
                        ),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 44.dp)
                    ) {
                        Text(
                            text = if (autofillMode) {
                                stringResource(R.string.totp_autofill_ready_btn)
                            } else {
                                stringResource(R.string.totp_done_return_wizard)
                            },
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.sp
                        )
                    }
                }
            }
        }

        EnclaveSearchHeader(
            query = searchQuery,
            onQueryChange = {
                searchQuery = it
                autoLock.recordUserActivity(System.currentTimeMillis())
            },
            placeholder = stringResource(R.string.totp_search_placeholder),
            bottomSlot = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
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
                        EnclaveActionPill(
                            label = stringResource(R.string.totp_migration_btn),
                            onClick = {
                                autoLock.recordUserActivity(System.currentTimeMillis())
                                initialMigrationFrame = null
                                showMigrationModal = true
                            }
                        )
                        EnclaveNavPill(
                            label = stringResource(R.string.totp_lock_btn),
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
            if (filtered.isEmpty()) {
                item {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = colors.bgSurface,
                        border = BorderStroke(1.dp, colors.borderSubtle),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = stringResource(R.string.totp_empty_vault),
                            color = colors.textSecondary,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(18.dp)
                        )
                    }
                }
            } else {
                items(filtered, key = { it.id }) { item ->
                    EnclaveCodeCard(
                        primaryTitle = item.issuer.ifBlank { "TOTP" },
                        secondarySubtitle = item.account,
                        monoValue = formatTotpCode(item.code),
                        accentBarColor = colors.statusOnline,
                        onDeleteLeft = {
                            autoLock.recordUserActivity(System.currentTimeMillis())
                            confirmDeleteEntry = item
                        },
                        onCopyRight = {
                            autoLock.recordUserActivity(System.currentTimeMillis())
                            SensitiveClipboard.copy(
                                context = context,
                                label = "TOTP",
                                value = item.code,
                                isSensitive = true
                            )
                            onToast(copiedToastMsg)
                        },
                        copyLabel = stringResource(R.string.totp_copy_action),
                        reducedMotion = reducedMotion
                    )
                }
            }
        }

        EnclaveBottomDock(
            label = stringResource(R.string.totp_add_btn),
            onClick = {
                autoLock.recordUserActivity(System.currentTimeMillis())
                showAddTotpModal = true
            }
        )
    }

    val secretToEnroll = pendingBiometricSecret
    if (secretToEnroll != null && canUseBiometry && !biometryEnrolled && fragmentActivity != null) {
        EnclaveModal(
            title = "Enable Biometric Unlock?",
            onDismiss = { wipePendingBiometricSecret() },
            confirmLabel = "Enable",
            dismissLabel = stringResource(R.string.totp_cancel_btn),
            onConfirm = {
                autoLock.recordUserActivity(System.currentTimeMillis())
                val bytes = secretToEnroll.copyOf()
                wipePendingBiometricSecret()
                BiometricTotpUnlocker.enrollPinForBiometry(
                    activity = fragmentActivity,
                    pinBytes = bytes,
                    onSuccess = {
                        biometryEnrolled = true
                        onToast("Biometric unlock enabled ✓")
                    },
                    onError = { err -> onToast(err) }
                )
            }
        ) {
            Text(
                text = "Encrypts your vault unlock credential with a BIOMETRIC_STRONG AES-256-GCM key in AndroidKeyStore.",
                color = colors.textSecondary,
                fontSize = 12.sp
            )
        }
    }

    if (showAddTotpModal) {
        var cameraScannerOpen by remember { mutableStateOf(false) }
        var manualTab by remember { mutableStateOf("fields") } // fields | uri
        var uriInput by remember { mutableStateOf("") }
        var issuerInput by remember {
            mutableStateOf(
                if (gatewayHostHint.isNotBlank()) "AP Relay Gateway ($gatewayHostHint)" else ""
            )
        }
        var accountInput by remember { mutableStateOf(accountIdHint) }
        var secretInput by remember { mutableStateOf("") }

        fun submitOtpAuthBytes(bytes: ByteArray) {
            autoLock.recordUserActivity(System.currentTimeMillis())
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
                    refreshEntriesAsync()
                    onToast("TOTP key added ✓")
                    cameraScannerOpen = false
                    showAddTotpModal = false
                } else {
                    onToast("Error: $err")
                }
            }
        }

        EnclaveModal(
            title = stringResource(R.string.totp_add_modal_title),
            onDismiss = {
                uriInput = ""
                secretInput = ""
                cameraScannerOpen = false
                showAddTotpModal = false
            },
            confirmLabel = if (cameraScannerOpen) null else stringResource(R.string.totp_save_btn),
            dismissLabel = stringResource(R.string.totp_cancel_btn),
            onConfirm = if (cameraScannerOpen) null else ({
                val bytes = if (manualTab == "uri") {
                    uriInput.trim().toByteArray(Charsets.UTF_8)
                } else {
                    OtpAuthUriHelper.buildOtpAuthUriUtf8(issuerInput, accountInput, secretInput)
                }
                uriInput = ""
                secretInput = ""
                if (bytes == null || bytes.isEmpty()) {
                    onToast("Invalid Base32 secret or otpauth:// URI")
                } else {
                    submitOtpAuthBytes(bytes)
                }
            })
        ) {
            // Prominent live Camera QR scanner toggle matching apchat.html (`📷 Naskenovat QR z kamery`)
            Button(
                onClick = { cameraScannerOpen = !cameraScannerOpen },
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
                    text = stringResource(R.string.totp_scan_qr_camera_btn),
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }

            if (cameraScannerOpen) {
                EnclaveCameraQrScanner(
                    onQrScanned = { scanned ->
                        val trimmed = scanned.trim()
                        when {
                            OtpAuthUriHelper.isMultiQrFrame(trimmed) -> {
                                // Seamlessly transition into continuous 1..N Multi-QR migration!
                                cameraScannerOpen = false
                                showAddTotpModal = false
                                initialMigrationFrame = trimmed
                                showMigrationModal = true
                            }
                            OtpAuthUriHelper.isOtpAuthUri(trimmed) -> {
                                val bytes = trimmed.toByteArray(Charsets.UTF_8)
                                submitOtpAuthBytes(bytes)
                            }
                            else -> {
                                onToast("Unrecognized QR format (expected otpauth://totp/... or Multi-QR)")
                            }
                        }
                    },
                    onManualFallback = { cameraScannerOpen = false }
                )
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    EnclaveActionPill(
                        label = (if (manualTab == "fields") "● " else "") + stringResource(R.string.totp_manual_fields_tab),
                        onClick = { manualTab = "fields" },
                        modifier = Modifier.weight(1f)
                    )
                    EnclaveActionPill(
                        label = (if (manualTab == "uri") "● " else "") + stringResource(R.string.totp_manual_uri_tab),
                        onClick = { manualTab = "uri" },
                        modifier = Modifier.weight(1f)
                    )
                }

                if (manualTab == "fields") {
                    OutlinedTextField(
                        value = issuerInput,
                        onValueChange = { issuerInput = it },
                        label = { Text(stringResource(R.string.totp_issuer_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = accountInput,
                        onValueChange = { accountInput = it },
                        label = { Text(stringResource(R.string.totp_account_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = secretInput,
                        onValueChange = { secretInput = it },
                        label = { Text(stringResource(R.string.totp_secret_label)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.Password
                        ),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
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
    }

    if (showMigrationModal) {
        MigrationWizardModal(
            totpEnclave = totpEnclave,
            firstTotpEntry = entries.firstOrNull(),
            initialMultiQrFrame = initialMigrationFrame,
            onEntriesUpdated = ::refreshEntriesAsync,
            onDismiss = {
                showMigrationModal = false
                initialMigrationFrame = null
            },
            onWipePhoneA = onWipeDevice,
            onToast = onToast
        )
    }

    if (confirmDeleteEntry != null) {
        val target = confirmDeleteEntry!!
        EnclaveModal(
            title = stringResource(R.string.totp_delete_modal_title),
            onDismiss = { confirmDeleteEntry = null },
            confirmLabel = stringResource(R.string.totp_delete_confirm_btn),
            dismissLabel = stringResource(R.string.totp_cancel_btn),
            isDestructive = true,
            onConfirm = {
                autoLock.recordUserActivity(System.currentTimeMillis())
                coroutineScope.launch {
                    withContext(Dispatchers.IO) { totpEnclave.removeEntry(target.id) }
                    entries = entries.filterNot { it.id == target.id }
                    confirmDeleteEntry = null
                }
            }
        ) {
            Text(
                text = "${target.issuer} (${target.account})",
                color = colors.textSecondary,
                fontSize = 13.sp
            )
        }
    }
}

@Composable
internal fun PatternLockGrid(
    onPatternComplete: (List<Int>) -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalEnclaveColors.current
    val currentOnPatternComplete by rememberUpdatedState(onPatternComplete)
    val visited = remember { mutableStateListOf<Int>() }
    var currentPointer by remember { mutableStateOf<Offset?>(null) }

    fun nodeCenter(index: Int, width: Float, height: Float): Offset {
        val row = index / 3
        val col = index % 3
        return Offset((width / 3f) * (col + 0.5f), (height / 3f) * (row + 0.5f))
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
                        if (!change.pressed) break
                        change.consume()
                        val pos = change.position
                        currentPointer = pos
                        val hit = hitNode(pos, size.width.toFloat(), size.height.toFloat())
                        if (hit != null && hit !in visited) {
                            visited.lastOrNull()?.let { prev ->
                                intermediatePatternNode(prev, hit)?.let { mid ->
                                    if (mid !in visited) visited.add(mid)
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

        for (i in 0 until visited.size - 1) {
            drawLine(
                color = colors.accent,
                start = nodeCenter(visited[i], w, h),
                end = nodeCenter(visited[i + 1], w, h),
                strokeWidth = lineStroke,
                cap = StrokeCap.Round
            )
        }
        val ptr = currentPointer
        if (ptr != null && visited.isNotEmpty()) {
            drawLine(
                color = colors.accent.copy(alpha = 0.65f),
                start = nodeCenter(visited.last(), w, h),
                end = ptr,
                strokeWidth = lineStroke,
                cap = StrokeCap.Round
            )
        }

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
