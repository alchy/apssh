package com.autumnpartials.apchat.totp.enclave

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.autumnpartials.apchat.totp.contract.TotpEntryCode
import com.autumnpartials.apchat.totp.contract.TotpMultiQrExport
import com.autumnpartials.apchat.totp.contract.TotpMultiQrProgress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Arrays

private enum class MigrationRole {
    PhoneASource,
    PhoneBTarget
}

private enum class MigrationMethod {
    MultiQr,
    AptotpFile
}

/**
 * Deterministic tracker for continuous `1/N..N/N` Multi-QR scanning (M-38):
 * Deduplicates already-fed frames so CameraX can stay continuously open across frames `1..N`
 * without flickering or re-feeding the same QR frame.
 */
internal class MultiQrScanSessionState {
    private val seenFrames = LinkedHashSet<String>()

    fun shouldFeedFrame(rawFrame: String): Boolean {
        val clean = rawFrame.trim()
        if (clean.isEmpty()) return false
        return seenFrames.add(clean)
    }

    fun reset() {
        seenFrames.clear()
    }

    fun seenCount(): Int = seenFrames.size
}

/**
 * 5-step Zero-Brick Migration Wizard strictly inside `:totp-enclave`:
 * - M-38: Continuous `1/N..N/N` CameraX Multi-QR scanning with live `Rámec k / N` progress;
 *   keeps CameraX continuously open until `progress.complete == true` or user cancels.
 * - M-30: Real Android SAF (`ActivityResultContracts.CreateDocument` / `OpenDocument`) for `.aptotp` export & import!
 */
@Composable
internal fun MigrationWizardModal(
    totpEnclave: TotpEnclavePort,
    firstTotpEntry: TotpEntryCode?,
    initialMultiQrFrame: String? = null,
    onEntriesUpdated: () -> Unit,
    onDismiss: () -> Unit,
    onWipePhoneA: () -> Unit,
    onToast: (String) -> Unit
) {
    val colors = LocalEnclaveColors.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val startInMultiQrTarget = !initialMultiQrFrame.isNullOrBlank()
    var step by remember { mutableIntStateOf(if (startInMultiQrTarget) 3 else 1) }
    var role by remember {
        mutableStateOf(if (startInMultiQrTarget) MigrationRole.PhoneBTarget else MigrationRole.PhoneASource)
    }
    var method by remember { mutableStateOf(MigrationMethod.MultiQr) }
    var isBusy by remember { mutableStateOf(false) }
    var statusError by remember { mutableStateOf<String?>(null) }
    var statusSuccess by remember { mutableStateOf<String?>(null) }

    var pin6Input by remember { mutableStateOf("") }
    var qrKeyHexInput by remember { mutableStateOf("") }
    var passphraseInput by remember { mutableStateOf("") }
    var pendingExportBytes by remember { mutableStateOf<ByteArray?>(null) }

    var multiQrExport by remember { mutableStateOf<TotpMultiQrExport?>(null) }
    var activeFrameIndex by remember { mutableIntStateOf(0) }

    val scanSession = remember { MultiQrScanSessionState() }
    var multiQrProgress by remember { mutableStateOf<TotpMultiQrProgress?>(null) }
    var manualFrameInput by remember { mutableStateOf("") }
    var cameraOpenForMultiQr by remember { mutableStateOf(true) }

    var firstCodeVerifiedChecked by remember { mutableStateOf(false) }
    var showConfirmWipeModal by remember { mutableStateOf(false) }

    // M-30: Real Android SAF CreateDocument for .aptotp export
    val exportAptotpLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val bytesToWrite = pendingExportBytes
        pendingExportBytes = null
        if (uri == null || bytesToWrite == null) {
            bytesToWrite?.let { Arrays.fill(it, 0.toByte()) }
            return@rememberLauncherForActivityResult
        }
        isBusy = true
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openOutputStream(uri)?.use { os ->
                        os.write(bytesToWrite)
                        os.flush()
                    } != null
                } catch (_: Throwable) {
                    false
                } finally {
                    Arrays.fill(bytesToWrite, 0.toByte())
                }
            }
            isBusy = false
            if (ok) {
                statusSuccess = ".aptotp encrypted backup exported via Android SAF."
                onToast(".aptotp saved ✓")
                step = 3
            } else {
                statusError = "Failed to write .aptotp file via SAF."
            }
        }
    }

    // M-30: Real Android SAF OpenDocument for .aptotp import
    val importAptotpLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        if (passphraseInput.length < 8) {
            statusError = "Enter the .aptotp passphrase (min. 8 characters) before selecting file."
            return@rememberLauncherForActivityResult
        }
        val passBytes = passphraseInput.toByteArray(Charsets.UTF_8)
        isBusy = true
        statusError = null
        scope.launch {
            val summary = withContext(Dispatchers.IO) {
                try {
                    val raw = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    if (raw == null || raw.isEmpty()) {
                        null
                    } else {
                        totpEnclave.importAptotp(raw, passBytes)
                    }
                } catch (_: Throwable) {
                    null
                } finally {
                    Arrays.fill(passBytes, 0.toByte())
                }
            }
            isBusy = false
            if (summary != null) {
                onEntriesUpdated()
                statusSuccess = "Imported ${summary.added} accounts (skipped duplicates: ${summary.skippedDuplicates})."
                onToast("Imported ${summary.added} TOTP accounts ✓")
                step = 4
            } else {
                statusError = totpEnclave.lastError().ifBlank { "Failed to decrypt or import .aptotp file." }
            }
        }
    }

    fun clearSecrets() {
        pin6Input = ""
        qrKeyHexInput = ""
        passphraseInput = ""
        manualFrameInput = ""
        pendingExportBytes?.let { Arrays.fill(it, 0.toByte()) }
        pendingExportBytes = null
        multiQrExport = null
        scanSession.reset()
    }

    DisposableEffect(Unit) {
        onDispose { clearSecrets() }
    }

    // If launched directly from scanning an AQ1 Multi-QR frame in + Add TOTP, feed frame 1 immediately!
    LaunchedEffect(initialMultiQrFrame) {
        val firstFrame = initialMultiQrFrame?.trim().orEmpty()
        if (firstFrame.isNotEmpty() && scanSession.shouldFeedFrame(firstFrame)) {
            val prog = withContext(Dispatchers.IO) {
                totpEnclave.multiQrReset()
                totpEnclave.multiQrFeed(firstFrame)
            }
            if (prog != null) {
                multiQrProgress = prog
                if (prog.complete) {
                    cameraOpenForMultiQr = false
                }
            }
        }
    }

    fun feedIncomingMultiQrFrame(rawFrame: String) {
        val clean = rawFrame.trim()
        if (!scanSession.shouldFeedFrame(clean)) return
        statusError = null
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                totpEnclave.multiQrFeed(clean)
            }
            if (res != null) {
                multiQrProgress = res
                if (res.complete) {
                    // All 1..N frames received -> automatically close CameraX!
                    cameraOpenForMultiQr = false
                    onToast("Multi-QR ${res.received}/${res.total} ✓")
                }
            } else {
                statusError = totpEnclave.lastError().ifBlank { "Invalid Multi-QR frame" }
            }
        }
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

    EnclaveModal(
        title = "A → B Zero-Brick (${step}/5)",
        onDismiss = {
            clearSecrets()
            onDismiss()
        }
    ) {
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
        }

        when (step) {
            1 -> {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    EnclaveActionPill(
                        label = if (role == MigrationRole.PhoneASource) "● Phone A (Export)" else "Phone A (Export)",
                        onClick = { role = MigrationRole.PhoneASource },
                        modifier = Modifier.weight(1f)
                    )
                    EnclaveActionPill(
                        label = if (role == MigrationRole.PhoneBTarget) "● Phone B (Import)" else "Phone B (Import)",
                        onClick = { role = MigrationRole.PhoneBTarget },
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    EnclaveActionPill(
                        label = if (method == MigrationMethod.MultiQr) "● Multi-QR (1..N)" else "Multi-QR (1..N)",
                        onClick = { method = MigrationMethod.MultiQr },
                        modifier = Modifier.weight(1f)
                    )
                    EnclaveActionPill(
                        label = if (method == MigrationMethod.AptotpFile) "● .aptotp (SAF)" else ".aptotp (SAF)",
                        onClick = { method = MigrationMethod.AptotpFile },
                        modifier = Modifier.weight(1f)
                    )
                }
                Text(
                    text = "All K_qr, PIN6, and .aptotp decryption runs strictly offline inside the isolated :totp process.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }

            2 -> {
                if (method == MigrationMethod.MultiQr) {
                    OutlinedTextField(
                        value = pin6Input,
                        onValueChange = { pin6Input = it.filter(Char::isDigit).take(6) },
                        label = { Text("6-digit Transfer PIN (pin6)") },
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
                            label = { Text("K_qr from Phone A (64 hex)") },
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
                        label = { Text(".aptotp Passphrase (Argon2id + AES-256-GCM)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (role == MigrationRole.PhoneASource) {
                        OutlinedButton(
                            enabled = !isBusy,
                            onClick = {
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
                                        onToast("120-bit CSPRNG passphrase generated")
                                    } else {
                                        statusError = totpEnclave.lastError()
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                        ) {
                            Text("Generate 120-bit CSPRNG Passphrase", fontSize = 12.sp)
                        }
                        Button(
                            enabled = !isBusy && passphraseInput.length >= 8,
                            onClick = {
                                val passBytes = passphraseInput.toByteArray(Charsets.UTF_8)
                                isBusy = true
                                statusError = null
                                scope.launch {
                                    val exported = withContext(Dispatchers.IO) {
                                        try {
                                            totpEnclave.exportAptotp(passBytes)
                                        } finally {
                                            Arrays.fill(passBytes, 0.toByte())
                                        }
                                    }
                                    isBusy = false
                                    if (exported != null) {
                                        pendingExportBytes = exported
                                        exportAptotpLauncher.launch("apchat-vault.aptotp")
                                    } else {
                                        statusError = totpEnclave.lastError().ifBlank { "Export .aptotp failed" }
                                    }
                                }
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.accent,
                                contentColor = colors.onAccent
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                        ) {
                            Text(stringResource(R.string.totp_saf_export_btn), fontWeight = FontWeight.SemiBold)
                        }
                    } else {
                        Button(
                            enabled = !isBusy && passphraseInput.length >= 8,
                            onClick = {
                                importAptotpLauncher.launch(arrayOf("*/*"))
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.accent,
                                contentColor = colors.onAccent
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                        ) {
                            Text(stringResource(R.string.totp_saf_import_btn), fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }

            3 -> {
                if (role == MigrationRole.PhoneASource && method == MigrationMethod.MultiQr) {
                    val exp = multiQrExport
                    if (exp != null && exp.frames.isNotEmpty()) {
                        val safeIdx = activeFrameIndex.coerceIn(0, exp.frames.lastIndex)
                        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            EnclaveQrCodeCard(payload = exp.frames[safeIdx], size = 188.dp)
                        }
                        Text(
                            text = stringResource(R.string.totp_multi_qr_progress, safeIdx + 1, exp.frames.size) +
                                " · ID: ${exp.transferId}",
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
                                text = "K_qr:\n${exp.qrKeyHex}",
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
                                ) { Text("‹", fontSize = 13.sp) }
                                OutlinedButton(
                                    enabled = safeIdx < exp.frames.lastIndex,
                                    onClick = { activeFrameIndex = (safeIdx + 1).coerceAtMost(exp.frames.lastIndex) },
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                ) { Text("›", fontSize = 13.sp) }
                            }
                        }
                    }
                } else if (role == MigrationRole.PhoneBTarget && method == MigrationMethod.MultiQr) {
                    val prog = multiQrProgress
                    val progressText = if (prog != null && prog.total > 0) {
                        stringResource(R.string.totp_multi_qr_progress, prog.received, prog.total) +
                            if (prog.complete) " ✓" else ""
                    } else {
                        stringResource(R.string.totp_multi_qr_waiting)
                    }
                    val progressFraction = if (prog != null && prog.total > 0) {
                        prog.received.toFloat() / prog.total.toFloat()
                    } else {
                        null
                    }

                    Text(
                        text = progressText,
                        color = if (prog?.complete == true) colors.statusOnline else colors.textPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )

                    if (cameraOpenForMultiQr && prog?.complete != true) {
                        // CameraX remains continuously open across all frames 1..N!
                        EnclaveCameraQrScanner(
                            onQrScanned = ::feedIncomingMultiQrFrame,
                            onManualFallback = { cameraOpenForMultiQr = false },
                            overlayStatusLabel = progressText,
                            overlayProgress = progressFraction
                        )
                    } else if (prog?.complete != true) {
                        OutlinedTextField(
                            value = manualFrameInput,
                            onValueChange = { manualFrameInput = it },
                            label = { Text("Base45 AQ1 Frame") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = { cameraOpenForMultiQr = true },
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                            ) { Text("📷 Camera", fontSize = 12.sp) }
                            Button(
                                enabled = manualFrameInput.isNotBlank(),
                                onClick = {
                                    val frame = manualFrameInput.trim()
                                    manualFrameInput = ""
                                    feedIncomingMultiQrFrame(frame)
                                },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.accent,
                                    contentColor = colors.onAccent
                                ),
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                            ) { Text("Add Frame", fontSize = 12.sp) }
                        }
                    }

                    // If started directly from + Add TOTP camera scan, let user enter K_qr & PIN6 right here once frames arrive
                    if (qrKeyHexInput.length != 64 || pin6Input.length != 6 || startInMultiQrTarget) {
                        OutlinedTextField(
                            value = qrKeyHexInput,
                            onValueChange = { qrKeyHexInput = it.trim().take(64) },
                            label = { Text("K_qr (64 hex)") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = pin6Input,
                            onValueChange = { pin6Input = it.filter(Char::isDigit).take(6) },
                            label = { Text("6-digit Transfer PIN (pin6)") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(
                                autoCorrectEnabled = false,
                                keyboardType = KeyboardType.NumberPassword
                            ),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                } else if (!statusSuccess.isNullOrBlank()) {
                    Text(statusSuccess!!, color = colors.statusOnline, fontSize = 12.sp)
                }
            }

            4 -> {
                Text(
                    text = "Step 4/5 · Mandatory Zero-Brick Code Check",
                    color = colors.statusSleep,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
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
                            text = firstTotpEntry?.let { "${it.issuer} (${it.account})" } ?: "1st TOTP Entry",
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
                        text = "I verified that the 1st 6-digit TOTP code matches on both devices.",
                        color = colors.textPrimary,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            5 -> {
                Text(
                    text = "Step 5/5 · Migration Verified ✓",
                    color = colors.statusOnline,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
                if (role == MigrationRole.PhoneASource) {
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
                            Text("Wipe Phone A", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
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
                            Text("Keep & Close", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        if (!statusError.isNullOrBlank()) {
            Text(statusError!!, color = colors.statusDanger, fontSize = 12.sp)
        }

        if (step < 5 || role == MigrationRole.PhoneBTarget) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                EnclaveNavPill(
                    label = if (step == 1) stringResource(R.string.totp_cancel_btn) else stringResource(R.string.totp_back),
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
                                if (method == MigrationMethod.MultiQr) {
                                    if (pin6Input.length != 6) {
                                        statusError = "Enter a 6-digit transfer PIN."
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
                                                statusError = totpEnclave.lastError().ifBlank { "Multi-QR export failed" }
                                            }
                                        }
                                    } else {
                                        if (qrKeyHexInput.length != 64) {
                                            statusError = "Enter 64-hex K_qr from Phone A."
                                            return@Button
                                        }
                                        isBusy = true
                                        scope.launch {
                                            withContext(Dispatchers.IO) { totpEnclave.multiQrReset() }
                                            scanSession.reset()
                                            multiQrProgress = null
                                            cameraOpenForMultiQr = true
                                            isBusy = false
                                            step = 3
                                        }
                                    }
                                } else {
                                    if (statusSuccess.isNullOrBlank()) {
                                        statusError = "Use the SAF button above to export or import the .aptotp file."
                                    } else {
                                        step = 3
                                    }
                                }
                            }
                            3 -> {
                                if (role == MigrationRole.PhoneBTarget && method == MigrationMethod.MultiQr) {
                                    if (qrKeyHexInput.length != 64 || pin6Input.length != 6) {
                                        statusError = "Enter 64-hex K_qr and 6-digit PIN6 to finalize Multi-QR import."
                                        return@Button
                                    }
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
                                            onEntriesUpdated()
                                            onToast("Imported ${summary.added} accounts ✓")
                                            step = 4
                                        } else {
                                            statusError = totpEnclave.lastError().ifBlank {
                                                "Multi-QR finalize failed (verify all frames, K_qr, and PIN6)."
                                            }
                                        }
                                    }
                                } else {
                                    step = 4
                                }
                            }
                            4 -> if (firstCodeVerifiedChecked) step = 5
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
                    Text(if (step == 5) "Done" else "Next ›", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    if (showConfirmWipeModal) {
        EnclaveModal(
            title = "Securely Wipe Phone A?",
            onDismiss = { showConfirmWipeModal = false },
            confirmLabel = "Wipe Device",
            dismissLabel = stringResource(R.string.totp_cancel_btn),
            isDestructive = true,
            onConfirm = {
                showConfirmWipeModal = false
                clearSecrets()
                onWipePhoneA()
                onDismiss()
            }
        ) {
            Text(
                text = "Crypto-shreds local encrypted DB, destroys Android Keystore P-256 & TOTP KEK keys, and resets this device.",
                color = colors.textSecondary,
                fontSize = 12.sp
            )
        }
    }
}
