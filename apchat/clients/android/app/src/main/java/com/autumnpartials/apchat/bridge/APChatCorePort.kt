package com.autumnpartials.apchat.bridge

import com.autumnpartials.apchat.design.APAlarmBadgeSummary
import com.autumnpartials.apchat.design.APAttachmentPreview
import com.autumnpartials.apchat.design.APColorPalette
import com.autumnpartials.apchat.design.APPresenceMark
import com.autumnpartials.apchat.design.APThemeMode
import com.autumnpartials.apchat.design.APThemeSpec
import com.autumnpartials.apchat.design.APWallpaperKind
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Oddeleny stav globalni viditelnosti:
 * Prepnutim `isSleep` ze stavu `Skryty` (`isInvisible == true`) se uzivatel NIKDY neodhalí!
 */
data class VisibilityState(
    val isInvisible: Boolean = false,
    val isSleep: Boolean = false
) {
    fun toggleInvisible(): VisibilityState = copy(isInvisible = !isInvisible)

    fun toggleSleep(): VisibilityState = copy(isSleep = !isSleep)

    /** Efektivni pritomnost vysilana vuci ostatnim kontaktum. */
    fun effectiveExternalPresence(): APPresenceMark = when {
        isInvisible -> APPresenceMark.Offline
        isSleep -> APPresenceMark.Sleep
        else -> APPresenceMark.Online
    }
}

enum class AlarmState {
    Accepted,
    Ringing,
    Acknowledged,
    Cancelled
}

/**
 * Budicek / pripomenuti sdilene mezi 1:1 chaty, skupinami i `Pisu sam sobe`.
 * `repeatWeekdaysMask`: bity 0..6 = Po..Ne (0x00 = jednorazovy budik, 0x7F = kazdy den).
 */
data class APAlarmRecord(
    val id: String,
    val title: String,
    val fireAtMs: Long,
    val repeatWeekdaysMask: Int = 0,
    val state: AlarmState = AlarmState.Accepted,
    val conversationId: String? = null
) {
    val isRepeating: Boolean get() = (repeatWeekdaysMask and 0x7F) != 0

    fun formattedTime(zoneId: ZoneId = ZoneId.systemDefault()): String {
        val dt = ZonedDateTime.ofInstant(Instant.ofEpochMilli(fireAtMs), zoneId)
        return dt.format(TIME_FMT)
    }

    fun repeatSummary(): String {
        if (!isRepeating) return "Jen jednou"
        val days = listOf("Po", "Út", "St", "Čt", "Pá", "So", "Ne")
        val active = days.filterIndexed { idx, _ -> (repeatWeekdaysMask and (1 shl idx)) != 0 }
        return "🔁 " + active.joinToString(" · ")
    }

    fun toBadgeSummary(zoneId: ZoneId = ZoneId.systemDefault()): APAlarmBadgeSummary =
        APAlarmBadgeSummary(
            id = id,
            label = title,
            formattedTime = formattedTime(zoneId),
            isRinging = state == AlarmState.Ringing
        )

    companion object {
        private val TIME_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm")
        const val DEFAULT_SNOOZE_MS: Long = 5L * 60L * 1000L // +5 minut
    }
}

/**
 * Deterministicka chronologicka fronta budicku (parita s C++ `ReminderEngine`):
 * - `nextActiveAlarm()` vraci nejblizsi aktivni/vyzvanejici budik (Ringing ma vzdy prednost).
 * - `snooze(+5 min)` posune budik z Ringing zpet na Accepted; pokud je jiny budik drivejsi,
 *   horni lista okamzite prepne na nej.
 * - `acknowledge()` u opakovaneho budiku automaticky preplanuje na dalsi vybrany den v tydnu.
 */
object AlarmQueue {
    fun tick(alarms: List<APAlarmRecord>, nowMs: Long): List<APAlarmRecord> =
        alarms.map { alarm ->
            if (alarm.state == AlarmState.Accepted && alarm.fireAtMs <= nowMs) {
                alarm.copy(state = AlarmState.Ringing)
            } else {
                alarm
            }
        }

    fun nextActiveAlarm(alarms: List<APAlarmRecord>): APAlarmRecord? {
        val active = alarms.filter { it.state == AlarmState.Ringing || it.state == AlarmState.Accepted }
        if (active.isEmpty()) return null
        return active.sortedWith(
            compareByDescending<APAlarmRecord> { it.state == AlarmState.Ringing }
                .thenBy { it.fireAtMs }
                .thenBy { it.id }
        ).firstOrNull()
    }

    fun snooze(
        alarms: List<APAlarmRecord>,
        alarmId: String,
        nowMs: Long,
        snoozeMs: Long = APAlarmRecord.DEFAULT_SNOOZE_MS
    ): List<APAlarmRecord> = alarms.map { alarm ->
        if (alarm.id == alarmId && alarm.state == AlarmState.Ringing) {
            alarm.copy(
                state = AlarmState.Accepted,
                fireAtMs = nowMs + snoozeMs
            )
        } else {
            alarm
        }
    }

    fun acknowledge(
        alarms: List<APAlarmRecord>,
        alarmId: String,
        zoneId: ZoneId = ZoneId.systemDefault()
    ): List<APAlarmRecord> = alarms.map { alarm ->
        if (alarm.id != alarmId) {
            alarm
        } else if (alarm.isRepeating) {
            val nextMs = nextRepeatFireAtMs(alarm.fireAtMs, alarm.repeatWeekdaysMask, zoneId)
            alarm.copy(state = AlarmState.Accepted, fireAtMs = nextMs)
        } else {
            alarm.copy(state = AlarmState.Acknowledged)
        }
    }

    fun cancel(alarms: List<APAlarmRecord>, alarmId: String): List<APAlarmRecord> =
        alarms.map { if (it.id == alarmId) it.copy(state = AlarmState.Cancelled) else it }

    /**
     * Vypocita nejblizsi pristi cas buzeni pro `repeatWeekdaysMask` (bit 0 = Po .. bit 6 = Ne).
     */
    fun nextRepeatFireAtMs(
        currentFireAtMs: Long,
        repeatWeekdaysMask: Int,
        zoneId: ZoneId = ZoneId.systemDefault()
    ): Long {
        val mask = repeatWeekdaysMask and 0x7F
        if (mask == 0) return currentFireAtMs
        val base = ZonedDateTime.ofInstant(Instant.ofEpochMilli(currentFireAtMs), zoneId)
        for (offsetDays in 1L..7L) {
            val candidate = base.plusDays(offsetDays)
            // java.time.DayOfWeek: MONDAY = 1 .. SUNDAY = 7 -> bit 0..6
            val bit = 1 shl (candidate.dayOfWeek.value - 1)
            if ((mask and bit) != 0) {
                return candidate.toInstant().toEpochMilli()
            }
        }
        return currentFireAtMs
    }
}

data class APContact(
    val id: String,
    val displayName: String,
    val nickname: String = "",
    val company: String = "",
    val email: String = "",
    val phone: String = "",
    val presence: APPresenceMark = APPresenceMark.Offline,
    val lastSeen: String? = null,
    val visibleToContact: Boolean = true,
    val isBlocked: Boolean = false,
    val keyVerified: Boolean = true,
    val safetyCode64Hex: String = "",
    val customAttributes: Map<String, String> = emptyMap()
)

data class APMessage(
    val id: String,
    val conversationId: String,
    val senderName: String?,
    val text: String,
    val timestampLabel: String,
    val isOutgoing: Boolean,
    val delivered: Boolean = true,
    val attachment: APAttachmentPreview? = null
)

data class APGroupMember(
    val contactId: String,
    val displayName: String,
    val isAdmin: Boolean
)

data class APConversation(
    val id: String,
    val title: String,
    val isGroup: Boolean = false,
    val presence: APPresenceMark = APPresenceMark.Online,
    val lastMessagePreview: String = "",
    val lastMessageTime: String = "",
    val unreadCount: Int = 0,
    val mutedUntilLabel: String? = null,
    val keyChangedWarning: Boolean = false,
    val members: List<APGroupMember> = emptyList()
)

data class APNotePad(
    val id: String,
    val scopeConversationId: String?, // null == Pisu sam sobe (.self)
    val title: String,
    val body: String,
    val updatedLabel: String,
    val isChecklist: Boolean = false,
    val revisionCount: Int = 1,
    val hasConcurrentConflict: Boolean = false
)

data class APRegisteredDevice(
    val deviceIdHex: String,
    val name: String,
    val platform: String,
    val isCurrentDevice: Boolean,
    val keyAlgorithm: String = "ECDSA P-256 (Android Keystore)",
    val lastActiveLabel: String
)

data class APRelayEndpoint(
    val roleLabel: String, // "Primární" | "Sekundární (Active-Passive)"
    val hostPort: String,
    val pinnedServiceKeyX25519Hex: String
)

enum class APMainTab(val title: String) {
    Contacts("Kontakty"),
    Chats("Chaty"),
    Settings("Nastavení"),
    Totp("TOTP")
}

/**
 * Strukturovana chyba z `apchat_v2_last_error_json`:
 * {"code":"...","category":"network|auth|mitm|totp_lockout|keystore|storage|protocol|internal",
 *  "relay_error":"...","retry_after_sec":0}
 */
data class APStructuredError(
    val code: String = "",
    val category: String = "internal",
    val relayError: String = "",
    val retryAfterSec: Int = 0
) {
    companion object {
        fun parseJson(json: String): APStructuredError? {
            if (json.isBlank()) return null
            return try {
                val obj = JSONObject(json)
                APStructuredError(
                    code = obj.optString("code"),
                    category = obj.optString("category", "internal"),
                    relayError = obj.optString("relay_error"),
                    retryAfterSec = obj.optInt("retry_after_sec", 0)
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}

/**
 * 6stavova produkcni diagnostika APChat:
 * 1. DNS/offline (`isOffline`)
 * 2. MITM X25519 pin mismatch (`mitmMismatchMessage` — cerveny banner BEZ tlacitka Ignorovat!)
 * 3. TOTP lockout odpocet (`totpLockoutUntilMs`)
 * 4. Aktivni sekundarni failover (`secondaryFailoverActive`)
 * 5. Duvod selhani HW Keystore (`keystoreFailureReason`)
 * 6. Poskozena DB / plny disk (`storageErrorReason`)
 */
data class APDiagnosticsState(
    val isOffline: Boolean = false,
    val offlineDetail: String = "",
    val mitmMismatchMessage: String? = null,
    val totpLockoutUntilMs: Long = 0L,
    val secondaryFailoverActive: Boolean = false,
    val secondaryFailoverHost: String = "",
    val keystoreFailureReason: String? = null,
    val storageErrorReason: String? = null
) {
    fun hasAnyAlert(nowMs: Long = System.currentTimeMillis()): Boolean =
        isOffline ||
            !mitmMismatchMessage.isNullOrBlank() ||
            totpLockoutUntilMs > nowMs ||
            secondaryFailoverActive ||
            !keystoreFailureReason.isNullOrBlank() ||
            !storageErrorReason.isNullOrBlank()
}

data class APInviteSession(
    val inviteId: String,
    val base32Token41: String,
    val qrPayload: String,
    val safetyCode64Hex: String = "",
    val peerDisplayName: String = "",
    val createdAtMs: Long = System.currentTimeMillis(),
    val expiresAtMs: Long = System.currentTimeMillis() + INVITE_TTL_MS,
    val awaitSafetyConfirm: Boolean = false
) {
    companion object {
        const val INVITE_TTL_MS: Long = 5L * 60L * 1000L // 5 minut
    }
}

data class APCallState(
    val callId: String,
    val peerId: String,
    val peerName: String,
    val mode: String = "voice", // voice | music | video
    val statusLabel: String = "Navazování…"
)

enum class RegistrationMode {
    R1NewAccount,
    R2AddDevice
}

/**
 * Port (rozhrani) nad C ABI v2 (libapchat_v2.so).
 * Implementace LiveAPChatCoreAdapter nacte POUZE libapchat_jni.so — nikdy libapchat_totp_jni.so!
 */
interface APChatCorePort {
    fun apiVersion(): Int
    fun open(configJsonUtf8: ByteArray): Boolean
    fun start(): Int
    fun setWakeCallback(callback: Runnable?): Int
    fun drainEvents(): ByteArray?
    fun drainEvents(maxEvents: Int): ByteArray? = drainEvents()
    fun snapshot(kind: String, paramsJsonUtf8: ByteArray? = null): ByteArray?
    fun dispatchIntent(action: String, paramsJsonUtf8: ByteArray): ByteArray?
    fun onForeground(): Int
    fun onBackground(): Int
    fun onNetworkChanged(): Int
    fun onPushWake(budgetMs: Int): Int
    fun blobImportFd(
        fd: Int,
        convIdHex: String,
        mimeHint: String,
        filename: String,
        caption: String
    ): ByteArray?
    fun blobReaderOpen(blobIdHex: String): Long = 0L
    fun blobReaderReadAt(readerHandle: Long, offset: Long, maxLen: Int): ByteArray? = null
    fun blobReaderClose(readerHandle: Long) {}
    fun close(): Int
    fun wipeDevice(): Int = -1
    fun free()
    fun lastError(): String
    fun lastErrorJson(): String = ""
}

data class APChatUiState(
    val isRegistered: Boolean = false,
    val isCoreStarting: Boolean = false,
    val isCoreReady: Boolean = false,
    val activeTab: APMainTab = APMainTab.Chats,
    val palette: APColorPalette = APColorPalette.Terracotta,
    val themeMode: APThemeMode = APThemeMode.Dark,
    val wallpaperKind: APWallpaperKind = APWallpaperKind.Outline,
    val surfaceAlpha: Float = APThemeSpec.DEFAULT_SURFACE_ALPHA,
    val reducedMotion: Boolean = false,
    val visibility: VisibilityState = VisibilityState(),
    val contacts: List<APContact> = emptyList(),
    val customAttrSchema: List<String> = listOf("Oddělení", "Kancelář", "PGP otisk"),
    val conversations: List<APConversation> = emptyList(),
    val messages: List<APMessage> = emptyList(),
    val notes: List<APNotePad> = emptyList(),
    val alarms: List<APAlarmRecord> = emptyList(),
    val devices: List<APRegisteredDevice> = emptyList(),
    val primaryRelay: APRelayEndpoint = APRelayEndpoint(
        roleLabel = "Primární",
        hostPort = "",
        pinnedServiceKeyX25519Hex = ""
    ),
    val secondaryRelay: APRelayEndpoint = APRelayEndpoint(
        roleLabel = "Sekundární (Active-Passive)",
        hostPort = "",
        pinnedServiceKeyX25519Hex = ""
    ),
    val activeInvite: APInviteSession? = null,
    val activeCall: APCallState? = null,
    val diagnostics: APDiagnosticsState = APDiagnosticsState(),
    val ringingAlarmModal: APAlarmRecord? = null,
    val toastMessage: String? = null
) {
    val nextActiveAlarm: APAlarmRecord?
        get() = AlarmQueue.nextActiveAlarm(alarms)

    companion object {
        fun previewState(): APChatUiState = APChatUiState(
            isRegistered = true,
            contacts = defaultContacts(),
            conversations = defaultConversations(),
            messages = defaultMessages(),
            notes = defaultNotes(),
            alarms = defaultAlarms(),
            devices = defaultDevices(),
            primaryRelay = APRelayEndpoint(
                roleLabel = "Primární",
                hostPort = "relay-primary.example.invalid:443",
                pinnedServiceKeyX25519Hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
            ),
            secondaryRelay = APRelayEndpoint(
                roleLabel = "Sekundární (Active-Passive)",
                hostPort = "relay-secondary.example.invalid:443",
                pinnedServiceKeyX25519Hex = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
            )
        )
    }
}

class APChatViewModel(
    private val corePort: APChatCorePort? = null,
    private val totpPort: TotpEnclavePort? = null,
    usePreviewData: Boolean = false,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val _state = MutableStateFlow(
        if (usePreviewData) APChatUiState.previewState() else APChatUiState()
    )
    val state: StateFlow<APChatUiState> = _state.asStateFlow()

    private val wakeCoalescer = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)

    val totpAutoLock: TotpAutoLockController = TotpAutoLockController(
        onLockRequired = { totpPort?.lock() }
    )

    /**
     * Asynchronne otevre a spusti nativni jadro APChat (`open` + `start`) na `Dispatchers.IO`.
     * Nikdy neblokuje Main thread; `configJsonUtf8` je po predani okamzite nulovano.
     */
    fun initializeCore(storeDirPath: String, masterKeyHexUtf8: ByteArray) {
        val port = corePort ?: run {
            Arrays.fill(masterKeyHexUtf8, 0.toByte())
            return
        }
        val keyCopy = masterKeyHexUtf8.copyOf()
        Arrays.fill(masterKeyHexUtf8, 0.toByte())

        _state.update { it.copy(isCoreStarting = true) }
        scope.launch {
            var configBytes: ByteArray? = null
            try {
                val cfg = JSONObject().apply {
                    put("store_dir", storeDirPath)
                    put("master_key_hex", String(keyCopy, Charsets.UTF_8))
                }
                configBytes = cfg.toString().toByteArray(Charsets.UTF_8)
                val opened = port.open(configBytes)
                if (!opened) {
                    captureCoreError(port, "Nepodařilo se otevřít šifrované úložiště APChat")
                    _state.update { it.copy(isCoreStarting = false, isCoreReady = false) }
                    return@launch
                }
                val startRc = port.start()
                if (startRc != 0) {
                    captureCoreError(port, "Nepodařilo se spustit jádro APChat (kód $startRc)")
                    _state.update { it.copy(isCoreStarting = false, isCoreReady = false) }
                    return@launch
                }
                _state.update { it.copy(isCoreStarting = false, isCoreReady = true) }
                refreshSnapshotsLocked(port)
            } catch (e: Throwable) {
                captureCoreError(port, e.message ?: "Neočekávaná chyba startu jádra")
                _state.update { it.copy(isCoreStarting = false, isCoreReady = false) }
            } finally {
                Arrays.fill(keyCopy, 0.toByte())
                configBytes?.let { Arrays.fill(it, 0.toByte()) }
            }
        }
    }

    fun onCoreWake() {
        val port = corePort ?: return
        if (!wakeCoalescer.compareAndSet(false, true)) return
        scope.launch {
            // Reset pred vyprazdnenim fronty zajisti, ze zadny wake prichazejici behem drainEvents nezanikne.
            wakeCoalescer.set(false)
            try {
                val raw = port.drainEvents(64)
                if (raw != null && raw.isNotEmpty()) {
                    val json = String(raw, Charsets.UTF_8)
                    processDrainedEventsJson(json, port)
                }
            } catch (_: Throwable) {
                // Nekriticka chyba drainu; dalsi wake provede opakovani.
            }
        }
    }

    private fun processDrainedEventsJson(eventsJson: String, port: APChatCorePort) {
        val trimmed = eventsJson.trim()
        if (trimmed.isEmpty() || trimmed == "[]") return
        var needsSnapshotRefresh = false
        try {
            val arr = JSONArray(trimmed)
            for (i in 0 until arr.length()) {
                val ev = arr.optJSONObject(i) ?: continue
                val type = ev.optString("type").lowercase()
                when {
                    type == "mitm_pin_mismatch" || type == "relay_pin_mismatch" -> {
                        val host = ev.optString("host", _state.value.primaryRelay.hostPort)
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    mitmMismatchMessage = "X25519 service_key serveru $host neodpovídá připnutému pinu (možný MITM útok). Spojení bylo zablokováno."
                                )
                            )
                        }
                    }
                    type == "relay_failover" || type == "secondary_failover_active" -> {
                        val active = ev.optBoolean("active", true)
                        val host = ev.optString("host", _state.value.secondaryRelay.hostPort)
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    secondaryFailoverActive = active,
                                    secondaryFailoverHost = host
                                )
                            )
                        }
                    }
                    type == "network_offline" || type == "dns_error" -> {
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    isOffline = true,
                                    offlineDetail = ev.optString("detail", "Síť nebo DNS není dostupná.")
                                )
                            )
                        }
                    }
                    type == "network_online" || type == "relay_connected" -> {
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    isOffline = false,
                                    offlineDetail = ""
                                )
                            )
                        }
                    }
                    type == "storage_error" || type == "db_corrupt" || type == "disk_full" -> {
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    storageErrorReason = ev.optString(
                                        "message",
                                        "Úložiště je plné nebo lokální šifrovaná databáze je poškozená."
                                    )
                                )
                            )
                        }
                    }
                    type == "totp_lockout" -> {
                        val retryAfter = ev.optInt("retry_after_sec", 30)
                        reportTotpLockout(retryAfter)
                    }
                    type.startsWith("invite_") -> {
                        val safety = ev.optString("safety_code_hex", ev.optString("safety_code", ""))
                        val inviteId = ev.optString("invite_id", "")
                        val peerName = ev.optString("peer_name", "")
                        if (safety.isNotBlank()) {
                            _state.update { cur ->
                                val base = cur.activeInvite ?: APInviteSession(
                                    inviteId = inviteId.ifBlank { "inv-${System.currentTimeMillis()}" },
                                    base32Token41 = ev.optString("token_base32", ""),
                                    qrPayload = ev.optString("qr_payload", "")
                                )
                                cur.copy(
                                    activeInvite = base.copy(
                                        inviteId = inviteId.ifBlank { base.inviteId },
                                        safetyCode64Hex = safety,
                                        peerDisplayName = peerName.ifBlank { base.peerDisplayName },
                                        awaitSafetyConfirm = true
                                    )
                                )
                            }
                        }
                        needsSnapshotRefresh = true
                    }
                    type.startsWith("call_") -> {
                        if (type == "call_ended" || type == "call_hangup") {
                            _state.update { it.copy(activeCall = null) }
                        } else {
                            needsSnapshotRefresh = true
                        }
                    }
                    else -> {
                        needsSnapshotRefresh = true
                    }
                }
            }
        } catch (_: Exception) {
            needsSnapshotRefresh = true
        }
        if (needsSnapshotRefresh) {
            refreshSnapshotsLocked(port)
        }
    }

    private fun refreshSnapshotsLocked(port: APChatCorePort) {
        // 1. app_settings & self
        port.snapshot("self")?.let { raw ->
            try {
                val obj = JSONObject(String(raw, Charsets.UTF_8))
                val registered = obj.optBoolean("registered", false) ||
                    obj.optString("device_id_hex").isNotBlank()
                if (registered) {
                    _state.update { it.copy(isRegistered = true) }
                }
            } catch (_: Exception) {
            }
        }
        port.snapshot("app_settings")?.let { raw ->
            try {
                val obj = JSONObject(String(raw, Charsets.UTF_8))
                val primaryHost = obj.optString("primary_relay_host")
                val primaryPin = obj.optString("primary_relay_pin_hex")
                val secondaryHost = obj.optString("secondary_relay_host")
                val secondaryPin = obj.optString("secondary_relay_pin_hex")
                val paletteId = obj.optString("palette")
                val themeModeStr = obj.optString("theme_mode")
                _state.update { cur ->
                    cur.copy(
                        palette = APColorPalette.entries.find { it.id == paletteId } ?: cur.palette,
                        themeMode = when (themeModeStr) {
                            "light" -> APThemeMode.Light
                            "dark" -> APThemeMode.Dark
                            else -> cur.themeMode
                        },
                        primaryRelay = if (primaryHost.isNotBlank()) {
                            cur.primaryRelay.copy(
                                hostPort = primaryHost,
                                pinnedServiceKeyX25519Hex = primaryPin.ifBlank { cur.primaryRelay.pinnedServiceKeyX25519Hex }
                            )
                        } else cur.primaryRelay,
                        secondaryRelay = if (secondaryHost.isNotBlank()) {
                            cur.secondaryRelay.copy(
                                hostPort = secondaryHost,
                                pinnedServiceKeyX25519Hex = secondaryPin.ifBlank { cur.secondaryRelay.pinnedServiceKeyX25519Hex }
                            )
                        } else cur.secondaryRelay
                    )
                }
            } catch (_: Exception) {
            }
        }
        // 2. contacts
        port.snapshot("contacts")?.let { raw ->
            try {
                val arr = JSONArray(String(raw, Charsets.UTF_8))
                val list = ArrayList<APContact>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    list.add(
                        APContact(
                            id = o.optString("id"),
                            displayName = o.optString("display_name", o.optString("name")),
                            nickname = o.optString("nickname"),
                            company = o.optString("company"),
                            email = o.optString("email"),
                            phone = o.optString("phone"),
                            presence = parsePresence(o.optString("presence")),
                            lastSeen = o.optString("last_seen").ifBlank { null },
                            visibleToContact = o.optBoolean("visible_to_contact", true),
                            isBlocked = o.optBoolean("blocked", false),
                            keyVerified = o.optBoolean("key_verified", true),
                            safetyCode64Hex = o.optString("safety_code_hex")
                        )
                    )
                }
                if (list.isNotEmpty()) {
                    _state.update { it.copy(contacts = list) }
                }
            } catch (_: Exception) {
            }
        }
        // 3. conversations
        port.snapshot("conversations")?.let { raw ->
            try {
                val arr = JSONArray(String(raw, Charsets.UTF_8))
                val list = ArrayList<APConversation>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    list.add(
                        APConversation(
                            id = o.optString("id"),
                            title = o.optString("title"),
                            isGroup = o.optBoolean("is_group", false),
                            presence = parsePresence(o.optString("presence")),
                            lastMessagePreview = o.optString("last_message_preview"),
                            lastMessageTime = o.optString("last_message_time"),
                            unreadCount = o.optInt("unread_count", 0),
                            mutedUntilLabel = o.optString("muted_until").ifBlank { null },
                            keyChangedWarning = o.optBoolean("key_changed", false)
                        )
                    )
                }
                if (list.isNotEmpty()) {
                    _state.update { it.copy(conversations = list) }
                }
            } catch (_: Exception) {
            }
        }
        // 4. reminders
        port.snapshot("reminders")?.let { raw ->
            try {
                val arr = JSONArray(String(raw, Charsets.UTF_8))
                val list = ArrayList<APAlarmRecord>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    list.add(
                        APAlarmRecord(
                            id = o.optString("id"),
                            title = o.optString("title", "Připomenutí"),
                            fireAtMs = o.optLong("fire_at_ms", System.currentTimeMillis()),
                            repeatWeekdaysMask = o.optInt("repeat_weekdays_mask", 0),
                            state = when (o.optString("state").lowercase()) {
                                "ringing" -> AlarmState.Ringing
                                "acknowledged" -> AlarmState.Acknowledged
                                "cancelled" -> AlarmState.Cancelled
                                else -> AlarmState.Accepted
                            },
                            conversationId = o.optString("conversation_id").ifBlank { null }
                        )
                    )
                }
                if (list.isNotEmpty()) {
                    _state.update { it.copy(alarms = list) }
                }
            } catch (_: Exception) {
            }
        }
        // 5. call_state
        port.snapshot("call_state")?.let { raw ->
            try {
                val o = JSONObject(String(raw, Charsets.UTF_8))
                val callId = o.optString("call_id")
                if (callId.isNotBlank() && o.optString("state") != "idle") {
                    _state.update {
                        it.copy(
                            activeCall = APCallState(
                                callId = callId,
                                peerId = o.optString("peer_id"),
                                peerName = o.optString("peer_name", "Hovor"),
                                mode = o.optString("mode", "voice"),
                                statusLabel = o.optString("status_label", "Aktivní hovor")
                            )
                        )
                    }
                } else {
                    _state.update { it.copy(activeCall = null) }
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun parsePresence(raw: String): APPresenceMark = when (raw.lowercase()) {
        "online" -> APPresenceMark.Online
        "sleep" -> APPresenceMark.Sleep
        else -> APPresenceMark.Offline
    }

    private fun dispatchCoreIntentAsync(
        action: String,
        params: JSONObject,
        onResult: ((JSONObject?) -> Unit)? = null
    ) {
        val port = corePort ?: return
        scope.launch {
            try {
                val payload = params.toString().toByteArray(Charsets.UTF_8)
                val resBytes = port.dispatchIntent(action, payload)
                if (resBytes == null) {
                    captureCoreError(port, null)
                    onResult?.invoke(null)
                } else {
                    val str = String(resBytes, Charsets.UTF_8).trim()
                    val obj = if (str.startsWith("{")) JSONObject(str) else null
                    onResult?.invoke(obj)
                }
            } catch (_: Throwable) {
                captureCoreError(port, null)
                onResult?.invoke(null)
            }
        }
    }

    private fun captureCoreError(port: APChatCorePort, fallbackMessage: String?) {
        val structured = APStructuredError.parseJson(port.lastErrorJson())
        if (structured != null) {
            applyStructuredError(structured)
            return
        }
        val plain = port.lastError().ifBlank { fallbackMessage.orEmpty() }
        if (plain.isNotBlank()) {
            _state.update { it.copy(toastMessage = plain) }
        }
    }

    fun applyStructuredError(error: APStructuredError) {
        val detail = error.relayError.ifBlank { error.code }
        when (error.category.lowercase()) {
            "mitm" -> _state.update { cur ->
                cur.copy(
                    diagnostics = cur.diagnostics.copy(
                        mitmMismatchMessage = "X25519 service_key serveru neodpovídá připnutému pinu ($detail). Spojení bylo zablokováno."
                    )
                )
            }
            "network" -> _state.update { cur ->
                cur.copy(
                    diagnostics = cur.diagnostics.copy(
                        isOffline = true,
                        offlineDetail = detail.ifBlank { "DNS nebo síťové připojení není dostupné." }
                    )
                )
            }
            "totp_lockout" -> reportTotpLockout(error.retryAfterSec.coerceAtLeast(1))
            "keystore" -> reportKeystoreFailure(detail.ifBlank { "Hardwarový Android Keystore selhal (fail-closed)." })
            "storage" -> _state.update { cur ->
                cur.copy(
                    diagnostics = cur.diagnostics.copy(
                        storageErrorReason = detail.ifBlank { "Lokální šifrovaná databáze je poškozená nebo je plný disk." }
                    )
                )
            }
            else -> {
                if (detail.isNotBlank()) {
                    _state.update { it.copy(toastMessage = detail) }
                }
            }
        }
    }

    fun reportKeystoreFailure(reason: String) {
        _state.update { cur ->
            cur.copy(diagnostics = cur.diagnostics.copy(keystoreFailureReason = reason))
        }
    }

    fun reportTotpLockout(retryAfterSec: Int) {
        if (retryAfterSec <= 0) return
        val untilMs = System.currentTimeMillis() + retryAfterSec * 1000L
        _state.update { cur ->
            cur.copy(diagnostics = cur.diagnostics.copy(totpLockoutUntilMs = untilMs))
        }
    }

    fun clearStorageDiagnostic() {
        _state.update { cur ->
            cur.copy(diagnostics = cur.diagnostics.copy(storageErrorReason = null))
        }
    }

    fun clearKeystoreDiagnostic() {
        _state.update { cur ->
            cur.copy(diagnostics = cur.diagnostics.copy(keystoreFailureReason = null))
        }
    }

    fun onNetworkChanged() {
        corePort?.onNetworkChanged()
        _state.update { cur ->
            cur.copy(diagnostics = cur.diagnostics.copy(isOffline = false, offlineDetail = ""))
        }
    }

    fun close() {
        scope.cancel()
    }

    fun selectTab(tab: APMainTab) {
        val prev = _state.value.activeTab
        if (prev == APMainTab.Totp && tab != APMainTab.Totp) {
            // Okamzite zamknuti TOTP enklavy pri odchodu ze zalozky TOTP
            totpAutoLock.onLeaveTotpTab()
        }
        _state.update { it.copy(activeTab = tab) }
    }

    fun onAppForeground() {
        corePort?.onForeground()
    }

    fun onAppBackground() {
        totpAutoLock.onAppBackground()
        corePort?.onBackground()
    }

    fun toggleInvisible() {
        _state.update { it.copy(visibility = it.visibility.toggleInvisible()) }
        val v = _state.value.visibility
        dispatchCoreIntentAsync(
            "set_presence",
            JSONObject().apply {
                put("invisible", v.isInvisible)
                put("sleep", v.isSleep)
            }
        )
    }

    fun toggleSleep() {
        _state.update { it.copy(visibility = it.visibility.toggleSleep()) }
        val v = _state.value.visibility
        dispatchCoreIntentAsync(
            "set_presence",
            JSONObject().apply {
                put("invisible", v.isInvisible)
                put("sleep", v.isSleep)
            }
        )
    }

    fun setPalette(palette: APColorPalette) {
        _state.update { it.copy(palette = palette) }
        saveAppSettingsToCore()
    }

    fun setThemeMode(mode: APThemeMode) {
        _state.update { it.copy(themeMode = mode) }
        saveAppSettingsToCore()
    }

    fun setWallpaper(kind: APWallpaperKind) {
        _state.update { it.copy(wallpaperKind = kind) }
        saveAppSettingsToCore()
    }

    fun setSurfaceAlpha(alpha: Float) {
        _state.update { current ->
            val clamped = APThemeSpec.clampSurfaceAlpha(alpha, current.themeMode == APThemeMode.Dark)
            current.copy(surfaceAlpha = clamped)
        }
        saveAppSettingsToCore()
    }

    private fun saveAppSettingsToCore() {
        val s = _state.value
        dispatchCoreIntentAsync(
            "save_app_settings",
            JSONObject().apply {
                put("palette", s.palette.id)
                put("theme_mode", if (s.themeMode == APThemeMode.Dark) "dark" else "light")
                put("wallpaper", s.wallpaperKind.name.lowercase())
                put("surface_alpha", s.surfaceAlpha.toDouble())
                put("primary_relay_host", s.primaryRelay.hostPort)
                put("primary_relay_pin_hex", s.primaryRelay.pinnedServiceKeyX25519Hex)
                put("secondary_relay_host", s.secondaryRelay.hostPort)
                put("secondary_relay_pin_hex", s.secondaryRelay.pinnedServiceKeyX25519Hex)
            }
        )
    }

    fun upsertContact(contact: APContact) {
        _state.update { current ->
            val existing = current.contacts.any { it.id == contact.id }
            val updated = if (existing) {
                current.contacts.map { if (it.id == contact.id) contact else it }
            } else {
                current.contacts + contact
            }
            current.copy(contacts = updated)
        }
        dispatchCoreIntentAsync(
            "upsert_contact",
            JSONObject().apply {
                put("id", contact.id)
                put("display_name", contact.displayName)
                put("nickname", contact.nickname)
                put("company", contact.company)
                put("email", contact.email)
                put("phone", contact.phone)
                put("visible_to_contact", contact.visibleToContact)
                put("blocked", contact.isBlocked)
            }
        )
    }

    fun removeContact(contactId: String) {
        _state.update { it.copy(contacts = it.contacts.filterNot { c -> c.id == contactId }) }
        dispatchCoreIntentAsync("contact_remove", JSONObject().apply { put("contact_id", contactId) })
    }

    // ---- Osobni QR parovani (invite_*) ----

    fun createPersonalInvite() {
        val now = System.currentTimeMillis()
        val fallbackToken = generateLocalBase32Token41()
        val fallbackSession = APInviteSession(
            inviteId = "inv-$now",
            base32Token41 = fallbackToken,
            qrPayload = "apchat://invite/v2/$fallbackToken",
            createdAtMs = now,
            expiresAtMs = now + APInviteSession.INVITE_TTL_MS
        )
        _state.update { it.copy(activeInvite = fallbackSession) }

        dispatchCoreIntentAsync("invite_create", JSONObject()) { res ->
            if (res != null) {
                val token = res.optString("token_base32", fallbackToken)
                val inviteId = res.optString("invite_id", fallbackSession.inviteId)
                val qrPayload = res.optString("qr_payload", "apchat://invite/v2/$token")
                val ttlMs = res.optLong("ttl_ms", APInviteSession.INVITE_TTL_MS)
                val safety = res.optString("safety_code_hex", "")
                _state.update { cur ->
                    cur.copy(
                        activeInvite = APInviteSession(
                            inviteId = inviteId,
                            base32Token41 = token,
                            qrPayload = qrPayload,
                            safetyCode64Hex = safety,
                            createdAtMs = System.currentTimeMillis(),
                            expiresAtMs = System.currentTimeMillis() + ttlMs,
                            awaitSafetyConfirm = safety.isNotBlank()
                        )
                    )
                }
            }
        }
    }

    fun submitScannedOrManualInvite(rawInput: String) {
        val normalized = normalizeCrockfordBase32Token(rawInput)
        if (normalized.length != 41) {
            showToast("Neplatný kód pozvánky (očekáváno 41 znaků Crockford Base32).")
            return
        }
        val derivedSafety = deriveDeterministicPreviewSafetyHex(normalized)
        val now = System.currentTimeMillis()
        _state.update { cur ->
            cur.copy(
                activeInvite = APInviteSession(
                    inviteId = "inv-fetch-$now",
                    base32Token41 = normalized,
                    qrPayload = "apchat://invite/v2/$normalized",
                    safetyCode64Hex = derivedSafety,
                    peerDisplayName = "Nový kontakt",
                    createdAtMs = now,
                    expiresAtMs = now + APInviteSession.INVITE_TTL_MS,
                    awaitSafetyConfirm = true
                )
            )
        }
        dispatchCoreIntentAsync(
            "invite_fetch",
            JSONObject().apply { put("token_base32", normalized) }
        ) { res ->
            if (res != null) {
                val inviteId = res.optString("invite_id", "inv-fetch-$now")
                val safety = res.optString("safety_code_hex", derivedSafety)
                val peerName = res.optString("peer_name", "Nový kontakt")
                _state.update { cur ->
                    cur.copy(
                        activeInvite = (cur.activeInvite ?: APInviteSession(
                            inviteId = inviteId,
                            base32Token41 = normalized,
                            qrPayload = "apchat://invite/v2/$normalized"
                        )).copy(
                            inviteId = inviteId,
                            safetyCode64Hex = safety,
                            peerDisplayName = peerName,
                            awaitSafetyConfirm = true
                        )
                    )
                }
            }
        }
    }

    fun confirmInviteSafetyCode(displayNameOverride: String = "") {
        val invite = _state.value.activeInvite ?: return
        val name = displayNameOverride.trim().ifBlank { invite.peerDisplayName.ifBlank { "Ověřený kontakt" } }
        dispatchCoreIntentAsync(
            "invite_accept",
            JSONObject().apply {
                put("invite_id", invite.inviteId)
                put("safety_code_hex", invite.safetyCode64Hex)
            }
        )
        upsertContact(
            APContact(
                id = "c-${System.currentTimeMillis()}",
                displayName = name,
                keyVerified = true,
                safetyCode64Hex = invite.safetyCode64Hex
            )
        )
        _state.update { it.copy(activeInvite = null) }
        showToast("Bezpečnostní kód potvrzen · kontakt přidán")
    }

    fun rejectInviteSafetyCode() {
        val invite = _state.value.activeInvite
        if (invite != null) {
            dispatchCoreIntentAsync(
                "invite_reject",
                JSONObject().apply {
                    put("invite_id", invite.inviteId)
                    put("reason", "safety_code_mismatch")
                }
            )
        }
        _state.update { it.copy(activeInvite = null) }
        showToast("Párování odmítnuto (invite_reject) — kód nesouhlasí")
    }

    fun cancelPersonalInvite() {
        val invite = _state.value.activeInvite
        if (invite != null) {
            dispatchCoreIntentAsync(
                "invite_cancel",
                JSONObject().apply { put("invite_id", invite.inviteId) }
            )
        }
        _state.update { it.copy(activeInvite = null) }
    }

    // ---- Hovory (call_*) ----

    fun startCall(contact: APContact, mode: String = "voice") {
        val callId = "call-${System.currentTimeMillis()}"
        _state.update {
            it.copy(
                activeCall = APCallState(
                    callId = callId,
                    peerId = contact.id,
                    peerName = contact.displayName,
                    mode = mode,
                    statusLabel = "Volání…"
                )
            )
        }
        dispatchCoreIntentAsync(
            "call_start",
            JSONObject().apply {
                put("peer_id", contact.id)
                put("mode", mode)
            }
        )
        showToast("Navazování E2EE hovoru s ${contact.displayName}…")
    }

    fun hangupCall() {
        val current = _state.value.activeCall ?: return
        dispatchCoreIntentAsync("call_hangup", JSONObject().apply { put("call_id", current.callId) })
        _state.update { it.copy(activeCall = null) }
        showToast("Hovor ukončen")
    }

    fun sendMessage(conversationId: String, text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return
        val msg = APMessage(
            id = "msg-${System.currentTimeMillis()}",
            conversationId = conversationId,
            senderName = null,
            text = trimmed,
            timestampLabel = "teď",
            isOutgoing = true,
            delivered = false
        )
        _state.update { current ->
            current.copy(
                messages = current.messages + msg,
                conversations = current.conversations.map { conv ->
                    if (conv.id == conversationId) {
                        conv.copy(lastMessagePreview = trimmed, lastMessageTime = "teď")
                    } else {
                        conv
                    }
                }
            )
        }
        dispatchCoreIntentAsync(
            "send_text",
            JSONObject().apply {
                put("conversation_id", conversationId)
                put("text", trimmed)
            }
        )
    }

    fun setConversationMute(conversationId: String, muteLabel: String?) {
        _state.update { current ->
            current.copy(
                conversations = current.conversations.map { conv ->
                    if (conv.id == conversationId) conv.copy(mutedUntilLabel = muteLabel) else conv
                }
            )
        }
        dispatchCoreIntentAsync(
            "set_conversation_muted",
            JSONObject().apply {
                put("conversation_id", conversationId)
                put("muted", muteLabel != null)
            }
        )
    }

    fun createGroup(name: String, memberIds: List<String>) {
        val limited = memberIds.take(32)
        val members = limited.mapIndexed { index, id ->
            val contact = _state.value.contacts.find { it.id == id }
            APGroupMember(
                contactId = id,
                displayName = contact?.displayName ?: id,
                isAdmin = index == 0
            )
        }
        val group = APConversation(
            id = "grp-${System.currentTimeMillis()}",
            title = name.ifBlank { "Nová skupina" },
            isGroup = true,
            presence = APPresenceMark.Online,
            lastMessagePreview = "Skupina vytvořena (${members.size} členů)",
            lastMessageTime = "teď",
            members = members
        )
        _state.update { it.copy(conversations = listOf(group) + it.conversations) }
        dispatchCoreIntentAsync(
            "create_group",
            JSONObject().apply {
                put("title", group.title)
                put("member_ids", JSONArray(limited))
            }
        )
    }

    fun upsertNote(note: APNotePad) {
        _state.update { current ->
            val exists = current.notes.any { it.id == note.id }
            val updated = if (exists) {
                current.notes.map { if (it.id == note.id) note else it }
            } else {
                listOf(note) + current.notes
            }
            current.copy(notes = updated)
        }
        dispatchCoreIntentAsync(
            "scratchpad_commit",
            JSONObject().apply {
                put("id", note.id)
                put("scope_conversation_id", note.scopeConversationId ?: ".self")
                put("title", note.title)
                put("body", note.body)
            }
        )
    }

    fun deleteNote(noteId: String) {
        _state.update { it.copy(notes = it.notes.filterNot { n -> n.id == noteId }) }
    }

    fun addAlarm(title: String, fireAtMs: Long, repeatWeekdaysMask: Int, conversationId: String? = null) {
        val alarm = APAlarmRecord(
            id = "alm-${System.currentTimeMillis()}",
            title = title.ifBlank { "Připomenutí" },
            fireAtMs = fireAtMs,
            repeatWeekdaysMask = repeatWeekdaysMask and 0x7F,
            state = AlarmState.Accepted,
            conversationId = conversationId
        )
        _state.update { it.copy(alarms = it.alarms + alarm) }
        dispatchCoreIntentAsync(
            "reminder_offer",
            JSONObject().apply {
                put("id", alarm.id)
                put("title", alarm.title)
                put("fire_at_ms", alarm.fireAtMs)
                put("repeat_weekdays_mask", alarm.repeatWeekdaysMask)
                if (conversationId != null) put("conversation_id", conversationId)
            }
        )
    }

    fun tickAlarms(nowMs: Long) {
        _state.update { current ->
            val updated = AlarmQueue.tick(current.alarms, nowMs)
            val ringing = AlarmQueue.nextActiveAlarm(updated)?.takeIf { it.state == AlarmState.Ringing }
            current.copy(alarms = updated, ringingAlarmModal = ringing ?: current.ringingAlarmModal)
        }
        if (_state.value.isCoreReady) {
            dispatchCoreIntentAsync("reminder_tick", JSONObject().apply { put("now_ms", nowMs) })
        }
    }

    fun openAlarmModal(alarmId: String) {
        val found = _state.value.alarms.find { it.id == alarmId }
        _state.update { it.copy(ringingAlarmModal = found) }
    }

    fun dismissAlarmModal() {
        _state.update { it.copy(ringingAlarmModal = null) }
    }

    fun acknowledgeAlarm(alarmId: String) {
        _state.update { current ->
            val updated = AlarmQueue.acknowledge(current.alarms, alarmId)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
        dispatchCoreIntentAsync("reminder_ack", JSONObject().apply { put("id", alarmId) })
    }

    fun snoozeAlarm(alarmId: String, nowMs: Long = System.currentTimeMillis()) {
        _state.update { current ->
            val updated = AlarmQueue.snooze(current.alarms, alarmId, nowMs)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
        dispatchCoreIntentAsync(
            "reminder_snooze",
            JSONObject().apply {
                put("id", alarmId)
                put("now_ms", nowMs)
            }
        )
    }

    fun cancelAlarm(alarmId: String) {
        _state.update { current ->
            val updated = AlarmQueue.cancel(current.alarms, alarmId)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
        dispatchCoreIntentAsync("reminder_cancel", JSONObject().apply { put("id", alarmId) })
    }

    fun registerDevice(
        device: APRegisteredDevice,
        primary: APRelayEndpoint,
        secondary: APRelayEndpoint?,
        mode: RegistrationMode = RegistrationMode.R1NewAccount
    ) {
        _state.update { current ->
            current.copy(
                isRegistered = true,
                activeTab = APMainTab.Chats,
                devices = listOf(device) + current.devices.filterNot { it.deviceIdHex == device.deviceIdHex },
                primaryRelay = primary,
                secondaryRelay = secondary ?: current.secondaryRelay,
                diagnostics = current.diagnostics.copy(
                    mitmMismatchMessage = null,
                    keystoreFailureReason = null
                )
            )
        }
        dispatchCoreIntentAsync(
            "save_app_settings",
            JSONObject().apply {
                put("registration_mode", if (mode == RegistrationMode.R1NewAccount) "r1_new_account" else "r2_add_device")
                put("device_id_hex", device.deviceIdHex)
                put("device_name", device.name)
                put("primary_relay_host", primary.hostPort)
                put("primary_relay_pin_hex", primary.pinnedServiceKeyX25519Hex)
                if (secondary != null) {
                    put("secondary_relay_host", secondary.hostPort)
                    put("secondary_relay_pin_hex", secondary.pinnedServiceKeyX25519Hex)
                }
            }
        )
    }

    fun revokeDevice(deviceIdHex: String) {
        _state.update { current ->
            current.copy(devices = current.devices.filterNot { it.deviceIdHex == deviceIdHex })
        }
    }

    /**
     * Bezpecne smazani zarizeni (crypto-shred DB + odpojeni + zamknuti :totp + smazani HW klicu).
     * Volano vyhradne po potvrzovacim modalu nebo z Kroku 5 Zero-Brick migrace Telefon A -> Telefon B.
     */
    fun wipeDevice(onCleanupHardwareKeys: (() -> Unit)? = null) {
        totpAutoLock.lockNow()
        scope.launch {
            try {
                corePort?.wipeDevice()
                onCleanupHardwareKeys?.invoke()
            } catch (_: Throwable) {
            }
            _state.value = APChatUiState(
                isRegistered = false,
                toastMessage = "Zařízení bylo bezpečně smazáno (wipeDevice dokončen)"
            )
        }
    }

    fun showToast(message: String) {
        _state.update { it.copy(toastMessage = message) }
    }

    fun clearToast() {
        _state.update { it.copy(toastMessage = null) }
    }

    companion object {
        private const val CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

        /** Normalizuje rucni/QR vstup pozvanky na kanonicky 41zn. Crockford Base32 retezec. */
        fun normalizeCrockfordBase32Token(raw: String): String {
            val payload = raw.trim()
                .removePrefix("apchat://invite/v2/")
                .removePrefix("APCHAT://INVITE/V2/")
                .uppercase()
                .replace("-", "")
                .replace(" ", "")
                .replace("O", "0")
                .replace("I", "1")
                .replace("L", "1")
            return payload.filter { it in CROCKFORD_ALPHABET }
        }

        fun formatCrockfordBase32Grouped(token41: String): String =
            token41.chunked(5).joinToString("-")

        private fun generateLocalBase32Token41(): String {
            val rng = java.security.SecureRandom()
            val sb = StringBuilder(41)
            repeat(41) {
                sb.append(CROCKFORD_ALPHABET[rng.nextInt(CROCKFORD_ALPHABET.length)])
            }
            return sb.toString()
        }

        private fun deriveDeterministicPreviewSafetyHex(token41: String): String {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            val digest = md.digest(("apchat-safety/v2:" + token41).toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}

private fun defaultContacts(): List<APContact> = listOf(
    APContact(
        id = "c-eva",
        displayName = "Eva Nováková",
        nickname = "@eva",
        company = "Nordic Lab",
        email = "eva@example.invalid",
        phone = "+420 601 000 101",
        presence = APPresenceMark.Online,
        safetyCode64Hex = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
        customAttributes = mapOf("Oddělení" to "Kryptografie", "Kancelář" to "3B")
    ),
    APContact(
        id = "c-tomas",
        displayName = "Tomáš Dvořák",
        nickname = "@tomas",
        company = "Studio AP",
        email = "tomas@example.invalid",
        presence = APPresenceMark.Sleep,
        safetyCode64Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ),
    APContact(
        id = "c-klara",
        displayName = "Klára Svobodová",
        nickname = "@klara",
        presence = APPresenceMark.Offline,
        lastSeen = "včera 21:14",
        safetyCode64Hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    )
)

private fun defaultConversations(): List<APConversation> = listOf(
    APConversation(
        id = "conv-eva",
        title = "Eva Nováková",
        presence = APPresenceMark.Online,
        lastMessagePreview = "Pošlu ti krátké testovací video z labu.",
        lastMessageTime = "14:22",
        unreadCount = 1
    ),
    APConversation(
        id = "conv-team",
        title = "AP Core Tým",
        isGroup = true,
        presence = APPresenceMark.Online,
        lastMessagePreview = "Tomáš: Sdílený scratch-pad aktualizován.",
        lastMessageTime = "13:05",
        unreadCount = 0,
        members = listOf(
            APGroupMember("self", "Já", isAdmin = true),
            APGroupMember("c-eva", "Eva Nováková", isAdmin = true),
            APGroupMember("c-tomas", "Tomáš Dvořák", isAdmin = false)
        )
    )
)

private fun defaultMessages(): List<APMessage> = listOf(
    APMessage(
        id = "m-1",
        conversationId = "conv-eva",
        senderName = "Eva Nováková",
        text = "Ahoj, krátké video z testu je připravené.",
        timestampLabel = "14:21",
        isOutgoing = false,
        delivered = true,
        attachment = APAttachmentPreview(
            filename = "demo_lab_clip.mp4",
            sizeBytes = 3_400_000L,
            isVideo = true,
            verifiedSha256 = true,
            exifStripped = true,
            savedToPrivateStorage = true
        )
    ),
    APMessage(
        id = "m-2",
        conversationId = "conv-eva",
        senderName = null,
        text = "Super, právě odesílám zpětnou vazbu (čeká na doručení).",
        timestampLabel = "14:22",
        isOutgoing = true,
        delivered = false
    )
)

private fun defaultNotes(): List<APNotePad> = listOf(
    APNotePad(
        id = "note-self-1",
        scopeConversationId = null,
        title = "Poznámky k revizi protokolu",
        body = "- Ověřit X25519 piny primárního a sekundárního relay\n- Zkontrolovat 90s auto-lock TOTP",
        updatedLabel = "dnes 11:40",
        isChecklist = true
    ),
    APNotePad(
        id = "note-shared-1",
        scopeConversationId = "conv-team",
        title = "Release checklist v2",
        body = "1. ABI parita Android / Apple\n2. Fyzická izolace :totp procesu",
        updatedLabel = "dnes 13:05",
        revisionCount = 4,
        hasConcurrentConflict = true
    )
)

private fun defaultAlarms(): List<APAlarmRecord> = listOf(
    APAlarmRecord(
        id = "alm-1",
        title = "Stand-up APChat",
        fireAtMs = System.currentTimeMillis() + 45L * 60L * 1000L,
        repeatWeekdaysMask = 0b0010101, // Po · St · Pá
        state = AlarmState.Accepted
    )
)

private fun defaultDevices(): List<APRegisteredDevice> = listOf(
    APRegisteredDevice(
        deviceIdHex = "4d8f2a9c1104be7e3f9a1c02887766554433221100ffeeddccbbaa9988776655",
        name = "Pixel 9 Pro (toto zařízení)",
        platform = "Android 15 · StrongBox",
        isCurrentDevice = true,
        lastActiveLabel = "aktivní právě teď"
    ),
    APRegisteredDevice(
        deviceIdHex = "91ab44cd7788eeff00112233445566778899aabbccddeeff0011223344556677",
        name = "Workstation Linux",
        platform = "Linux x86_64",
        isCurrentDevice = false,
        lastActiveLabel = "před 2 h"
    )
)
