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
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Oddeleny stav globalni viditelnosti:
 * Prepnutim `isSleep` ze stavu `Skryty` (`isInvisible == true`) se uzivatel NIKDY neodhali!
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

    /** Kanonicka hodnota pole `state` pro `apchat_v2_dispatch_intent("set_presence", ...)`. */
    fun toCorePresenceStateName(): String = when {
        isInvisible -> "invisible"
        isSleep -> "sleep"
        else -> "online"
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
 * `id` odpovida 32hex `reminder_id` v `apchat_c_v2.cpp`; `repeatWeekdaysMask`: bity 0..6 = Po..Ne.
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
            val bit = 1 shl (candidate.dayOfWeek.value - 1)
            if ((mask and bit) != 0) {
                return candidate.toInstant().toEpochMilli()
            }
        }
        return currentFireAtMs
    }
}

/**
 * Kontakt sjednoceny s `contactJson` v `apchat_c_v2.cpp` (`user_fp` 64 hex, `visibility`, `custom_attrs`,
 * plny 64-hex `safety_code_hex` i formatovany `safety_code_formatted`).
 */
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
    val safetyCodeFormatted: String = "",
    val signingPublicKeyHex: String = "",
    val customAttributes: Map<String, String> = emptyMap()
) {
    val userFpHex: String
        get() = normalizeOrDeriveHex(id, byteLen = 32)

    fun displaySafetyCode(): String =
        safetyCodeFormatted.ifBlank {
            safetyCode64Hex.ifBlank { "0".repeat(64) }.chunked(4).joinToString(" ")
        }
}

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
    val peerUserFp: String = "",
    val presence: APPresenceMark = APPresenceMark.Online,
    val lastMessagePreview: String = "",
    val lastMessageTime: String = "",
    val unreadCount: Int = 0,
    val mutedUntilLabel: String? = null,
    val keyChangedWarning: Boolean = false,
    val members: List<APGroupMember> = emptyList()
) {
    val convIdHex: String
        get() = normalizeOrDeriveHex(id, byteLen = 16)
}

data class APNotePad(
    val id: String,
    val scopeConversationId: String?, // null == Pisu sam sobe (.self)
    val title: String,
    val body: String,
    val updatedLabel: String,
    val isChecklist: Boolean = false,
    val revisionCount: Int = 1,
    val hasConcurrentConflict: Boolean = false
) {
    val padIdHex: String
        get() = normalizeOrDeriveHex(id, byteLen = 16)
}

data class APRegisteredDevice(
    val deviceIdHex: String,
    val name: String,
    val platform: String,
    val isCurrentDevice: Boolean,
    val keyAlgorithm: String = "ECDSA P-256 + ECDH P-256 (Android Keystore)",
    val lastActiveLabel: String
)

data class APRelayEndpoint(
    val roleLabel: String, // "Primarni" | "Sekundarni (Active-Passive)"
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
 * 6stavova produkcni diagnosticka brana APChat:
 * 1. DNS/offline (`isOffline`)
 * 2. Nezaviratelny MITM `pin_mismatch_mitm` banner (`mitmMismatchMessage` — cerveny banner BEZ tlacitka Ignorovat!)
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
    val isPinMismatchMitmActive: Boolean
        get() = !mitmMismatchMessage.isNullOrBlank()

    fun hasAnyAlert(nowMs: Long = System.currentTimeMillis()): Boolean =
        isOffline ||
            isPinMismatchMitmActive ||
            totpLockoutUntilMs > nowMs ||
            secondaryFailoverActive ||
            !keystoreFailureReason.isNullOrBlank() ||
            !storageErrorReason.isNullOrBlank()
}

data class APInviteSession(
    val inviteId: String,
    val handleHex: String = "",
    val boxAHex: String = "",
    val base32Token41: String,
    val qrPayload: String,
    val peerUserFpHex: String = "",
    val safetyCode64Hex: String = "",
    val safetyCodeFormatted: String = "",
    val peerDisplayName: String = "",
    val createdAtMs: Long = System.currentTimeMillis(),
    val expiresAtMs: Long = System.currentTimeMillis() + INVITE_TTL_MS,
    val awaitSafetyConfirm: Boolean = false
) {
    fun displaySafetyCode(): String =
        safetyCodeFormatted.ifBlank {
            safetyCode64Hex.chunked(4).joinToString(" ")
        }

    companion object {
        const val INVITE_TTL_MS: Long = 5L * 60L * 1000L // 5 minut
    }
}

data class APCallState(
    val callId: String,
    val conversationId: String = "",
    val peerId: String,
    val peerName: String,
    val mode: String = "voice_opus", // voice_opus | music_pcm48k
    val videoEnabled: Boolean = false,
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
    fun openWithHardwareKeys(
        configJsonUtf8: ByteArray,
        keystoreAdapter: AndroidKeystoreAdapter?
    ): Boolean = open(configJsonUtf8)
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
    val selfDeviceIdHex: String = "",
    val selfUserFpHex: String = "",
    val selfConversationIdHex: String = "",
    val activeTab: APMainTab = APMainTab.Chats,
    val palette: APColorPalette = APColorPalette.Terracotta,
    val themeMode: APThemeMode = APThemeMode.Dark,
    val wallpaperKind: APWallpaperKind = APWallpaperKind.Outline,
    val surfaceAlpha: Float = APThemeSpec.DEFAULT_SURFACE_ALPHA,
    val exifStrip: Boolean = true,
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
    val totpStatus: TotpEnclaveStatusSnapshot = TotpEnclaveStatusSnapshot(),
    val diagnostics: APDiagnosticsState = APDiagnosticsState(),
    val ringingAlarmModal: APAlarmRecord? = null,
    val toastMessage: String? = null
) {
    val nextActiveAlarm: APAlarmRecord?
        get() = AlarmQueue.nextActiveAlarm(alarms)

    companion object {
        fun previewState(): APChatUiState = APChatUiState(
            isRegistered = true,
            selfDeviceIdHex = "4d8f2a9c1104be7e3f9a1c02887766554433221100ffeeddccbbaa9988776655",
            selfUserFpHex = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
            selfConversationIdHex = "00112233445566778899aabbccddeeff",
            contacts = defaultContacts(),
            conversations = defaultConversations(),
            messages = defaultMessages(),
            notes = defaultNotes(),
            alarms = defaultAlarms(),
            devices = defaultDevices(),
            primaryRelay = APRelayEndpoint(
                roleLabel = "Primární",
                hostPort = "relay.example.test:443",
                pinnedServiceKeyX25519Hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
            ),
            secondaryRelay = APRelayEndpoint(
                roleLabel = "Sekundární (Active-Passive)",
                hostPort = "relay2.example.test:443",
                pinnedServiceKeyX25519Hex = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
            )
        )
    }
}

class APChatViewModel(
    private val corePort: APChatCorePort? = null,
    private val totpStatusPort: TotpEnclaveStatusPort? = null,
    usePreviewData: Boolean = false,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val keystoreAdapter: AndroidKeystoreAdapter? = null
) {
    private val _state = MutableStateFlow(
        if (usePreviewData) APChatUiState.previewState() else APChatUiState()
    )
    val state: StateFlow<APChatUiState> = _state.asStateFlow()

    private val wakeCoalescer = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)

    /**
     * Asynchronne otevre a spusti nativni jadro APChat (`openWithHardwareKeys` + `start`) na `Dispatchers.IO`.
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
                val opened = port.openWithHardwareKeys(configBytes, keystoreAdapter)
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
            } catch (e: SecurityException) {
                reportKeystoreFailure(
                    e.message ?: "Fail-closed: zařízení neposkytuje hardwarový Android Keystore P-256."
                )
                _state.update { it.copy(isCoreStarting = false, isCoreReady = false) }
            } catch (e: Throwable) {
                captureCoreError(port, e.message ?: "Neočekávaná chyba startu jádra")
                _state.update { it.copy(isCoreStarting = false, isCoreReady = false) }
            } finally {
                Arrays.fill(keyCopy, 0.toByte())
                configBytes?.let { Arrays.fill(it, 0.toByte()) }
            }
        }
    }

    fun refreshTotpEnclaveStatus() {
        val statusPort = totpStatusPort ?: return
        scope.launch {
            try {
                val snap = statusPort.getStatus()
                val remSec = snap.remainingLockoutSec()
                _state.update { cur ->
                    cur.copy(
                        totpStatus = snap,
                        diagnostics = if (remSec > 0) {
                            cur.diagnostics.copy(totpLockoutUntilMs = snap.lockoutUntilMs)
                        } else {
                            cur.diagnostics
                        }
                    )
                }
            } catch (_: Throwable) {
            }
        }
    }

    fun lockTotpEnclave() {
        val statusPort = totpStatusPort ?: return
        scope.launch {
            try {
                statusPort.lockVault()
                val snap = statusPort.getStatus()
                _state.update { it.copy(totpStatus = snap) }
            } catch (_: Throwable) {
            }
        }
    }

    fun onCoreWake() {
        val port = corePort ?: return
        if (!wakeCoalescer.compareAndSet(false, true)) return
        scope.launch {
            wakeCoalescer.set(false)
            try {
                val raw = port.drainEvents(64)
                if (raw != null && raw.isNotEmpty()) {
                    val json = String(raw, Charsets.UTF_8)
                    processDrainedEventsJson(json, port)
                }
            } catch (_: Throwable) {
            }
        }
    }

    internal fun processDrainedEventsJson(eventsJson: String, port: APChatCorePort? = corePort) {
        val trimmed = eventsJson.trim()
        if (trimmed.isEmpty() || trimmed == "[]") return
        var needsSnapshotRefresh = false
        try {
            val arr = JSONArray(trimmed)
            for (i in 0 until arr.length()) {
                val ev = arr.optJSONObject(i) ?: continue
                // apchat_c_v2.cpp emituje pole "event" (s podporou "type" pro diagnosticke obaly).
                val evName = ev.optString("event").ifBlank { ev.optString("type") }.lowercase()
                when {
                    evName == "pin_mismatch_mitm" ||
                        evName == "mitm_pin_mismatch" ||
                        evName == "relay_pin_mismatch" ||
                        evName == "service_key_mismatch" -> {
                        val host = ev.optString(
                            "relay",
                            ev.optString("host", _state.value.primaryRelay.hostPort)
                        ).ifBlank { "relay" }
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    mitmMismatchMessage = "X25519 service_key serveru $host neodpovídá připnutému pinu (pin_mismatch_mitm). Spojení bylo trvale zablokováno."
                                )
                            )
                        }
                    }
                    evName == "relay_failover" || evName == "secondary_failover_active" -> {
                        val active = ev.optBoolean("active", true)
                        val host = ev.optString(
                            "relay",
                            ev.optString("host", _state.value.secondaryRelay.hostPort)
                        )
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    secondaryFailoverActive = active,
                                    secondaryFailoverHost = host
                                )
                            )
                        }
                    }
                    evName == "network_offline" || evName == "dns_error" -> {
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    isOffline = true,
                                    offlineDetail = ev.optString("detail", "Síť nebo DNS není dostupná.")
                                )
                            )
                        }
                    }
                    evName == "network_online" || evName == "relay_connected" -> {
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    isOffline = false,
                                    offlineDetail = ""
                                )
                            )
                        }
                    }
                    evName == "storage_error" || evName == "db_corrupt" || evName == "disk_full" -> {
                        _state.update { cur ->
                            cur.copy(
                                diagnostics = cur.diagnostics.copy(
                                    storageErrorReason = ev.optString(
                                        "detail",
                                        ev.optString(
                                            "message",
                                            "Úložiště je plné nebo lokální šifrovaná databáze je poškozená."
                                        )
                                    )
                                )
                            )
                        }
                    }
                    evName == "totp_lockout" -> {
                        val retryAfter = ev.optInt("retry_after_sec", 30)
                        reportTotpLockout(retryAfter)
                    }
                    evName == "presence_changed" -> {
                        val stateStr = ev.optString("state").lowercase()
                        _state.update { cur ->
                            val nextVis = when (stateStr) {
                                "invisible" -> cur.visibility.copy(isInvisible = true)
                                "sleep" -> cur.visibility.copy(isInvisible = false, isSleep = true)
                                "online" -> cur.visibility.copy(isInvisible = false, isSleep = false)
                                else -> cur.visibility
                            }
                            cur.copy(visibility = nextVis)
                        }
                    }
                    evName == "invite_updated" || evName.startsWith("invite_") -> {
                        val handleHex = ev.optString("handle_hex", ev.optString("invite_id", ""))
                        val safetyHex = ev.optString("safety_code_hex", ev.optString("safety_code", ""))
                        val safetyFmt = ev.optString("safety_code_formatted", "")
                        val peerFp = ev.optString("peer_user_fp", "")
                        val peerName = ev.optString("peer_name", "")
                        val inviteState = ev.optString("state", "").lowercase()
                        if (inviteState == "cancelled" || inviteState == "rejected" || inviteState == "completed") {
                            _state.update { it.copy(activeInvite = null) }
                        } else if (safetyHex.isNotBlank() || safetyFmt.isNotBlank()) {
                            _state.update { cur ->
                                val base = cur.activeInvite ?: APInviteSession(
                                    inviteId = handleHex.ifBlank { "inv-${System.currentTimeMillis()}" },
                                    handleHex = handleHex,
                                    base32Token41 = ev.optString("code", ""),
                                    qrPayload = ev.optString("qr_payload", "")
                                )
                                val resolvedHex = safetyHex.ifBlank {
                                    safetyFmt.filter { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }.lowercase()
                                }
                                cur.copy(
                                    activeInvite = base.copy(
                                        inviteId = handleHex.ifBlank { base.inviteId },
                                        handleHex = handleHex.ifBlank { base.handleHex },
                                        peerUserFpHex = peerFp.ifBlank { base.peerUserFpHex },
                                        safetyCode64Hex = resolvedHex.ifBlank { base.safetyCode64Hex },
                                        safetyCodeFormatted = safetyFmt.ifBlank { base.safetyCodeFormatted },
                                        peerDisplayName = peerName.ifBlank { base.peerDisplayName },
                                        awaitSafetyConfirm = true
                                    )
                                )
                            }
                        }
                        needsSnapshotRefresh = true
                    }
                    evName == "message_added" -> {
                        val convId = ev.optString("conversation_id", ev.optString("conv_id"))
                        val txt = ev.optString("text")
                        val seq = ev.optLong("seq", System.currentTimeMillis())
                        val own = ev.optBoolean("own", false)
                        val sentAt = ev.optLong("sent_at_ms", System.currentTimeMillis())
                        if (convId.isNotBlank() && txt.isNotBlank()) {
                            val msgId = "$convId:$seq"
                            val timeLabel = formatTimestampMs(sentAt)
                            _state.update { cur ->
                                if (cur.messages.any { it.id == msgId }) {
                                    cur
                                } else {
                                    cur.copy(
                                        messages = cur.messages + APMessage(
                                            id = msgId,
                                            conversationId = convId,
                                            senderName = null,
                                            text = txt,
                                            timestampLabel = timeLabel,
                                            isOutgoing = own,
                                            delivered = true
                                        )
                                    )
                                }
                            }
                        }
                        needsSnapshotRefresh = true
                    }
                    evName == "scratchpad_updated" ||
                        evName == "conversation_updated" ||
                        evName == "contact_updated" ||
                        evName == "group_updated" -> {
                        needsSnapshotRefresh = true
                    }
                    evName.startsWith("call_") -> {
                        if (evName == "call_ended" || evName == "call_hangup") {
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
        if (needsSnapshotRefresh && port != null) {
            refreshSnapshotsLocked(port)
        }
    }

    private fun refreshSnapshotsLocked(port: APChatCorePort) {
        // 1. self (`device_id`, `user_fp`, `self_conversation_id`, `presence`)
        var resolvedSelfConvId = _state.value.selfConversationIdHex
        port.snapshot("self")?.let { raw ->
            try {
                val obj = JSONObject(String(raw, Charsets.UTF_8))
                val deviceId = obj.optString("device_id", obj.optString("device_id_hex"))
                val userFp = obj.optString("user_fp")
                val selfConv = obj.optString("self_conversation_id")
                if (selfConv.isNotBlank()) {
                    resolvedSelfConvId = selfConv
                }
                val presObj = obj.optJSONObject("presence")
                val presState = presObj?.optString("state")?.lowercase().orEmpty()
                _state.update { cur ->
                    cur.copy(
                        selfDeviceIdHex = deviceId.ifBlank { cur.selfDeviceIdHex },
                        selfUserFpHex = userFp.ifBlank { cur.selfUserFpHex },
                        selfConversationIdHex = selfConv.ifBlank { cur.selfConversationIdHex },
                        isRegistered = cur.isRegistered ||
                            obj.optBoolean("registered", false) ||
                            (userFp.length == 64 && userFp.any { it != '0' }),
                        visibility = when (presState) {
                            "invisible" -> cur.visibility.copy(isInvisible = true)
                            "sleep" -> cur.visibility.copy(isInvisible = false, isSleep = true)
                            "online" -> cur.visibility.copy(isInvisible = false, isSleep = false)
                            else -> cur.visibility
                        }
                    )
                }
            } catch (_: Exception) {
            }
        }

        // 2. app_settings (`is_invisible`, `is_sleep`, `theme_mode`, `palette`, `wallpaper`, `surface_alpha`, `exif_strip`)
        port.snapshot("app_settings")?.let { raw ->
            try {
                val obj = JSONObject(String(raw, Charsets.UTF_8))
                val paletteId = obj.optString("palette")
                val themeModeStr = obj.optString("theme_mode")
                val wallpaperStr = obj.optString("wallpaper")
                val alphaVal = obj.optDouble("surface_alpha", Double.NaN)
                val isInv = if (obj.has("is_invisible")) obj.optBoolean("is_invisible") else null
                val isSlp = if (obj.has("is_sleep")) obj.optBoolean("is_sleep") else null
                val exif = if (obj.has("exif_strip")) obj.optBoolean("exif_strip", true) else null
                _state.update { cur ->
                    val nextMode = when (themeModeStr) {
                        "light" -> APThemeMode.Light
                        "dark" -> APThemeMode.Dark
                        else -> cur.themeMode
                    }
                    cur.copy(
                        palette = APColorPalette.entries.find { it.id == paletteId } ?: cur.palette,
                        themeMode = nextMode,
                        wallpaperKind = APWallpaperKind.entries.find {
                            it.name.equals(wallpaperStr, ignoreCase = true)
                        } ?: cur.wallpaperKind,
                        surfaceAlpha = if (!alphaVal.isNaN()) {
                            APThemeSpec.clampSurfaceAlpha(alphaVal.toFloat(), nextMode == APThemeMode.Dark)
                        } else {
                            cur.surfaceAlpha
                        },
                        exifStrip = exif ?: cur.exifStrip,
                        visibility = cur.visibility.copy(
                            isInvisible = isInv ?: cur.visibility.isInvisible,
                            isSleep = isSlp ?: cur.visibility.isSleep
                        )
                    )
                }
            } catch (_: Exception) {
            }
        }

        // 3. custom_attr_defs (`attr_key`, `label`)
        port.snapshot("custom_attr_defs")?.let { raw ->
            try {
                val arr = JSONArray(String(raw, Charsets.UTF_8))
                val labels = ArrayList<String>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val label = o.optString("label").ifBlank { o.optString("attr_key") }
                    if (label.isNotBlank()) labels.add(label)
                }
                if (labels.isNotEmpty()) {
                    _state.update { it.copy(customAttrSchema = labels) }
                }
            } catch (_: Exception) {
            }
        }

        // 4. contacts (`user_fp`, `display_name`, `visibility`, `custom_attrs`)
        port.snapshot("contacts")?.let { raw ->
            try {
                val arr = JSONArray(String(raw, Charsets.UTF_8))
                val list = ArrayList<APContact>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val userFp = o.optString("user_fp").ifBlank { o.optString("id") }
                    if (userFp.isBlank()) continue
                    val visStr = o.optString("visibility", "visible").lowercase()
                    val visibleToContact = if (o.has("visibility")) {
                        visStr != "hidden" && visStr != "invisible" && visStr != "blocked"
                    } else {
                        o.optBoolean("visible_to_contact", true)
                    }
                    val attrsMap = LinkedHashMap<String, String>()
                    o.optJSONObject("custom_attrs")?.let { attrsObj ->
                        val keys = attrsObj.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            attrsMap[k] = attrsObj.optString(k, "")
                        }
                    }
                    val lastSeenMs = o.optLong("last_seen_ms", 0L)
                    val lastSeenLabel = if (lastSeenMs > 0L) {
                        formatTimestampMs(lastSeenMs)
                    } else {
                        o.optString("last_seen").ifBlank { null }
                    }
                    val safetyHex = o.optString("safety_code_hex").ifBlank { userFp }
                    list.add(
                        APContact(
                            id = userFp,
                            displayName = o.optString("display_name", o.optString("name")).ifBlank {
                                userFp.take(12)
                            },
                            nickname = o.optString("nickname"),
                            company = o.optString("company"),
                            email = o.optString("email"),
                            phone = o.optString("phone"),
                            presence = parsePresence(o.optString("presence")),
                            lastSeen = lastSeenLabel,
                            visibleToContact = visibleToContact,
                            isBlocked = o.optBoolean("blocked", false),
                            keyVerified = o.optBoolean("key_verified", false),
                            safetyCode64Hex = safetyHex,
                            safetyCodeFormatted = o.optString("safety_code_formatted"),
                            signingPublicKeyHex = o.optString("signing_public_key"),
                            customAttributes = attrsMap
                        )
                    )
                }
                _state.update { it.copy(contacts = list) }
            } catch (_: Exception) {
            }
        }

        // 5. groups (`group_id`, `name`, `members`)
        val groupMembersByConv = HashMap<String, List<APGroupMember>>()
        port.snapshot("groups")?.let { raw ->
            try {
                val arr = JSONArray(String(raw, Charsets.UTF_8))
                val contactsById = _state.value.contacts.associateBy { it.id }
                for (i in 0 until arr.length()) {
                    val g = arr.optJSONObject(i) ?: continue
                    val gid = g.optString("group_id")
                    val mArr = g.optJSONArray("members") ?: JSONArray()
                    val members = ArrayList<APGroupMember>(mArr.length())
                    for (j in 0 until mArr.length()) {
                        val m = mArr.optJSONObject(j) ?: continue
                        val fp = m.optString("user_fp")
                        val name = contactsById[fp]?.displayName ?: fp.take(12)
                        members.add(
                            APGroupMember(
                                contactId = fp,
                                displayName = name,
                                isAdmin = m.optString("role").equals("admin", ignoreCase = true)
                            )
                        )
                    }
                    if (gid.isNotBlank()) {
                        groupMembersByConv[gid] = members
                    }
                }
            } catch (_: Exception) {
            }
        }

        // 6. conversations (`conversation_id` / `conv_id`, `kind`, `muted_until_ms`, `peer_user_fp`)
        val loadedConversations = ArrayList<APConversation>()
        port.snapshot("conversations")?.let { raw ->
            try {
                val arr = JSONArray(String(raw, Charsets.UTF_8))
                val nowMs = System.currentTimeMillis()
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val convId = o.optString("conversation_id")
                        .ifBlank { o.optString("conv_id", o.optString("id")) }
                    if (convId.isBlank()) continue
                    val kind = o.optString("kind").lowercase()
                    if (kind == "self" || (resolvedSelfConvId.isNotBlank() && convId == resolvedSelfConvId)) {
                        continue
                    }
                    val isGroup = kind == "group" || o.optBoolean("is_group", false)
                    val mutedUntilMs = o.optLong("muted_until_ms", 0L)
                    val mutedLabel = when {
                        mutedUntilMs > nowMs -> formatTimestampMs(mutedUntilMs)
                        else -> o.optString("muted_until").ifBlank { null }
                    }
                    val lastSentMs = o.optLong("last_sent_at_ms", 0L)
                    val lastTime = if (lastSentMs > 0L) {
                        formatTimestampMs(lastSentMs)
                    } else {
                        o.optString("last_message_time")
                    }
                    val peerFp = o.optString("peer_user_fp")
                    val peerContact = _state.value.contacts.find { it.id == peerFp }
                    loadedConversations.add(
                        APConversation(
                            id = convId,
                            title = o.optString("title").ifBlank {
                                peerContact?.displayName ?: convId.take(12)
                            },
                            isGroup = isGroup,
                            peerUserFp = peerFp,
                            presence = peerContact?.presence ?: parsePresence(o.optString("presence")),
                            lastMessagePreview = o.optString("last_message_preview"),
                            lastMessageTime = lastTime,
                            unreadCount = o.optInt("unread_count", 0),
                            mutedUntilLabel = mutedLabel,
                            keyChangedWarning = peerContact?.let { !it.keyVerified }
                                ?: o.optBoolean("key_changed", false),
                            members = groupMembersByConv[convId].orEmpty()
                        )
                    )
                }
                _state.update { it.copy(conversations = loadedConversations) }
            } catch (_: Exception) {
            }
        }

        // 7. history & scratchpads pro konverzace + .self
        if (loadedConversations.isNotEmpty() || resolvedSelfConvId.isNotBlank()) {
            val allMessages = ArrayList<APMessage>()
            val allPads = ArrayList<APNotePad>()

            val convIdsForPads = buildList {
                if (resolvedSelfConvId.length == 32) add(resolvedSelfConvId to true)
                loadedConversations.forEach { conv ->
                    if (conv.id.length == 32) add(conv.id to false)
                }
            }

            loadedConversations.forEach { conv ->
                if (conv.id.length == 32) {
                    val histParams = JSONObject().apply {
                        put("conversation_id", conv.id)
                        put("limit", 50)
                    }.toString().toByteArray(Charsets.UTF_8)
                    port.snapshot("history", histParams)?.let { raw ->
                        try {
                            val page = JSONObject(String(raw, Charsets.UTF_8))
                            val mArr = page.optJSONArray("messages") ?: JSONArray()
                            for (i in 0 until mArr.length()) {
                                val m = mArr.optJSONObject(i) ?: continue
                                val txt = m.optString("text")
                                if (txt.isBlank()) continue
                                val originDev = m.optString("origin_device_id")
                                val seq = m.optLong("seq", i.toLong())
                                val sentAt = m.optLong("sent_at_ms", 0L)
                                val isOut = _state.value.selfDeviceIdHex.isNotBlank() &&
                                    originDev.equals(_state.value.selfDeviceIdHex, ignoreCase = true)
                                allMessages.add(
                                    APMessage(
                                        id = "${conv.id}:$originDev:$seq",
                                        conversationId = conv.id,
                                        senderName = if (isOut) null else originDev.take(8),
                                        text = txt,
                                        timestampLabel = if (sentAt > 0L) formatTimestampMs(sentAt) else "",
                                        isOutgoing = isOut,
                                        delivered = true
                                    )
                                )
                            }
                        } catch (_: Exception) {
                        }
                    }
                }
            }
            if (allMessages.isNotEmpty()) {
                _state.update { it.copy(messages = allMessages) }
            }

            convIdsForPads.forEach { (cid, isSelf) ->
                val padParams = JSONObject().apply {
                    put("conversation_id", cid)
                }.toString().toByteArray(Charsets.UTF_8)
                port.snapshot("scratchpads", padParams)?.let { raw ->
                    try {
                        val pArr = JSONArray(String(raw, Charsets.UTF_8))
                        for (i in 0 until pArr.length()) {
                            val p = pArr.optJSONObject(i) ?: continue
                            if (p.optBoolean("deleted", false)) continue
                            val padId = p.optString("pad_id")
                            if (padId.isBlank()) continue
                            val updatedAt = p.optLong("updated_at_ms", 0L)
                            allPads.add(
                                APNotePad(
                                    id = padId,
                                    scopeConversationId = if (isSelf) null else cid,
                                    title = p.optString("title"),
                                    body = p.optString("text"),
                                    updatedLabel = if (updatedAt > 0L) formatTimestampMs(updatedAt) else "",
                                    revisionCount = p.optInt("counter", 1).coerceAtLeast(1)
                                )
                            )
                        }
                    } catch (_: Exception) {
                    }
                }
            }
            if (allPads.isNotEmpty()) {
                _state.update { it.copy(notes = allPads) }
            }
        }

        // 8. reminders (`{"reminders":[...],"next_active_reminder":...}` v apchat_c_v2.cpp)
        port.snapshot("reminders")?.let { raw ->
            try {
                val str = String(raw, Charsets.UTF_8).trim()
                val arr = if (str.startsWith("{")) {
                    JSONObject(str).optJSONArray("reminders") ?: JSONArray()
                } else {
                    JSONArray(str)
                }
                val list = ArrayList<APAlarmRecord>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val rid = o.optString("reminder_id").ifBlank { o.optString("id") }
                    if (rid.isBlank()) continue
                    list.add(
                        APAlarmRecord(
                            id = rid,
                            title = o.optString("text", o.optString("title", "Připomenutí")),
                            fireAtMs = o.optLong("fire_at_ms", System.currentTimeMillis()),
                            repeatWeekdaysMask = o.optInt("repeat_weekdays_mask", 0),
                            state = when (o.optString("state").lowercase()) {
                                "ringing" -> AlarmState.Ringing
                                "acknowledged", "acked" -> AlarmState.Acknowledged
                                "cancelled", "declined" -> AlarmState.Cancelled
                                else -> AlarmState.Accepted
                            },
                            conversationId = o.optString("conversation_id")
                                .ifBlank { o.optString("conv_id") }
                                .ifBlank { null }
                        )
                    )
                }
                _state.update { it.copy(alarms = list) }
            } catch (_: Exception) {
            }
        }

        // 9. call_state (`call_id`, `conversation_id`, `audio_profile`, `video_enabled`, `state`)
        port.snapshot("call_state")?.let { raw ->
            try {
                val o = JSONObject(String(raw, Charsets.UTF_8))
                val callState = o.optString("state", "idle").lowercase()
                val callId = if (o.isNull("call_id")) "" else o.optString("call_id")
                if (callId.isNotBlank() && callState != "idle" && callState != "ended") {
                    val convId = o.optString("conversation_id", o.optString("conv_id"))
                    val convTitle = _state.value.conversations.find { it.id == convId }?.title ?: "Hovor"
                    _state.update {
                        it.copy(
                            activeCall = APCallState(
                                callId = callId,
                                conversationId = convId,
                                peerId = o.optString("peer_id", convId),
                                peerName = o.optString("peer_name", convTitle),
                                mode = o.optString("audio_profile", o.optString("mode", "voice_opus")),
                                videoEnabled = o.optBoolean("video_enabled", false),
                                statusLabel = callState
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

    private fun formatTimestampMs(epochMs: Long): String = try {
        val dt = ZonedDateTime.ofInstant(Instant.ofEpochMilli(epochMs), ZoneId.systemDefault())
        dt.format(DateTimeFormatter.ofPattern("HH:mm"))
    } catch (_: Exception) {
        ""
    }

    private fun resolveSelfOrFallbackConvIdHex(): String {
        val selfConv = _state.value.selfConversationIdHex
        if (selfConv.length == 32) return selfConv
        val firstConv = _state.value.conversations.firstOrNull()?.convIdHex
        if (firstConv != null && firstConv.length == 32) return firstConv
        return normalizeOrDeriveHex(".self", byteLen = 16)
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
        if (structured != null && structured.code != "ok") {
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
        val cat = error.category.lowercase()
        val codeLower = error.code.lowercase()
        when {
            cat == "mitm" || codeLower == "pin_mismatch_mitm" || codeLower.contains("pin_mismatch") -> {
                _state.update { cur ->
                    cur.copy(
                        diagnostics = cur.diagnostics.copy(
                            mitmMismatchMessage = "X25519 service_key serveru neodpovídá připnutému pinu ($detail · pin_mismatch_mitm). Spojení bylo zablokováno."
                        )
                    )
                }
            }
            cat == "network" -> _state.update { cur ->
                cur.copy(
                    diagnostics = cur.diagnostics.copy(
                        isOffline = true,
                        offlineDetail = detail.ifBlank { "DNS nebo síťové připojení není dostupné." }
                    )
                )
            }
            cat == "totp_lockout" -> reportTotpLockout(error.retryAfterSec.coerceAtLeast(1))
            cat == "keystore" -> reportKeystoreFailure(detail.ifBlank { "Hardwarový Android Keystore selhal (fail-closed)." })
            cat == "storage" -> _state.update { cur ->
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
        _state.update { it.copy(activeTab = tab) }
        if (tab == APMainTab.Totp) {
            refreshTotpEnclaveStatus()
        }
    }

    fun onAppForeground() {
        corePort?.onForeground()
        refreshTotpEnclaveStatus()
    }

    fun onAppBackground() {
        lockTotpEnclave()
        corePort?.onBackground()
    }

    fun toggleInvisible() {
        _state.update { it.copy(visibility = it.visibility.toggleInvisible()) }
        syncVisibilityAndSettingsToCore()
    }

    fun toggleSleep() {
        _state.update { it.copy(visibility = it.visibility.toggleSleep()) }
        syncVisibilityAndSettingsToCore()
    }

    private fun syncVisibilityAndSettingsToCore() {
        val v = _state.value.visibility
        dispatchCoreIntentAsync(
            "set_presence",
            JSONObject().apply {
                put("state", v.toCorePresenceStateName())
                put("note", "")
            }
        )
        saveAppSettingsToCore()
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
                put("is_invisible", s.visibility.isInvisible)
                put("is_sleep", s.visibility.isSleep)
                put("palette", s.palette.id)
                put("theme_mode", if (s.themeMode == APThemeMode.Dark) "dark" else "light")
                put("wallpaper", s.wallpaperKind.name.lowercase())
                put("surface_alpha", s.surfaceAlpha.toDouble())
                put("exif_strip", s.exifStrip)
            }
        )
    }

    fun upsertContact(contact: APContact) {
        val normalizedContact = contact.copy(id = contact.userFpHex)
        _state.update { current ->
            val existing = current.contacts.any { it.id == normalizedContact.id }
            val updated = if (existing) {
                current.contacts.map { if (it.id == normalizedContact.id) normalizedContact else it }
            } else {
                current.contacts + normalizedContact
            }
            current.copy(contacts = updated)
        }
        dispatchCoreIntentAsync(
            "upsert_contact",
            JSONObject().apply {
                put("user_fp", normalizedContact.userFpHex)
                put("display_name", normalizedContact.displayName)
                put("nickname", normalizedContact.nickname)
                put("company", normalizedContact.company)
                put("email", normalizedContact.email)
                put("phone", normalizedContact.phone)
                put("key_verified", normalizedContact.keyVerified)
                put("visibility", if (normalizedContact.visibleToContact) "visible" else "hidden")
                put("blocked", normalizedContact.isBlocked)
            }
        )
    }

    fun removeContact(contactId: String) {
        val userFp = normalizeOrDeriveHex(contactId, byteLen = 32)
        _state.update {
            it.copy(contacts = it.contacts.filterNot { c -> c.id == contactId || c.userFpHex == userFp })
        }
        dispatchCoreIntentAsync("contact_remove", JSONObject().apply { put("user_fp", userFp) })
    }

    // ---- Osobni QR parovani (invite_* dle apchat_c_v2.cpp) ----

    fun createPersonalInvite() {
        val now = System.currentTimeMillis()
        val fallbackToken = generateLocalBase32Token41()
        val fallbackHandle = randomHex(byteLen = 8)
        val fallbackSession = APInviteSession(
            inviteId = fallbackHandle,
            handleHex = fallbackHandle,
            base32Token41 = fallbackToken,
            qrPayload = "apchat://invite/v2/$fallbackToken",
            createdAtMs = now,
            expiresAtMs = now + APInviteSession.INVITE_TTL_MS
        )
        _state.update { it.copy(activeInvite = fallbackSession) }

        dispatchCoreIntentAsync("invite_create", JSONObject()) { res ->
            if (res != null) {
                val code = res.optString("code", res.optString("token_base32", fallbackToken))
                val handleHex = res.optString("handle_hex", res.optString("invite_id", fallbackHandle))
                val boxAHex = res.optString("box_a_hex", "")
                val qrPayload = res.optString("qr_payload", "apchat://invite/v2/$code")
                val ttlMs = res.optLong("ttl_ms", APInviteSession.INVITE_TTL_MS)
                val safetyHex = res.optString("safety_code_hex", "")
                val safetyFmt = res.optString("safety_code_formatted", "")
                _state.update { cur ->
                    cur.copy(
                        activeInvite = APInviteSession(
                            inviteId = handleHex,
                            handleHex = handleHex,
                            boxAHex = boxAHex,
                            base32Token41 = code,
                            qrPayload = qrPayload,
                            safetyCode64Hex = safetyHex,
                            safetyCodeFormatted = safetyFmt,
                            createdAtMs = System.currentTimeMillis(),
                            expiresAtMs = System.currentTimeMillis() + ttlMs,
                            awaitSafetyConfirm = safetyHex.isNotBlank() || safetyFmt.isNotBlank()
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
        val derivedHandle = normalizeOrDeriveHex(normalized, byteLen = 8)
        val now = System.currentTimeMillis()
        _state.update { cur ->
            cur.copy(
                activeInvite = APInviteSession(
                    inviteId = derivedHandle,
                    handleHex = derivedHandle,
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
            JSONObject().apply { put("code", normalized) }
        ) { res ->
            if (res != null) {
                val handleHex = res.optString("handle_hex", derivedHandle)
                val peerFp = res.optString("peer_user_fp", "")
                val safetyHex = res.optString("safety_code_hex", derivedSafety)
                val safetyFmt = res.optString("safety_code_formatted", "")
                val peerName = res.optString("name", res.optString("peer_name", "Nový kontakt"))
                _state.update { cur ->
                    val base = cur.activeInvite ?: APInviteSession(
                        inviteId = handleHex,
                        handleHex = handleHex,
                        base32Token41 = normalized,
                        qrPayload = "apchat://invite/v2/$normalized"
                    )
                    cur.copy(
                        activeInvite = base.copy(
                            inviteId = handleHex,
                            handleHex = handleHex,
                            peerUserFpHex = peerFp,
                            safetyCode64Hex = safetyHex,
                            safetyCodeFormatted = safetyFmt,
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
        if (invite.boxAHex.isNotBlank()) {
            dispatchCoreIntentAsync(
                "invite_accept",
                JSONObject().apply {
                    put("code", invite.base32Token41)
                    put("box_a_hex", invite.boxAHex)
                    put("name", name)
                }
            )
        } else {
            val handleHex = normalizeOrDeriveHex(invite.handleHex.ifBlank { invite.inviteId }, byteLen = 8)
            dispatchCoreIntentAsync(
                "invite_done",
                JSONObject().apply {
                    put("handle_hex", handleHex)
                }
            )
        }
        val contactFp = invite.peerUserFpHex.takeIf { it.length == 64 }
            ?: normalizeOrDeriveHex(invite.safetyCode64Hex.ifBlank { name }, byteLen = 32)
        upsertContact(
            APContact(
                id = contactFp,
                displayName = name,
                keyVerified = true,
                safetyCode64Hex = invite.safetyCode64Hex,
                safetyCodeFormatted = invite.safetyCodeFormatted
            )
        )
        _state.update { it.copy(activeInvite = null) }
        showToast("Bezpečnostní kód potvrzen · kontakt přidán")
    }

    fun rejectInviteSafetyCode() {
        val invite = _state.value.activeInvite
        if (invite != null) {
            val handleHex = normalizeOrDeriveHex(invite.handleHex.ifBlank { invite.inviteId }, byteLen = 8)
            dispatchCoreIntentAsync(
                "invite_reject",
                JSONObject().apply {
                    put("handle_hex", handleHex)
                }
            )
        }
        _state.update { it.copy(activeInvite = null) }
        showToast("Párování odmítnuto (invite_reject) — kód nesouhlasí")
    }

    fun cancelPersonalInvite() {
        val invite = _state.value.activeInvite
        if (invite != null) {
            val handleHex = normalizeOrDeriveHex(invite.handleHex.ifBlank { invite.inviteId }, byteLen = 8)
            dispatchCoreIntentAsync(
                "invite_cancel",
                JSONObject().apply { put("handle_hex", handleHex) }
            )
        }
        _state.update { it.copy(activeInvite = null) }
    }

    // ---- Hovory (call_* dle apchat_c_v2.cpp) ----

    fun startCall(contact: APContact, mode: String = "voice_opus") {
        val callId = randomHex(byteLen = 16)
        val convId = _state.value.conversations
            .find { it.peerUserFp == contact.userFpHex || it.title == contact.displayName }
            ?.convIdHex
            ?: normalizeOrDeriveHex("conv:${contact.userFpHex}", byteLen = 16)
        val audioProfile = when (mode.lowercase()) {
            "music", "music_pcm48k" -> "music_pcm48k"
            else -> "voice_opus"
        }
        val videoEnabled = mode.equals("video", ignoreCase = true)
        _state.update {
            it.copy(
                activeCall = APCallState(
                    callId = callId,
                    conversationId = convId,
                    peerId = contact.userFpHex,
                    peerName = contact.displayName,
                    mode = audioProfile,
                    videoEnabled = videoEnabled,
                    statusLabel = "Volání…"
                )
            )
        }
        dispatchCoreIntentAsync(
            "call_start",
            JSONObject().apply {
                put("conversation_id", convId)
                put("call_id", callId)
                put("audio_profile", audioProfile)
                put("video_enabled", videoEnabled)
            }
        )
        showToast("Navazování E2EE hovoru s ${contact.displayName}…")
    }

    fun hangupCall() {
        val current = _state.value.activeCall ?: return
        val params = JSONObject().apply {
            if (current.callId.length == 32) {
                put("call_id", current.callId)
            }
        }
        dispatchCoreIntentAsync("call_hangup", params)
        _state.update { it.copy(activeCall = null) }
        showToast("Hovor ukončen")
    }

    fun sendMessage(conversationId: String, text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return
        val convHex = normalizeOrDeriveHex(conversationId, byteLen = 16)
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
                    if (conv.id == conversationId || conv.convIdHex == convHex) {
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
                put("conversation_id", convHex)
                put("text", trimmed)
            }
        )
    }

    fun setConversationMute(conversationId: String, muteLabel: String?) {
        val convHex = normalizeOrDeriveHex(conversationId, byteLen = 16)
        val mutedUntilMs = if (muteLabel != null) {
            System.currentTimeMillis() + 8L * 3600L * 1000L
        } else {
            0L
        }
        _state.update { current ->
            current.copy(
                conversations = current.conversations.map { conv ->
                    if (conv.id == conversationId || conv.convIdHex == convHex) {
                        conv.copy(mutedUntilLabel = muteLabel)
                    } else {
                        conv
                    }
                }
            )
        }
        dispatchCoreIntentAsync(
            "set_conversation_muted",
            JSONObject().apply {
                put("conversation_id", convHex)
                put("muted_until_ms", mutedUntilMs)
            }
        )
    }

    fun createGroup(name: String, memberIds: List<String>) {
        val limited = memberIds.take(32)
        val members = limited.mapIndexed { index, id ->
            val contact = _state.value.contacts.find { it.id == id }
            APGroupMember(
                contactId = contact?.userFpHex ?: normalizeOrDeriveHex(id, byteLen = 32),
                displayName = contact?.displayName ?: id,
                isAdmin = index == 0
            )
        }
        val groupIdHex = randomHex(byteLen = 16)
        val group = APConversation(
            id = groupIdHex,
            title = name.ifBlank { "Nová skupina" },
            isGroup = true,
            presence = APPresenceMark.Online,
            lastMessagePreview = "Skupina vytvořena (${members.size} členů)",
            lastMessageTime = "teď",
            members = members
        )
        _state.update { it.copy(conversations = listOf(group) + it.conversations) }

        val coreMembers = JSONArray()
        limited.forEachIndexed { index, id ->
            val contact = _state.value.contacts.find { it.id == id }
            if (contact != null && contact.signingPublicKeyHex.length == 130) {
                coreMembers.put(
                    JSONObject().apply {
                        put("user_fp", contact.userFpHex)
                        put("signing_public_key", contact.signingPublicKeyHex)
                        put("role", if (index == 0) "admin" else "member")
                    }
                )
            }
        }
        dispatchCoreIntentAsync(
            "create_group",
            JSONObject().apply {
                put("name", group.title)
                put("members", coreMembers)
            }
        )
    }

    fun upsertNote(note: APNotePad) {
        val padHex = note.padIdHex
        val normalizedNote = note.copy(id = padHex)
        _state.update { current ->
            val exists = current.notes.any { it.id == note.id || it.padIdHex == padHex }
            val updated = if (exists) {
                current.notes.map {
                    if (it.id == note.id || it.padIdHex == padHex) normalizedNote else it
                }
            } else {
                listOf(normalizedNote) + current.notes
            }
            current.copy(notes = updated)
        }
        val convHex = note.scopeConversationId?.let { normalizeOrDeriveHex(it, byteLen = 16) }
            ?: resolveSelfOrFallbackConvIdHex()
        dispatchCoreIntentAsync(
            "scratchpad_commit",
            JSONObject().apply {
                put("conversation_id", convHex)
                put("pad_id", padHex)
                put("title", normalizedNote.title)
                put("body", normalizedNote.body)
            }
        )
    }

    fun deleteNote(noteId: String) {
        _state.update { it.copy(notes = it.notes.filterNot { n -> n.id == noteId }) }
    }

    fun addAlarm(title: String, fireAtMs: Long, repeatWeekdaysMask: Int, conversationId: String? = null) {
        val reminderIdHex = randomHex(byteLen = 16)
        val convHex = conversationId?.let { normalizeOrDeriveHex(it, byteLen = 16) }
            ?: resolveSelfOrFallbackConvIdHex()
        val alarm = APAlarmRecord(
            id = reminderIdHex,
            title = title.ifBlank { "Připomenutí" },
            fireAtMs = fireAtMs,
            repeatWeekdaysMask = repeatWeekdaysMask and 0x7F,
            state = AlarmState.Accepted,
            conversationId = convHex
        )
        _state.update { it.copy(alarms = it.alarms + alarm) }
        dispatchCoreIntentAsync(
            "reminder_offer",
            JSONObject().apply {
                put("conversation_id", convHex)
                put("reminder_id", reminderIdHex)
                put("text", alarm.title)
                put("fire_at_ms", alarm.fireAtMs)
                put("repeat_weekdays_mask", alarm.repeatWeekdaysMask)
                put("now_ms", System.currentTimeMillis())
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
        val existing = _state.value.alarms.find { it.id == alarmId }
        _state.update { current ->
            val updated = AlarmQueue.acknowledge(current.alarms, alarmId)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
        val ridHex = normalizeOrDeriveHex(alarmId, byteLen = 16)
        val convHex = existing?.conversationId?.let { normalizeOrDeriveHex(it, byteLen = 16) }
            ?: resolveSelfOrFallbackConvIdHex()
        dispatchCoreIntentAsync(
            "reminder_ack",
            JSONObject().apply {
                put("conversation_id", convHex)
                put("reminder_id", ridHex)
                put("now_ms", System.currentTimeMillis())
            }
        )
    }

    fun snoozeAlarm(alarmId: String, nowMs: Long = System.currentTimeMillis()) {
        val existing = _state.value.alarms.find { it.id == alarmId }
        _state.update { current ->
            val updated = AlarmQueue.snooze(current.alarms, alarmId, nowMs)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
        val ridHex = normalizeOrDeriveHex(alarmId, byteLen = 16)
        val convHex = existing?.conversationId?.let { normalizeOrDeriveHex(it, byteLen = 16) }
            ?: resolveSelfOrFallbackConvIdHex()
        dispatchCoreIntentAsync(
            "reminder_snooze",
            JSONObject().apply {
                put("reminder_id", ridHex)
                put("conversation_id", convHex)
                put("now_ms", nowMs)
            }
        )
    }

    fun cancelAlarm(alarmId: String) {
        val existing = _state.value.alarms.find { it.id == alarmId }
        _state.update { current ->
            val updated = AlarmQueue.cancel(current.alarms, alarmId)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
        val ridHex = normalizeOrDeriveHex(alarmId, byteLen = 16)
        val convHex = existing?.conversationId?.let { normalizeOrDeriveHex(it, byteLen = 16) }
            ?: resolveSelfOrFallbackConvIdHex()
        dispatchCoreIntentAsync(
            "reminder_cancel",
            JSONObject().apply {
                put("conversation_id", convHex)
                put("reminder_id", ridHex)
                put("now_ms", System.currentTimeMillis())
            }
        )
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
                selfDeviceIdHex = device.deviceIdHex.ifBlank { current.selfDeviceIdHex },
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
        saveAppSettingsToCore()
    }

    fun revokeDevice(deviceIdHex: String) {
        _state.update { current ->
            current.copy(devices = current.devices.filterNot { it.deviceIdHex == deviceIdHex })
        }
    }

    /**
     * Bezpecne smazani zarizeni (crypto-shred DB + odpojeni + zamknuti :totp + smazani HW klicu).
     */
    fun wipeDevice(onCleanupHardwareKeys: (() -> Unit)? = null) {
        lockTotpEnclave()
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
            val rng = SecureRandom()
            val sb = StringBuilder(41)
            repeat(41) {
                sb.append(CROCKFORD_ALPHABET[rng.nextInt(CROCKFORD_ALPHABET.length)])
            }
            return sb.toString()
        }

        private fun deriveDeterministicPreviewSafetyHex(token41: String): String {
            val md = MessageDigest.getInstance("SHA-256")
            val digest = md.digest(("apchat-safety/v2:" + token41).toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}

internal fun randomHex(byteLen: Int): String {
    val bytes = ByteArray(byteLen)
    SecureRandom().nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
}

internal fun normalizeOrDeriveHex(raw: String, byteLen: Int): String {
    val expectedChars = byteLen * 2
    val trimmed = raw.trim().lowercase()
    if (trimmed.length == expectedChars && trimmed.all { it in '0'..'9' || it in 'a'..'f' }) {
        return trimmed
    }
    val digest = MessageDigest.getInstance("SHA-256")
        .digest(trimmed.toByteArray(Charsets.UTF_8))
    return digest.take(byteLen).joinToString("") { "%02x".format(it) }
}

private fun defaultContacts(): List<APContact> = listOf(
    APContact(
        id = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
        displayName = "Eva Nováková",
        nickname = "@eva",
        company = "Nordic Lab",
        email = "eva@example.test",
        phone = "+420 601 000 101",
        presence = APPresenceMark.Online,
        safetyCode64Hex = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
        customAttributes = mapOf("Oddělení" to "Kryptografie", "Kancelář" to "3B")
    ),
    APContact(
        id = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        displayName = "Tomáš Dvořák",
        nickname = "@tomas",
        company = "Studio AP",
        email = "tomas@example.test",
        presence = APPresenceMark.Sleep,
        safetyCode64Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ),
    APContact(
        id = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        displayName = "Klára Svobodová",
        nickname = "@klara",
        presence = APPresenceMark.Offline,
        lastSeen = "včera 21:14",
        safetyCode64Hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    )
)

private fun defaultConversations(): List<APConversation> = listOf(
    APConversation(
        id = "a0b1c2d3e4f5061728394a5b6c7d8e9f",
        title = "Eva Nováková",
        peerUserFp = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
        presence = APPresenceMark.Online,
        lastMessagePreview = "Pošlu ti krátké testovací video z labu.",
        lastMessageTime = "14:22",
        unreadCount = 1
    ),
    APConversation(
        id = "b1c2d3e4f5061728394a5b6c7d8e9f00",
        title = "AP Core Tým",
        isGroup = true,
        presence = APPresenceMark.Online,
        lastMessagePreview = "Tomáš: Sdílený scratch-pad aktualizován.",
        lastMessageTime = "13:05",
        unreadCount = 0,
        members = listOf(
            APGroupMember("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", "Já", isAdmin = true),
            APGroupMember("7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069", "Eva Nováková", isAdmin = true),
            APGroupMember("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "Tomáš Dvořák", isAdmin = false)
        )
    )
)

private fun defaultMessages(): List<APMessage> = listOf(
    APMessage(
        id = "m-1",
        conversationId = "a0b1c2d3e4f5061728394a5b6c7d8e9f",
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
        conversationId = "a0b1c2d3e4f5061728394a5b6c7d8e9f",
        senderName = null,
        text = "Super, právě odesílám zpětnou vazbu (čeká na doručení).",
        timestampLabel = "14:22",
        isOutgoing = true,
        delivered = false
    )
)

private fun defaultNotes(): List<APNotePad> = listOf(
    APNotePad(
        id = "0102030405060708090a0b0c0d0e0f10",
        scopeConversationId = null,
        title = "Poznámky k revizi protokolu",
        body = "- Ověřit X25519 piny primárního a sekundárního relay\n- Zkontrolovat 90s auto-lock TOTP",
        updatedLabel = "dnes 11:40",
        isChecklist = true
    ),
    APNotePad(
        id = "102030405060708090a0b0c0d0e0f001",
        scopeConversationId = "b1c2d3e4f5061728394a5b6c7d8e9f00",
        title = "Release checklist v2",
        body = "1. ABI parita Android / Apple\n2. Fyzická izolace :totp procesu",
        updatedLabel = "dnes 13:05",
        revisionCount = 4,
        hasConcurrentConflict = true
    )
)

private fun defaultAlarms(): List<APAlarmRecord> = listOf(
    APAlarmRecord(
        id = "aa11bb22cc33dd44ee55ff6677889900",
        title = "Stand-up APChat",
        fireAtMs = System.currentTimeMillis() + 45L * 60L * 1000L,
        repeatWeekdaysMask = 0b0010101, // Po · St · Pa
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
