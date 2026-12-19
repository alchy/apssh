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
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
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
    fun free()
    fun lastError(): String
}

data class APChatUiState(
    val isRegistered: Boolean = false,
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

    fun onCoreWake() {
        val port = corePort ?: return
        if (!wakeCoalescer.compareAndSet(false, true)) return
        scope.launch {
            // Reset pred vyprazdnenim fronty zajisti, ze zadny wake prichazejici behem drainEvents nezanikne.
            wakeCoalescer.set(false)
            try {
                port.drainEvents(64)
            } catch (_: Throwable) {
                // Nekriticka chyba drainu; dalsi wake provede opakovani.
            }
        }
    }

    fun onNetworkChanged() {
        corePort?.onNetworkChanged()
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
    }

    fun toggleSleep() {
        _state.update { it.copy(visibility = it.visibility.toggleSleep()) }
    }

    fun setPalette(palette: APColorPalette) {
        _state.update { it.copy(palette = palette) }
    }

    fun setThemeMode(mode: APThemeMode) {
        _state.update { it.copy(themeMode = mode) }
    }

    fun setWallpaper(kind: APWallpaperKind) {
        _state.update { it.copy(wallpaperKind = kind) }
    }

    fun setSurfaceAlpha(alpha: Float) {
        _state.update { current ->
            val clamped = APThemeSpec.clampSurfaceAlpha(alpha, current.themeMode == APThemeMode.Dark)
            current.copy(surfaceAlpha = clamped)
        }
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
    }

    fun removeContact(contactId: String) {
        _state.update { it.copy(contacts = it.contacts.filterNot { c -> c.id == contactId }) }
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
    }

    fun setConversationMute(conversationId: String, muteLabel: String?) {
        _state.update { current ->
            current.copy(
                conversations = current.conversations.map { conv ->
                    if (conv.id == conversationId) conv.copy(mutedUntilLabel = muteLabel) else conv
                }
            )
        }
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
    }

    fun tickAlarms(nowMs: Long) {
        _state.update { current ->
            val updated = AlarmQueue.tick(current.alarms, nowMs)
            val ringing = AlarmQueue.nextActiveAlarm(updated)?.takeIf { it.state == AlarmState.Ringing }
            current.copy(alarms = updated, ringingAlarmModal = ringing ?: current.ringingAlarmModal)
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
    }

    fun snoozeAlarm(alarmId: String, nowMs: Long = System.currentTimeMillis()) {
        _state.update { current ->
            val updated = AlarmQueue.snooze(current.alarms, alarmId, nowMs)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
    }

    fun cancelAlarm(alarmId: String) {
        _state.update { current ->
            val updated = AlarmQueue.cancel(current.alarms, alarmId)
            current.copy(alarms = updated, ringingAlarmModal = null)
        }
    }

    fun registerDevice(device: APRegisteredDevice, primary: APRelayEndpoint, secondary: APRelayEndpoint?) {
        _state.update { current ->
            current.copy(
                isRegistered = true,
                activeTab = APMainTab.Chats,
                devices = listOf(device) + current.devices.filterNot { it.deviceIdHex == device.deviceIdHex },
                primaryRelay = primary,
                secondaryRelay = secondary ?: current.secondaryRelay
            )
        }
    }

    fun revokeDevice(deviceIdHex: String) {
        _state.update { current ->
            current.copy(devices = current.devices.filterNot { it.deviceIdHex == deviceIdHex })
        }
    }

    fun showToast(message: String) {
        _state.update { it.copy(toastMessage = message) }
    }

    fun clearToast() {
        _state.update { it.copy(toastMessage = null) }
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
