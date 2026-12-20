import Foundation

// MARK: - Domain Models (1:1 projection of apchat_c_v2.h snapshots & events)

/// Kanonicky formatovac 64znakoveho hex safetyCode / pairingCode bez jakehokoli orezavani.
public enum APSafetyCodeFormatter {
    /// Odstrani mezery a pomlcky a zachova plny hex retezec.
    public static func canonicalHex(_ raw: String) -> String {
        raw.replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "·", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
    }

    /// Zformatuje plnych 64 hex znaku do 8 skupin po 8 znacich (vsech 64 nibble zachovano, zadne orezani na 16 znaku!).
    public static func formatDisplay(_ raw: String) -> String {
        let clean = canonicalHex(raw)
        guard clean.count >= 16 else { return raw }
        var chunks: [String] = []
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 8, limitedBy: clean.endIndex) ?? clean.endIndex
            chunks.append(String(clean[idx..<next]))
            idx = next
        }
        return chunks.joined(separator: " ")
    }
}

/// Rezim registrace zarizeni v protokolu AP (R1 = prvni zarizeni noveho uctu, R2 = pridani zarizeni ke stavajicimu uctu).
public enum APRegistrationMode: String, Sendable, Equatable, CaseIterable, Identifiable {
    case r1RegisterAccount
    case r2PairDevice

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .r1RegisterAccount:
            return "R1 · Nový účet (1. zařízení)"
        case .r2PairDevice:
            return "R2 · Připojit další zařízení"
        }
    }
}

/// 6stavovy kod spojeni brany ze snapshotu `"gateway"` (`gateway_state`).
public enum APGatewayConnectionCode: String, Sendable, Equatable, CaseIterable {
    case unconfigured = "unconfigured"
    case connecting = "connecting"
    case connectedPrimary = "connected_primary"
    case connectedSecondary = "connected_secondary"
    case offlineRetrying = "offline_retrying"
    case pinMismatchMitm = "pin_mismatch_mitm"

    public static func from(raw: String) -> APGatewayConnectionCode {
        APGatewayConnectionCode(rawValue: raw.lowercased()) ?? .unconfigured
    }
}

public struct APPendingDeviceRequest: Identifiable, Sendable, Equatable {
    public var id: String { pairingIdHex }
    public let pairingIdHex: String
    public let deviceName: String
    public let deviceClass: String
    public let newDeviceIdHex: String
    public let pairingCodeHex: String
    public let expiresAt: Date?

    public init(
        pairingIdHex: String,
        deviceName: String,
        deviceClass: String = "computer",
        newDeviceIdHex: String = "",
        pairingCodeHex: String,
        expiresAt: Date? = nil
    ) {
        self.pairingIdHex = pairingIdHex
        self.deviceName = deviceName
        self.deviceClass = deviceClass
        self.newDeviceIdHex = newDeviceIdHex
        self.pairingCodeHex = pairingCodeHex
        self.expiresAt = expiresAt
    }
}

/// Plny stav brany ze snapshotu `"gateway"`.
public struct APGatewaySnapshot: Sendable, Equatable {
    public let gatewayStateCode: APGatewayConnectionCode
    public let hasTransport: Bool
    public let started: Bool
    public let connected: Bool
    public let registered: Bool
    public let registrationState: String
    public let relay: String
    public let secondaryRelay: String
    public let activeRelay: String
    public let invisible: Bool
    public let userId: String
    public let selfDeviceId: String
    public let safetyCodeHex: String
    public let pairingCodeHex: String
    public let pendingOperation: String
    public let pendingRequests: [APPendingDeviceRequest]

    public init(
        gatewayStateCode: APGatewayConnectionCode = .unconfigured,
        hasTransport: Bool = false,
        started: Bool = false,
        connected: Bool = false,
        registered: Bool = false,
        registrationState: String = "unregistered",
        relay: String = "",
        secondaryRelay: String = "",
        activeRelay: String = "primary",
        invisible: Bool = false,
        userId: String = "",
        selfDeviceId: String = "",
        safetyCodeHex: String = "",
        pairingCodeHex: String = "",
        pendingOperation: String = "none",
        pendingRequests: [APPendingDeviceRequest] = []
    ) {
        self.gatewayStateCode = gatewayStateCode
        self.hasTransport = hasTransport
        self.started = started
        self.connected = connected
        self.registered = registered
        self.registrationState = registrationState
        self.relay = relay
        self.secondaryRelay = secondaryRelay
        self.activeRelay = activeRelay
        self.invisible = invisible
        self.userId = userId
        self.selfDeviceId = selfDeviceId
        self.safetyCodeHex = safetyCodeHex
        self.pairingCodeHex = pairingCodeHex
        self.pendingOperation = pendingOperation
        self.pendingRequests = pendingRequests
    }
}

public struct APAccountDevice: Identifiable, Sendable, Equatable {
    public var id: String { deviceIdHex }
    public let deviceIdHex: String
    public let name: String
    public let deviceClass: String
    public let isThisDevice: Bool
    public let isOnline: Bool

    public init(
        deviceIdHex: String,
        name: String,
        deviceClass: String = "computer",
        isThisDevice: Bool = false,
        isOnline: Bool = false
    ) {
        self.deviceIdHex = deviceIdHex
        self.name = name
        self.deviceClass = deviceClass
        self.isThisDevice = isThisDevice
        self.isOnline = isOnline
    }
}

public struct APBackupImportSummary: Sendable, Equatable {
    public let imported: Bool
    public let blobsImported: Int
    public let dbBytesRestored: Int
    public let userFp: String

    public init(imported: Bool, blobsImported: Int, dbBytesRestored: Int, userFp: String) {
        self.imported = imported
        self.blobsImported = blobsImported
        self.dbBytesRestored = dbBytesRestored
        self.userFp = userFp
    }
}

public enum APGatewayState: Sendable, Equatable {
    case connected(latencyMs: Int, relayName: String)
    case failover(latencyMs: Int, primaryRelay: String, secondaryRelay: String)
    case connecting
    case offline
}

/// Strukturovana chyba z `apchat_v2_last_error_json`.
public struct APStructuredCoreError: Sendable, Equatable {
    public let code: String
    public let category: String
    public let relayError: String
    public let retryAfterSec: Int

    public init(code: String, category: String, relayError: String = "", retryAfterSec: Int = 0) {
        self.code = code
        self.category = category
        self.relayError = relayError
        self.retryAfterSec = retryAfterSec
    }
}

/// 6stavova R1/R2 diagnostika pro APChat a APSSH.
public enum APDiagnosticState: Sendable, Equatable {
    case dnsOffline(detail: String)
    /// Cerveny MITM banner pri X25519 pin mismatch — NIKDY nema tlacitko "Ignorovat".
    case mitmPinMismatch(relayAddress: String, detail: String)
    /// Zivy odpocet TOTP lockoutu dle `retry_after_sec`.
    case totpLockout(retryAfterSeconds: Int, detail: String)
    /// Aktivni sekundarni failover relay (primarni se periodicky testuje).
    case secondaryRelayFailover(primaryRelay: String, secondaryRelay: String)
    /// Chyba Secure Enclave / HW keystore.
    case secureEnclaveError(detail: String)
    /// Poskozena DB nebo plny disk.
    case storageCorruptOrFull(detail: String)

    /// Pravidlo bezpecnosti: MITM banner nesmi jit nikdy ignorovat.
    public var canDismissOrIgnore: Bool {
        switch self {
        case .mitmPinMismatch:
            return false
        case .dnsOffline, .totpLockout, .secondaryRelayFailover, .secureEnclaveError, .storageCorruptOrFull:
            return true
        }
    }

    public static func from(
        structuredError: APStructuredCoreError,
        relayAddress: String = ""
    ) -> APDiagnosticState? {
        let detail = structuredError.relayError.isEmpty ? structuredError.code : structuredError.relayError
        switch structuredError.category.lowercased() {
        case "mitm":
            return .mitmPinMismatch(
                relayAddress: relayAddress.isEmpty ? "primární relay" : relayAddress,
                detail: detail
            )
        case "network":
            return .dnsOffline(detail: detail)
        case "totp_lockout":
            return .totpLockout(retryAfterSeconds: max(1, structuredError.retryAfterSec), detail: detail)
        case "keystore":
            return .secureEnclaveError(detail: detail)
        case "storage":
            return .storageCorruptOrFull(detail: detail)
        default:
            return nil
        }
    }
}

public enum APPresenceState: String, Sendable, Equatable, CaseIterable {
    case available
    case sleep
    case unavailable
}

public enum APContactVisibility: String, Sendable, Equatable, CaseIterable {
    case visible
    case invisible
}

public enum APConversationKind: Sendable, Equatable, Hashable {
    case selfNotes
    case direct(contactId: String)
    case group(memberCount: Int)
}

public struct APConversation: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public var title: String
    public var subtitle: String
    public let kind: APConversationKind
    public var presence: APPresenceState
    public var unreadCount: Int
    public var lastMessagePreview: String
    public var lastActivity: Date
    public var isPinned: Bool

    public init(
        id: String,
        title: String,
        subtitle: String,
        kind: APConversationKind,
        presence: APPresenceState,
        unreadCount: Int,
        lastMessagePreview: String,
        lastActivity: Date,
        isPinned: Bool = false
    ) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.kind = kind
        self.presence = presence
        self.unreadCount = unreadCount
        self.lastMessagePreview = lastMessagePreview
        self.lastActivity = lastActivity
        self.isPinned = isPinned
    }
}

public enum APAttachmentKind: String, Sendable, Equatable {
    case image
    case video
    case file
}

public enum APTransferMode: String, Sendable, Equatable {
    case direct // <= 8 MB
    case big    // > 8 MB (rate-limited token bucket)
}

public enum APTransferStatus: Sendable, Equatable {
    case pendingApproval
    case transferring(progress: Double, etaSeconds: Int)
    case completed
    case failed(String)
}

public struct APAttachment: Sendable, Equatable {
    public let blobId: String
    public let sha256: String
    public let filename: String
    public let mimeType: String
    public let sizeBytes: Int64
    public let kind: APAttachmentKind
    public let transferMode: APTransferMode
    public var status: APTransferStatus
    public var etaSeconds: Int
    public let previewSystemImage: String
    public let exifStripped: Bool

    public var isBigTransfer: Bool {
        transferMode == .big || sizeBytes > 8 * 1024 * 1024
    }

    public var formattedSize: String {
        let mb = Double(sizeBytes) / (1024.0 * 1024.0)
        if mb >= 1.0 {
            return String(format: "%.1f MB", mb)
        }
        let kb = Double(sizeBytes) / 1024.0
        return String(format: "%.0f KB", kb)
    }

    public var formattedEta: String {
        let minutes = etaSeconds / 60
        let seconds = etaSeconds % 60
        return String(format: "%02d:%02d", minutes, seconds)
    }

    public init(
        blobId: String,
        sha256: String,
        filename: String,
        mimeType: String,
        sizeBytes: Int64,
        kind: APAttachmentKind,
        transferMode: APTransferMode,
        status: APTransferStatus,
        etaSeconds: Int,
        previewSystemImage: String = "photo",
        exifStripped: Bool = true
    ) {
        self.blobId = blobId
        self.sha256 = sha256
        self.filename = filename
        self.mimeType = mimeType
        self.sizeBytes = sizeBytes
        self.kind = kind
        self.transferMode = transferMode
        self.status = status
        self.etaSeconds = etaSeconds
        self.previewSystemImage = previewSystemImage
        self.exifStripped = exifStripped
    }
}

public struct APMessage: Identifiable, Sendable, Equatable {
    public let id: String
    public let conversationId: String
    public let senderName: String
    public let isOutgoing: Bool
    public let body: String
    public let sentAt: Date
    public let isQuickAck: Bool
    public var attachment: APAttachment?
    public let isSignedVerified: Bool

    public init(
        id: String,
        conversationId: String,
        senderName: String,
        isOutgoing: Bool,
        body: String,
        sentAt: Date,
        isQuickAck: Bool = false,
        attachment: APAttachment? = nil,
        isSignedVerified: Bool = true
    ) {
        self.id = id
        self.conversationId = conversationId
        self.senderName = senderName
        self.isOutgoing = isOutgoing
        self.body = body
        self.sentAt = sentAt
        self.isQuickAck = isQuickAck
        self.attachment = attachment
        self.isSignedVerified = isSignedVerified
    }
}

public struct APScratchpadRevision: Identifiable, Sendable, Equatable {
    public let id: String
    public let lamportCounter: Int
    public let authorName: String
    public let timestamp: Date
    public let content: String
    public let wasSupersededByConflict: Bool

    public init(
        id: String,
        lamportCounter: Int,
        authorName: String,
        timestamp: Date,
        content: String,
        wasSupersededByConflict: Bool
    ) {
        self.id = id
        self.lamportCounter = lamportCounter
        self.authorName = authorName
        self.timestamp = timestamp
        self.content = content
        self.wasSupersededByConflict = wasSupersededByConflict
    }
}

public struct APScratchpad: Identifiable, Sendable, Equatable {
    public let id: String
    public let conversationId: String
    public var title: String
    public var content: String
    public var lamportCounter: Int
    public var parentCounter: Int
    public var hasConcurrentEditConflict: Bool
    public var conflictBannerText: String?
    public var revisions: [APScratchpadRevision]

    public init(
        id: String,
        conversationId: String,
        title: String,
        content: String,
        lamportCounter: Int,
        parentCounter: Int,
        hasConcurrentEditConflict: Bool = false,
        conflictBannerText: String? = nil,
        revisions: [APScratchpadRevision] = []
    ) {
        self.id = id
        self.conversationId = conversationId
        self.title = title
        self.content = content
        self.lamportCounter = lamportCounter
        self.parentCounter = parentCounter
        self.hasConcurrentEditConflict = hasConcurrentEditConflict
        self.conflictBannerText = conflictBannerText
        self.revisions = revisions
    }
}

public struct APCustomAttribute: Identifiable, Sendable, Equatable {
    public let id: String
    public var key: String
    public var value: String

    public init(id: String = UUID().uuidString, key: String, value: String) {
        self.id = id
        self.key = key
        self.value = value
    }
}

public struct APContact: Identifiable, Sendable, Equatable {
    public let id: String
    public var firstName: String
    public var lastName: String
    public var company: String
    public var nickname: String
    public var email: String
    public var primaryPhone: String
    public var secondaryPhone: String
    public var customAttributes: [APCustomAttribute]
    public var visibility: APContactVisibility
    public var isBlocked: Bool
    public var presence: APPresenceState
    public var onlineAlertEnabled: Bool
    public var lastSeen: Date?
    public let safetyCode: String
    public let userFingerprint: String

    public var displayName: String {
        let full = "\(firstName) \(lastName)".trimmingCharacters(in: .whitespaces)
        return full.isEmpty ? nickname : full
    }

    public init(
        id: String,
        firstName: String,
        lastName: String,
        company: String,
        nickname: String,
        email: String,
        primaryPhone: String,
        secondaryPhone: String,
        customAttributes: [APCustomAttribute],
        visibility: APContactVisibility,
        isBlocked: Bool = false,
        presence: APPresenceState,
        onlineAlertEnabled: Bool,
        lastSeen: Date?,
        safetyCode: String,
        userFingerprint: String
    ) {
        self.id = id
        self.firstName = firstName
        self.lastName = lastName
        self.company = company
        self.nickname = nickname
        self.email = email
        self.primaryPhone = primaryPhone
        self.secondaryPhone = secondaryPhone
        self.customAttributes = customAttributes
        self.visibility = visibility
        self.isBlocked = isBlocked
        self.presence = presence
        self.onlineAlertEnabled = onlineAlertEnabled
        self.lastSeen = lastSeen
        self.safetyCode = safetyCode
        self.userFingerprint = userFingerprint
    }
}

public enum APCallKind: String, Sendable, Equatable {
    case voice
    case video
}

public enum APCallTransport: String, Sendable, Equatable {
    case p2pDirect
    case relayFallback
}

public struct APActiveCall: Identifiable, Sendable, Equatable {
    public let id: String
    public let peerName: String
    public let kind: APCallKind
    public var transport: APCallTransport
    public var durationSeconds: Int
    public var bandwidthKbps: Int
    public var rttMs: Int
    public var packetLossPercent: Double
    public var videoResolutionLabel: String
    public var isMuted: Bool
    public var isCameraEnabled: Bool
    public var isMusicModeEnabled: Bool
    public var audioCodecLabel: String

    public init(
        id: String,
        peerName: String,
        kind: APCallKind,
        transport: APCallTransport,
        durationSeconds: Int,
        bandwidthKbps: Int,
        rttMs: Int,
        packetLossPercent: Double,
        videoResolutionLabel: String,
        isMuted: Bool,
        isCameraEnabled: Bool,
        isMusicModeEnabled: Bool,
        audioCodecLabel: String
    ) {
        self.id = id
        self.peerName = peerName
        self.kind = kind
        self.transport = transport
        self.durationSeconds = durationSeconds
        self.bandwidthKbps = bandwidthKbps
        self.rttMs = rttMs
        self.packetLossPercent = packetLossPercent
        self.videoResolutionLabel = videoResolutionLabel
        self.isMuted = isMuted
        self.isCameraEnabled = isCameraEnabled
        self.isMusicModeEnabled = isMusicModeEnabled
        self.audioCodecLabel = audioCodecLabel
    }
}

public struct APPairingSession: Identifiable, Sendable, Equatable {
    public let id: String
    public let handleHex: String
    public let qrPayload: String
    /// 41znakovy Crockford Base32 kod pro rucni fallback bez kamery.
    public let manualCode: String
    /// 64znakovy hex safetyCode pro osobni overeni obou stran.
    public let safetyCode: String
    /// Name proposed by the remote peer (untrusted display hint; user must set their own `alias`).
    public let proposedName: String
    /// Mandatory local alias chosen by the user before approving the pairing.
    public var alias: String
    public let expiresAt: Date
    public var safetyCodeConfirmed: Bool

    public init(
        id: String = UUID().uuidString,
        handleHex: String = "",
        qrPayload: String,
        manualCode: String = "",
        safetyCode: String,
        proposedName: String = "Jakub Marek",
        alias: String = "",
        expiresAt: Date,
        safetyCodeConfirmed: Bool = false
    ) {
        self.id = id
        self.handleHex = handleHex
        self.qrPayload = qrPayload
        self.manualCode = manualCode
        self.safetyCode = safetyCode
        self.proposedName = proposedName
        self.alias = alias
        self.expiresAt = expiresAt
        self.safetyCodeConfirmed = safetyCodeConfirmed
    }
}

public enum APReminderState: String, Sendable, Equatable, CaseIterable {
    case pending
    case accepted
    case declined
    case ringing
    case acknowledged
}

public struct APReminder: Identifiable, Sendable, Equatable {
    public let id: String
    public let conversationId: String
    public let senderName: String
    public let isOutgoing: Bool
    public var fireAt: Date
    public let text: String
    public var state: APReminderState
    /// Bitmask of repeating weekdays (bit 0 = Monday/Po ... bit 6 = Sunday/Ne). `0` means one-shot.
    public var repeatWeekdaysMask: UInt8

    public var isRepeating: Bool {
        (repeatWeekdaysMask & 0x7F) != 0
    }

    public init(
        id: String,
        conversationId: String,
        senderName: String,
        isOutgoing: Bool,
        fireAt: Date,
        text: String,
        state: APReminderState,
        repeatWeekdaysMask: UInt8 = 0
    ) {
        self.id = id
        self.conversationId = conversationId
        self.senderName = senderName
        self.isOutgoing = isOutgoing
        self.fireAt = fireAt
        self.text = text
        self.state = state
        self.repeatWeekdaysMask = repeatWeekdaysMask & 0x7F
    }

    /// Computes the next scheduled fire date strictly after `referenceDate` matching `repeatWeekdaysMask`.
    public func nextRepeatingFireDate(after referenceDate: Date, calendar: Calendar = .current) -> Date? {
        let mask = repeatWeekdaysMask & 0x7F
        guard mask != 0 else { return nil }

        let timeComps = calendar.dateComponents([.hour, .minute, .second], from: fireAt)
        for dayOffset in 1...7 {
            guard let candidateDay = calendar.date(byAdding: .day, value: dayOffset, to: referenceDate) else {
                continue
            }
            // Calendar weekday: 1 = Sunday, 2 = Monday ... 7 = Saturday -> map to bit 0 = Monday ... bit 6 = Sunday
            let calWeekday = calendar.component(.weekday, from: candidateDay)
            let mondayZeroIndex = (calWeekday + 5) % 7
            if (mask & (1 << mondayZeroIndex)) != 0 {
                var comps = calendar.dateComponents([.year, .month, .day], from: candidateDay)
                comps.hour = timeComps.hour
                comps.minute = timeComps.minute
                comps.second = timeComps.second ?? 0
                if let nextDate = calendar.date(from: comps) {
                    return nextDate
                }
            }
        }
        return nil
    }
}

public enum APNotificationCategory: String, Sendable, Equatable, CaseIterable, Identifiable {
    case directMessage
    case groupMessage
    case incomingCall
    case contactOnline
    case bigTransfer
    case reminder

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .directMessage: return "Přímá zpráva (1:1)"
        case .groupMessage: return "Skupinová zpráva"
        case .incomingCall: return "Příchozí hovor"
        case .contactOnline: return "Kontakt je online"
        case .bigTransfer: return "Big Transfer (> 8 MB)"
        case .reminder: return "Časová připomínka / Budík"
        }
    }

    public var systemImage: String {
        switch self {
        case .directMessage: return "bubble.left.fill"
        case .groupMessage: return "person.3.fill"
        case .incomingCall: return "phone.arrow.down.left.fill"
        case .contactOnline: return "circle.fill"
        case .bigTransfer: return "arrow.down.doc.fill"
        case .reminder: return "alarm.fill"
        }
    }
}

public enum APNotificationSound: String, Sendable, Equatable, CaseIterable, Identifiable {
    case cleanChime
    case softTap
    case pianoChord
    case systemDefault
    case silent

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .cleanChime: return "Čistý zvon (Clean Chime)"
        case .softTap: return "Jemné klepnutí (Soft Tap)"
        case .pianoChord: return "Klavírní akord (Piano Chord)"
        case .systemDefault: return "Výchozí systémový"
        case .silent: return "Ztlumeno (Silent)"
        }
    }
}

public enum APLockScreenPrivacy: String, Sendable, Equatable, CaseIterable, Identifiable {
    case senderOnly
    case fullPreview
    case hidden

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .senderOnly: return "Pouze odesílatel (výchozí)"
        case .fullPreview: return "Plný náhled zprávy"
        case .hidden: return "Skryto (jen tiché upozornění)"
        }
    }
}

public struct APNotificationPreferences: Sendable, Equatable {
    public var sounds: [APNotificationCategory: APNotificationSound]
    public var lockScreenPrivacy: APLockScreenPrivacy

    public static let `default` = APNotificationPreferences(
        sounds: [
            .directMessage: .cleanChime,
            .groupMessage: .softTap,
            .incomingCall: .systemDefault,
            .contactOnline: .softTap,
            .bigTransfer: .cleanChime,
            .reminder: .pianoChord
        ],
        lockScreenPrivacy: .senderOnly
    )

    public init(
        sounds: [APNotificationCategory: APNotificationSound],
        lockScreenPrivacy: APLockScreenPrivacy = .senderOnly
    ) {
        self.sounds = sounds
        self.lockScreenPrivacy = lockScreenPrivacy
    }

    public func sound(for category: APNotificationCategory) -> APNotificationSound {
        sounds[category] ?? .systemDefault
    }
}

public enum APCoreEvent: Sendable, Equatable {
    case conversationsUpdated
    case messageReceived(APMessage)
    case scratchpadUpdated(APScratchpad)
    case presenceChanged(contactId: String, state: APPresenceState)
    case contactsUpdated
    case groupsUpdated(groupId: String, version: Int)
    case blobProgress(blobId: String, bytesDone: UInt64, totalBytes: UInt64, etaMs: UInt64)
    case lifecycleChanged(state: String, budgetMs: UInt32)
    case callUpdated(APActiveCall?)
}

public struct APDeviceRegistrationResult: Sendable, Equatable {
    public let mode: APRegistrationMode
    public let deviceIdSha256: String
    public let deviceName: String
    public let primaryRelayAddress: String
    public let primaryServiceKeyX25519: String
    public let secondaryRelayAddress: String?
    public let secondaryServiceKeyX25519: String?
    public let accountIdentifier: String
    public let isHardwareBackedKey: Bool

    public init(
        mode: APRegistrationMode = .r1RegisterAccount,
        deviceIdSha256: String,
        deviceName: String = "",
        primaryRelayAddress: String = "",
        primaryServiceKeyX25519: String = "",
        secondaryRelayAddress: String? = nil,
        secondaryServiceKeyX25519: String? = nil,
        accountIdentifier: String = "",
        isHardwareBackedKey: Bool = false
    ) {
        self.mode = mode
        self.deviceIdSha256 = deviceIdSha256
        self.deviceName = deviceName
        self.primaryRelayAddress = primaryRelayAddress
        self.primaryServiceKeyX25519 = primaryServiceKeyX25519
        self.secondaryRelayAddress = secondaryRelayAddress
        self.secondaryServiceKeyX25519 = secondaryServiceKeyX25519
        self.accountIdentifier = accountIdentifier
        self.isHardwareBackedKey = isHardwareBackedKey
    }
}

// MARK: - Core Port Protocol (Direct bridge target for apchat_c_v2.h)

/// Cisty Swift port zrcadlici `apchat_c_v2.h`.
/// Dorucovani udalosti je rizeno vyhradne wake callbackem (`apchat_v2_set_wake_callback`) s nulovym pollingem.
/// POZNAMKA: TOTP tajemstvi NESMI NIKDY prochazet pres `APChatCorePort`; ziji vyhradne v `TotpEnclavePort`.
public protocol APChatCorePort: Sendable {
    var isDeviceRegistered: Bool { get }
    func setWakeCallback(_ callback: (@Sendable () -> Void)?)
    func drainEvents() -> [APCoreEvent]

    func onForeground()
    func onBackground()
    func onNetworkChanged()

    func gatewayState() -> APGatewayState
    func fetchGatewaySnapshot() -> APGatewaySnapshot
    func fetchDevices() -> [APAccountDevice]
    func setRelayConfiguration(
        primaryRelay: String,
        primaryServiceKeyHex: String,
        secondaryRelay: String?,
        secondaryServiceKeyHex: String?
    ) throws -> APGatewaySnapshot
    func connectGateway() throws -> APGatewaySnapshot
    func disconnectGateway() throws
    func setInvisible(_ invisible: Bool)
    func registerAccount(email: String?, totpCode: String?, cancel: Bool) throws -> APGatewaySnapshot
    func pairStart(email: String?, totpCode: String?, confirmPairing: Bool, discard: Bool) throws -> APGatewaySnapshot
    func pairApprove(pairingIdHex: String, approve: Bool) throws -> APGatewaySnapshot
    func revokeDevice(deviceIdHex: String) throws
    func exportBackup(path: String, passphrase: String, includeBlobs: Bool) throws
    func importBackup(path: String, passphrase: String) throws -> APBackupImportSummary

    func myPresence() -> APPresenceState
    func setMyPresence(_ state: APPresenceState)

    func fetchConversations() -> [APConversation]
    func fetchMessages(conversationId: String) -> [APMessage]
    func sendMessage(conversationId: String, text: String, isQuickAck: Bool) -> APMessage
    func acceptBigTransfer(conversationId: String, messageId: String) -> APMessage?

    func fetchScratchpads(conversationId: String) -> [APScratchpad]
    func createScratchpad(conversationId: String, title: String) -> APScratchpad
    func renameScratchpad(conversationId: String, padId: String, newTitle: String) -> APScratchpad?
    func commitScratchpadWordBoundary(conversationId: String, padId: String, newContent: String) -> APScratchpad?

    func fetchContacts() -> [APContact]
    func updateContact(_ contact: APContact)
    func removeContact(contactId: String)
    func updateContactVisibility(contactId: String, visibility: APContactVisibility)
    func updateContactOnlineAlert(contactId: String, enabled: Bool)
    func addCustomAttribute(contactId: String, key: String, value: String)
    func createGroupConversation(title: String, memberCount: Int) -> APConversation
    func createPairingSession() -> APPairingSession
    func verifyInviteCode(_ code: String) -> APPairingSession?
    func completePairing(sessionId: String, alias: String) -> APContact?
    func rejectPairing(sessionId: String)
    func lastStructuredError() -> APStructuredCoreError?
    func wipeDevice() throws

    func fetchActiveCall() -> APActiveCall?
    func startCall(peerName: String, kind: APCallKind) -> APActiveCall
    func startCall(conversationId: String?, peerName: String, kind: APCallKind) -> APActiveCall
    func toggleCallMusicMode() -> APActiveCall?
    func toggleCallMute() -> APActiveCall?
    func toggleCallCamera() -> APActiveCall?
    func endCall()

    func fetchReminders(conversationId: String) -> [APReminder]
    func fetchAllReminders() -> [APReminder]
    func sendReminder(conversationId: String, fireAt: Date, text: String, repeatWeekdaysMask: UInt8) -> APReminder
    func acceptReminder(conversationId: String, reminderId: String) -> APReminder?
    func declineReminder(conversationId: String, reminderId: String) -> APReminder?
    func acknowledgeReminder(conversationId: String, reminderId: String) -> APReminder?
    func snoozeReminder(conversationId: String, reminderId: String, byMinutes: Int) -> APReminder?

    func fetchNotificationPreferences() -> APNotificationPreferences
    func setNotificationSound(_ sound: APNotificationSound, for category: APNotificationCategory) -> APNotificationPreferences
    func setLockScreenPrivacy(_ privacy: APLockScreenPrivacy) -> APNotificationPreferences
}

public extension APChatCorePort {
    var isDeviceRegistered: Bool { true }
    func onForeground() {}
    func onBackground() {}
    func onNetworkChanged() {}
    func fetchGatewaySnapshot() -> APGatewaySnapshot {
        APGatewaySnapshot(
            gatewayStateCode: isDeviceRegistered ? .connectedPrimary : .unconfigured,
            connected: isDeviceRegistered,
            registered: isDeviceRegistered,
            registrationState: isDeviceRegistered ? "registered" : "unregistered",
            relay: "relay.example.test:443"
        )
    }
    func fetchDevices() -> [APAccountDevice] { [] }
    func setRelayConfiguration(
        primaryRelay: String,
        primaryServiceKeyHex: String,
        secondaryRelay: String? = nil,
        secondaryServiceKeyHex: String? = nil
    ) throws -> APGatewaySnapshot {
        fetchGatewaySnapshot()
    }
    func connectGateway() throws -> APGatewaySnapshot { fetchGatewaySnapshot() }
    func disconnectGateway() throws {}
    func setInvisible(_ invisible: Bool) {}
    func registerAccount(email: String? = nil, totpCode: String? = nil, cancel: Bool = false) throws -> APGatewaySnapshot {
        fetchGatewaySnapshot()
    }
    func pairStart(
        email: String? = nil,
        totpCode: String? = nil,
        confirmPairing: Bool = false,
        discard: Bool = false
    ) throws -> APGatewaySnapshot {
        fetchGatewaySnapshot()
    }
    func pairApprove(pairingIdHex: String, approve: Bool) throws -> APGatewaySnapshot {
        fetchGatewaySnapshot()
    }
    func revokeDevice(deviceIdHex: String) throws {}
    func exportBackup(path: String, passphrase: String, includeBlobs: Bool = true) throws {}
    func importBackup(path: String, passphrase: String) throws -> APBackupImportSummary {
        APBackupImportSummary(imported: true, blobsImported: 0, dbBytesRestored: 0, userFp: "")
    }
    func verifyInviteCode(_ code: String) -> APPairingSession? { nil }
    func rejectPairing(sessionId: String) {}
    func lastStructuredError() -> APStructuredCoreError? { nil }
    func wipeDevice() throws {}
    func fetchActiveCall() -> APActiveCall? { nil }
    func startCall(conversationId: String?, peerName: String, kind: APCallKind) -> APActiveCall {
        startCall(peerName: peerName, kind: kind)
    }

    func sendReminder(conversationId: String, fireAt: Date, text: String) -> APReminder {
        sendReminder(conversationId: conversationId, fireAt: fireAt, text: text, repeatWeekdaysMask: 0)
    }
}

// MARK: - Preview / Studio Core Adapter

public final class PreviewCoreAdapter: APChatCorePort, @unchecked Sendable {
    private let lock = NSLock()
    private let deviceRegistered: Bool
    private var wakeCallback: (@Sendable () -> Void)?
    private var eventQueue: [APCoreEvent] = []

    public var isDeviceRegistered: Bool { deviceRegistered }

    private var currentGatewayState: APGatewayState = .connected(latencyMs: 18, relayName: "relay.example.test:443")
    private var currentGatewaySnapshot: APGatewaySnapshot
    private var currentPresence: APPresenceState = .available
    private var conversations: [APConversation]
    private var messagesByConversation: [String: [APMessage]]
    private var scratchpadsByConversation: [String: [APScratchpad]]
    private var contacts: [APContact]
    private var pendingPairingSessions: [String: APPairingSession] = [:]
    private var remindersByConversation: [String: [APReminder]]
    private var notificationPreferences: APNotificationPreferences = .default
    private var currentCall: APActiveCall?

    public init(isRegistered: Bool = true) {
        self.deviceRegistered = isRegistered
        self.currentGatewaySnapshot = APGatewaySnapshot(
            gatewayStateCode: isRegistered ? .connectedPrimary : .unconfigured,
            hasTransport: true,
            started: isRegistered,
            connected: isRegistered,
            registered: isRegistered,
            registrationState: isRegistered ? "registered" : "unregistered",
            relay: isRegistered ? "relay.example.test:443" : "",
            selfDeviceId: String(repeating: "a1", count: 32)
        )
        let now = Date()

        self.conversations = [
            APConversation(
                id: "conv-self",
                title: "Já – Poznámky",
                subtitle: "Šifrovaná synchronizace vlastních zařízení",
                kind: .selfNotes,
                presence: .available,
                unreadCount: 0,
                lastMessagePreview: "Kontrola zálohy klíčů před aktualizací relay.",
                lastActivity: now.addingTimeInterval(-300),
                isPinned: true
            ),
            APConversation(
                id: "conv-klara",
                title: "Klára Nováková",
                subtitle: "Nordic Audio Lab · P2P připraveno",
                kind: .direct(contactId: "contact-klara"),
                presence: .available,
                unreadCount: 1,
                lastMessagePreview: "Posílám master nahrávku z dnešní zkoušky (42.6 MB).",
                lastActivity: now.addingTimeInterval(-120)
            ),
            APConversation(
                id: "conv-tomas",
                title: "Tomáš Dvořák",
                subtitle: "Sleep · zprávy se doručují",
                kind: .direct(contactId: "contact-tomas"),
                presence: .sleep,
                unreadCount: 0,
                lastMessagePreview: "Večer mrknu na ten scratchpad, teď mám telefon bokem.",
                lastActivity: now.addingTimeInterval(-1800)
            ),
            APConversation(
                id: "conv-group-studio",
                title: "Rodina & Studio",
                subtitle: "6 členů · Podepsaný gossip v2",
                kind: .group(memberCount: 6),
                presence: .available,
                unreadCount: 2,
                lastMessagePreview: "Petra: V sobotu v 10:00 platí, vezmu mikrofon.",
                lastActivity: now.addingTimeInterval(-600)
            ),
            APConversation(
                id: "conv-eva",
                title: "Eva Svobodová",
                subtitle: "Nedostupný",
                kind: .direct(contactId: "contact-eva"),
                presence: .unavailable,
                unreadCount: 0,
                lastMessagePreview: "Díky, potvrzeno!",
                lastActivity: now.addingTimeInterval(-86400)
            )
        ]

        self.messagesByConversation = [
            "conv-self": [
                APMessage(
                    id: "m-self-1",
                    conversationId: "conv-self",
                    senderName: "Já",
                    isOutgoing: true,
                    body: "Kontrola zálohy klíčů před aktualizací relay.",
                    sentAt: now.addingTimeInterval(-300)
                )
            ],
            "conv-klara": [
                APMessage(
                    id: "m-klara-1",
                    conversationId: "conv-klara",
                    senderName: "Klára Nováková",
                    isOutgoing: false,
                    body: "Tady je fotka rozestavení mikrofonů v sále (EXIF oříznut automaticky).",
                    sentAt: now.addingTimeInterval(-420),
                    attachment: APAttachment(
                        blobId: "a7f1c09e2b4d8810",
                        sha256: "e3b0c44298fc1c149afbf4c8996fb924",
                        filename: "mic-setup-studio.heic",
                        mimeType: "image/heic",
                        sizeBytes: 2_840_000,
                        kind: .image,
                        transferMode: .direct,
                        status: .completed,
                        etaSeconds: 0,
                        previewSystemImage: "photo.artframe",
                        exifStripped: true
                    )
                ),
                APMessage(
                    id: "m-klara-2",
                    conversationId: "conv-klara",
                    senderName: "Já",
                    isOutgoing: true,
                    body: "Skvělé, pozice A/B vypadá čistě. Pošleš mi i raw WAV?",
                    sentAt: now.addingTimeInterval(-240)
                ),
                APMessage(
                    id: "m-klara-3",
                    conversationId: "conv-klara",
                    senderName: "Klára Nováková",
                    isOutgoing: false,
                    body: "Posílám master nahrávku z dnešní zkoušky (42.6 MB).",
                    sentAt: now.addingTimeInterval(-120),
                    attachment: APAttachment(
                        blobId: "9f82b1c4e1204a7d",
                        sha256: "7c4a8d09ca3762af61e59520943dc264",
                        filename: "piano-etude-master-48khz.wav",
                        mimeType: "audio/wav",
                        sizeBytes: 44_669_337,
                        kind: .file,
                        transferMode: .big,
                        status: .pendingApproval,
                        etaSeconds: 108,
                        previewSystemImage: "waveform.circle.fill",
                        exifStripped: true
                    )
                )
            ],
            "conv-tomas": [
                APMessage(
                    id: "m-tomas-1",
                    conversationId: "conv-tomas",
                    senderName: "Tomáš Dvořák",
                    isOutgoing: false,
                    body: "Večer mrknu na ten scratchpad, teď mám telefon bokem.",
                    sentAt: now.addingTimeInterval(-1800)
                )
            ],
            "conv-group-studio": [
                APMessage(
                    id: "m-grp-1",
                    conversationId: "conv-group-studio",
                    senderName: "Martin",
                    isOutgoing: false,
                    body: "Zkouška v sobotu v 10:00 ve studiu B?",
                    sentAt: now.addingTimeInterval(-900)
                ),
                APMessage(
                    id: "m-grp-2",
                    conversationId: "conv-group-studio",
                    senderName: "Petra",
                    isOutgoing: false,
                    body: "V sobotu v 10:00 platí, vezmu mikrofon.",
                    sentAt: now.addingTimeInterval(-600)
                )
            ],
            "conv-eva": [
                APMessage(
                    id: "m-eva-1",
                    conversationId: "conv-eva",
                    senderName: "Eva Svobodová",
                    isOutgoing: false,
                    body: "Díky, potvrzeno!",
                    sentAt: now.addingTimeInterval(-86400)
                )
            ]
        ]

        self.scratchpadsByConversation = [
            "conv-klara": [
                APScratchpad(
                    id: "pad-klara-1",
                    conversationId: "conv-klara",
                    title: "Program koncertu · Podzim",
                    content: "1. Chopin – Nokturno op. 9 č. 2 (48 kHz PCM test)\n2. Debussy – Clair de Lune\n3. Zvuková zkouška: párové mikrofony 1.4 m od křídla, vypnout NS/AGC.",
                    lamportCounter: 14,
                    parentCounter: 13,
                    hasConcurrentEditConflict: true,
                    conflictBannerText: "Souběžná úprava při revizi #13 (Klára vs. Já). Přepsaná verze byla bezpečně uložena do historie revizí.",
                    revisions: [
                        APScratchpadRevision(
                            id: "rev-14",
                            lamportCounter: 14,
                            authorName: "Klára Nováková",
                            timestamp: now.addingTimeInterval(-180),
                            content: "1. Chopin – Nokturno op. 9 č. 2 (48 kHz PCM test)\n2. Debussy – Clair de Lune\n3. Zvuková zkouška: párové mikrofony 1.4 m od křídla, vypnout NS/AGC.",
                            wasSupersededByConflict: false
                        ),
                        APScratchpadRevision(
                            id: "rev-13b",
                            lamportCounter: 13,
                            authorName: "Já (přepsáno souběhem)",
                            timestamp: now.addingTimeInterval(-195),
                            content: "1. Chopin – Nokturno op. 9 č. 2\n2. Debussy – Clair de Lune\n3. Zvuková zkouška: 1.2 m od křídla + předzesilovač +18 dB.",
                            wasSupersededByConflict: true
                        ),
                        APScratchpadRevision(
                            id: "rev-12",
                            lamportCounter: 12,
                            authorName: "Klára Nováková",
                            timestamp: now.addingTimeInterval(-3600),
                            content: "1. Chopin – Nokturno op. 9 č. 2\n2. Debussy – Clair de Lune",
                            wasSupersededByConflict: false
                        )
                    ]
                ),
                APScratchpad(
                    id: "pad-klara-2",
                    conversationId: "conv-klara",
                    title: "Seznam kabeláže a stojanů",
                    content: "- 2× XLR 10m Neutrik\n- 1× stereo lišta K&M\n- Sluchátka DT 770 Pro",
                    lamportCounter: 4,
                    parentCounter: 3,
                    hasConcurrentEditConflict: false,
                    conflictBannerText: nil,
                    revisions: [
                        APScratchpadRevision(
                            id: "rev-k2-4",
                            lamportCounter: 4,
                            authorName: "Já",
                            timestamp: now.addingTimeInterval(-7200),
                            content: "- 2× XLR 10m Neutrik\n- 1× stereo lišta K&M\n- Sluchátka DT 770 Pro",
                            wasSupersededByConflict: false
                        )
                    ]
                )
            ],
            "conv-group-studio": [
                APScratchpad(
                    id: "pad-grp-1",
                    conversationId: "conv-group-studio",
                    title: "Sobotní harmonogram",
                    content: "10:00 příjezd a zapojení\n10:30 ladění a test P2P hovoru\n12:00 oběd",
                    lamportCounter: 7,
                    parentCounter: 6,
                    revisions: []
                )
            ]
        ]

        self.contacts = [
            APContact(
                id: "contact-klara",
                firstName: "Klára",
                lastName: "Nováková",
                company: "Nordic Audio Lab",
                nickname: "klara.studio",
                email: "klara@relay.example.test",
                primaryPhone: "+420 602 114 890",
                secondaryPhone: "+420 224 910 302",
                customAttributes: [
                    APCustomAttribute(key: "Nástroj", value: "Steinway Model B"),
                    APCustomAttribute(key: "Město", value: "Praha 7")
                ],
                visibility: .visible,
                presence: .available,
                onlineAlertEnabled: true,
                lastSeen: now,
                safetyCode: "48291057934162049e2b4d8810a7f1c048291057934162049e2b4d8810a7f1c0",
                userFingerprint: "9e2b4d8810a7f1c048291057934162049e2b4d8810a7f1c04829105793416204"
            ),
            APContact(
                id: "contact-tomas",
                firstName: "Tomáš",
                lastName: "Dvořák",
                company: "Ithaca Systems",
                nickname: "tdvorak",
                email: "tomas@relay.example.test",
                primaryPhone: "+420 777 501 230",
                secondaryPhone: "",
                customAttributes: [
                    APCustomAttribute(key: "Role", value: "Infrastruktura & Relay")
                ],
                visibility: .visible,
                presence: .sleep,
                onlineAlertEnabled: false,
                lastSeen: now.addingTimeInterval(-1800),
                safetyCode: "77124490310885633c14a98f2201d7e477124490310885633c14a98f2201d7e4",
                userFingerprint: "3c14a98f2201d7e477124490310885633c14a98f2201d7e47712449031088563"
            ),
            APContact(
                id: "contact-eva",
                firstName: "Eva",
                lastName: "Svobodová",
                company: "Ateliér Svoboda",
                nickname: "eva.s",
                email: "eva@relay.example.test",
                primaryPhone: "+420 608 320 411",
                secondaryPhone: "",
                customAttributes: [],
                visibility: .invisible,
                presence: .unavailable,
                onlineAlertEnabled: false,
                lastSeen: nil,
                safetyCode: "20486619553011976b07e12d449a80bc20486619553011976b07e12d449a80bc",
                userFingerprint: "6b07e12d449a80bc20486619553011976b07e12d449a80bc2048661955301197"
            )
        ]

        self.remindersByConversation = [
            "conv-klara": [
                APReminder(
                    id: "rem-klara-1",
                    conversationId: "conv-klara",
                    senderName: "Klára Nováková",
                    isOutgoing: false,
                    fireAt: now.addingTimeInterval(7200),
                    text: "Zvuková zkouška v sále – nezapomeň párové XLR kabely.",
                    state: .pending
                ),
                APReminder(
                    id: "rem-klara-2",
                    conversationId: "conv-klara",
                    senderName: "Klára Nováková",
                    isOutgoing: false,
                    fireAt: now,
                    text: "Kontrola zálohy master nahrávky před odjezdem.",
                    state: .ringing
                )
            ]
        ]
    }

    public func setWakeCallback(_ callback: (@Sendable () -> Void)?) {
        lock.lock()
        wakeCallback = callback
        lock.unlock()
    }

    public func drainEvents() -> [APCoreEvent] {
        lock.lock()
        let drained = eventQueue
        eventQueue.removeAll()
        lock.unlock()
        return drained
    }

    public func gatewayState() -> APGatewayState {
        lock.lock()
        defer { lock.unlock() }
        return currentGatewayState
    }

    public func fetchGatewaySnapshot() -> APGatewaySnapshot {
        lock.lock()
        defer { lock.unlock() }
        return currentGatewaySnapshot
    }

    public func setPreviewGatewaySnapshot(_ snapshot: APGatewaySnapshot) {
        lock.lock()
        currentGatewaySnapshot = snapshot
        switch snapshot.gatewayStateCode {
        case .connectedPrimary:
            currentGatewayState = .connected(latencyMs: 18, relayName: snapshot.relay.isEmpty ? "relay.example.test:443" : snapshot.relay)
        case .connectedSecondary:
            currentGatewayState = .failover(
                latencyMs: 28,
                primaryRelay: snapshot.relay.isEmpty ? "relay.example.test:443" : snapshot.relay,
                secondaryRelay: snapshot.secondaryRelay.isEmpty ? "relay2.example.test:443" : snapshot.secondaryRelay
            )
        case .connecting:
            currentGatewayState = .connecting
        case .unconfigured, .offlineRetrying, .pinMismatchMitm:
            currentGatewayState = .offline
        }
        lock.unlock()
    }

    public func fetchActiveCall() -> APActiveCall? {
        lock.lock()
        defer { lock.unlock() }
        return currentCall
    }

    public func myPresence() -> APPresenceState {
        lock.lock()
        defer { lock.unlock() }
        return currentPresence
    }

    public func setMyPresence(_ state: APPresenceState) {
        lock.lock()
        currentPresence = state
        lock.unlock()
    }

    public func fetchConversations() -> [APConversation] {
        lock.lock()
        defer { lock.unlock() }
        return conversations
    }

    public func fetchMessages(conversationId: String) -> [APMessage] {
        lock.lock()
        defer { lock.unlock() }
        return messagesByConversation[conversationId] ?? []
    }

    public func sendMessage(conversationId: String, text: String, isQuickAck: Bool) -> APMessage {
        lock.lock()
        let message = APMessage(
            id: "msg-\(UUID().uuidString.prefix(8))",
            conversationId: conversationId,
            senderName: "Já",
            isOutgoing: true,
            body: text,
            sentAt: Date(),
            isQuickAck: isQuickAck,
            attachment: nil,
            isSignedVerified: true
        )
        messagesByConversation[conversationId, default: []].append(message)
        if let idx = conversations.firstIndex(where: { $0.id == conversationId }) {
            conversations[idx].lastMessagePreview = text
            conversations[idx].lastActivity = message.sentAt
            conversations[idx].unreadCount = 0
        }
        eventQueue.append(.messageReceived(message))
        let cb = wakeCallback
        lock.unlock()
        cb?()
        return message
    }

    public func acceptBigTransfer(conversationId: String, messageId: String) -> APMessage? {
        lock.lock()
        guard var list = messagesByConversation[conversationId],
              let idx = list.firstIndex(where: { $0.id == messageId }),
              var attachment = list[idx].attachment else {
            lock.unlock()
            return nil
        }

        switch attachment.status {
        case .pendingApproval:
            attachment.status = .transferring(progress: 0.42, etaSeconds: max(12, attachment.etaSeconds / 2))
            attachment.etaSeconds = max(12, attachment.etaSeconds / 2)
        case .transferring:
            attachment.status = .completed
            attachment.etaSeconds = 0
        case .completed, .failed:
            break
        }

        list[idx].attachment = attachment
        messagesByConversation[conversationId] = list
        let updated = list[idx]
        lock.unlock()
        return updated
    }

    public func fetchScratchpads(conversationId: String) -> [APScratchpad] {
        lock.lock()
        defer { lock.unlock() }
        return scratchpadsByConversation[conversationId] ?? []
    }

    public func createScratchpad(conversationId: String, title: String) -> APScratchpad {
        lock.lock()
        let pad = APScratchpad(
            id: "pad-\(UUID().uuidString.prefix(8))",
            conversationId: conversationId,
            title: title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Nový blok" : title,
            content: "",
            lamportCounter: 1,
            parentCounter: 0,
            revisions: []
        )
        scratchpadsByConversation[conversationId, default: []].append(pad)
        lock.unlock()
        return pad
    }

    public func renameScratchpad(conversationId: String, padId: String, newTitle: String) -> APScratchpad? {
        lock.lock()
        guard var pads = scratchpadsByConversation[conversationId],
              let idx = pads.firstIndex(where: { $0.id == padId }) else {
            lock.unlock()
            return nil
        }
        pads[idx].title = newTitle
        scratchpadsByConversation[conversationId] = pads
        let updated = pads[idx]
        lock.unlock()
        return updated
    }

    public func commitScratchpadWordBoundary(conversationId: String, padId: String, newContent: String) -> APScratchpad? {
        lock.lock()
        guard var pads = scratchpadsByConversation[conversationId],
              let idx = pads.firstIndex(where: { $0.id == padId }) else {
            lock.unlock()
            return nil
        }
        var pad = pads[idx]
        guard pad.content != newContent else {
            lock.unlock()
            return pad
        }
        let nextCounter = pad.lamportCounter + 1
        pad.parentCounter = pad.lamportCounter
        pad.lamportCounter = nextCounter
        pad.content = newContent
        pad.hasConcurrentEditConflict = false
        pad.conflictBannerText = nil
        pad.revisions.insert(
            APScratchpadRevision(
                id: "rev-\(nextCounter)-\(UUID().uuidString.prefix(4))",
                lamportCounter: nextCounter,
                authorName: "Já",
                timestamp: Date(),
                content: newContent,
                wasSupersededByConflict: false
            ),
            at: 0
        )
        pads[idx] = pad
        scratchpadsByConversation[conversationId] = pads
        lock.unlock()
        return pad
    }

    public func fetchContacts() -> [APContact] {
        lock.lock()
        defer { lock.unlock() }
        return contacts
    }

    public func updateContact(_ contact: APContact) {
        lock.lock()
        if let idx = contacts.firstIndex(where: { $0.id == contact.id }) {
            contacts[idx] = contact
        }
        lock.unlock()
    }

    public func removeContact(contactId: String) {
        lock.lock()
        contacts.removeAll { $0.id == contactId }
        lock.unlock()
    }

    public func createGroupConversation(title: String, memberCount: Int) -> APConversation {
        lock.lock()
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let conv = APConversation(
            id: "conv-grp-\(UUID().uuidString.prefix(8))",
            title: trimmed.isEmpty ? "Nová skupina" : trimmed,
            subtitle: "\(max(2, memberCount)) členů · Podepsaný gossip v2",
            kind: .group(memberCount: max(2, memberCount)),
            presence: .available,
            unreadCount: 0,
            lastMessagePreview: "Skupina vytvořena.",
            lastActivity: Date()
        )
        conversations.insert(conv, at: min(1, conversations.count))
        lock.unlock()
        return conv
    }

    public func updateContactVisibility(contactId: String, visibility: APContactVisibility) {
        lock.lock()
        if let idx = contacts.firstIndex(where: { $0.id == contactId }) {
            contacts[idx].visibility = visibility
        }
        lock.unlock()
    }

    public func updateContactOnlineAlert(contactId: String, enabled: Bool) {
        lock.lock()
        if let idx = contacts.firstIndex(where: { $0.id == contactId }) {
            contacts[idx].onlineAlertEnabled = enabled
        }
        lock.unlock()
    }

    public func addCustomAttribute(contactId: String, key: String, value: String) {
        lock.lock()
        if let idx = contacts.firstIndex(where: { $0.id == contactId }) {
            contacts[idx].customAttributes.append(APCustomAttribute(key: key, value: value))
        }
        lock.unlock()
    }

    public private(set) var rejectedSessionIds: [String] = []
    public private(set) var wipeCount: Int = 0

    public func createPairingSession() -> APPairingSession {
        lock.lock()
        defer { lock.unlock() }
        let manualCode = "AP2-7K4M9Q2W-8X5N3P6R-4T7V2Y9Z-5C8D3F6H-2J4K9"
        let safetyHex = "6194830217459028a4f1b8c3d7e2095f1c6b8e4a3d9270f5e8a1c4b7d2093f6e"
        let session = APPairingSession(
            handleHex: "0123456789abcdef",
            qrPayload: "apchat://pair/v2?code=\(manualCode)&exp=300",
            manualCode: manualCode,
            safetyCode: safetyHex,
            proposedName: "Jakub Marek",
            alias: "",
            expiresAt: Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        pendingPairingSessions[session.id] = session
        return session
    }

    public func verifyInviteCode(_ code: String) -> APPairingSession? {
        let normalized = code
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: " ", with: "")
            .uppercased()
        guard normalized.count >= 32 else { return nil }
        lock.lock()
        defer { lock.unlock() }
        let safetyHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        let session = APPairingSession(
            handleHex: "fedcba9876543210",
            qrPayload: "apchat://pair/v2?code=\(normalized)",
            manualCode: normalized,
            safetyCode: safetyHex,
            proposedName: "Ověřený protějšek",
            alias: "",
            expiresAt: Date().addingTimeInterval(300),
            safetyCodeConfirmed: false
        )
        pendingPairingSessions[session.id] = session
        return session
    }

    public func rejectPairing(sessionId: String) {
        lock.lock()
        pendingPairingSessions.removeValue(forKey: sessionId)
        rejectedSessionIds.append(sessionId)
        lock.unlock()
    }

    public func wipeDevice() throws {
        lock.lock()
        wipeCount += 1
        pendingPairingSessions.removeAll()
        lock.unlock()
    }

    public func completePairing(sessionId: String, alias: String) -> APContact? {
        let trimmedAlias = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedAlias.isEmpty else { return nil }

        lock.lock()
        defer { lock.unlock() }
        guard let session = pendingPairingSessions.removeValue(forKey: sessionId),
              session.expiresAt > Date() else {
            return nil
        }

        let newContact = APContact(
            id: "contact-\(UUID().uuidString.prefix(8))",
            firstName: trimmedAlias,
            lastName: "",
            company: "",
            nickname: trimmedAlias,
            email: "",
            primaryPhone: "",
            secondaryPhone: "",
            customAttributes: [
                APCustomAttribute(key: "Navrženo protějškem", value: session.proposedName)
            ],
            visibility: .visible,
            presence: .available,
            onlineAlertEnabled: false,
            lastSeen: Date(),
            safetyCode: session.safetyCode,
            userFingerprint: session.safetyCode
        )
        contacts.append(newContact)
        return newContact
    }

    public func startCall(peerName: String, kind: APCallKind) -> APActiveCall {
        lock.lock()
        let call = APActiveCall(
            id: "call-\(UUID().uuidString.prefix(8))",
            peerName: peerName,
            kind: kind,
            transport: .p2pDirect,
            durationSeconds: 0,
            bandwidthKbps: 1840,
            rttMs: 14,
            packetLossPercent: 0.1,
            videoResolutionLabel: kind == .video ? "720p · H.264 HW" : "Jen hlas",
            isMuted: false,
            isCameraEnabled: kind == .video,
            isMusicModeEnabled: false,
            audioCodecLabel: "Opus 48 kbps (Voice + AEC/NS)"
        )
        currentCall = call
        lock.unlock()
        return call
    }

    public func toggleCallMusicMode() -> APActiveCall? {
        lock.lock()
        guard var call = currentCall else {
            lock.unlock()
            return nil
        }
        call.isMusicModeEnabled.toggle()
        if call.isMusicModeEnabled {
            call.audioCodecLabel = call.bandwidthKbps >= 1500
                ? "PCM 48 kHz / 16-bit (Original Sound)"
                : "Opus Fullband Music 192 kbps"
        } else {
            call.audioCodecLabel = "Opus 48 kbps (Voice + AEC/NS)"
        }
        currentCall = call
        lock.unlock()
        return call
    }

    public func toggleCallMute() -> APActiveCall? {
        lock.lock()
        guard var call = currentCall else {
            lock.unlock()
            return nil
        }
        call.isMuted.toggle()
        currentCall = call
        lock.unlock()
        return call
    }

    public func toggleCallCamera() -> APActiveCall? {
        lock.lock()
        guard var call = currentCall else {
            lock.unlock()
            return nil
        }
        call.isCameraEnabled.toggle()
        call.videoResolutionLabel = call.isCameraEnabled ? "720p · H.264 HW" : "Jen hlas"
        currentCall = call
        lock.unlock()
        return call
    }

    public func endCall() {
        lock.lock()
        currentCall = nil
        lock.unlock()
    }

    public func fetchReminders(conversationId: String) -> [APReminder] {
        lock.lock()
        defer { lock.unlock() }
        return remindersByConversation[conversationId] ?? []
    }

    public func fetchAllReminders() -> [APReminder] {
        lock.lock()
        defer { lock.unlock() }
        return remindersByConversation.values.flatMap { $0 }
    }

    public func sendReminder(
        conversationId: String,
        fireAt: Date,
        text: String,
        repeatWeekdaysMask: UInt8
    ) -> APReminder {
        lock.lock()
        let initialState: APReminderState = (conversationId == "conv-self") ? .accepted : .pending
        let reminder = APReminder(
            id: "rem-\(UUID().uuidString.prefix(8))",
            conversationId: conversationId,
            senderName: "Já",
            isOutgoing: true,
            fireAt: fireAt,
            text: text,
            state: initialState,
            repeatWeekdaysMask: repeatWeekdaysMask
        )
        remindersByConversation[conversationId, default: []].append(reminder)
        lock.unlock()
        return reminder
    }

    public func acceptReminder(conversationId: String, reminderId: String) -> APReminder? {
        updateReminderState(conversationId: conversationId, reminderId: reminderId, newState: .accepted)
    }

    public func declineReminder(conversationId: String, reminderId: String) -> APReminder? {
        updateReminderState(conversationId: conversationId, reminderId: reminderId, newState: .declined)
    }

    public func acknowledgeReminder(conversationId: String, reminderId: String) -> APReminder? {
        lock.lock()
        defer { lock.unlock() }
        guard var list = remindersByConversation[conversationId],
              let idx = list.firstIndex(where: { $0.id == reminderId }) else {
            return nil
        }
        if list[idx].isRepeating, let nextFire = list[idx].nextRepeatingFireDate(after: max(Date(), list[idx].fireAt)) {
            list[idx].fireAt = nextFire
            list[idx].state = .accepted
        } else {
            list[idx].state = .acknowledged
        }
        remindersByConversation[conversationId] = list
        return list[idx]
    }

    public func snoozeReminder(conversationId: String, reminderId: String, byMinutes: Int) -> APReminder? {
        lock.lock()
        defer { lock.unlock() }
        guard var list = remindersByConversation[conversationId],
              let idx = list.firstIndex(where: { $0.id == reminderId }) else {
            return nil
        }
        let baseDate = max(Date(), list[idx].fireAt)
        list[idx].fireAt = baseDate.addingTimeInterval(TimeInterval(max(1, byMinutes) * 60))
        list[idx].state = .accepted
        remindersByConversation[conversationId] = list
        return list[idx]
    }

    private func updateReminderState(
        conversationId: String,
        reminderId: String,
        newState: APReminderState
    ) -> APReminder? {
        lock.lock()
        defer { lock.unlock() }
        guard var list = remindersByConversation[conversationId],
              let idx = list.firstIndex(where: { $0.id == reminderId }) else {
            return nil
        }
        list[idx].state = newState
        remindersByConversation[conversationId] = list
        return list[idx]
    }

    public func fetchNotificationPreferences() -> APNotificationPreferences {
        lock.lock()
        defer { lock.unlock() }
        return notificationPreferences
    }

    public func setNotificationSound(
        _ sound: APNotificationSound,
        for category: APNotificationCategory
    ) -> APNotificationPreferences {
        lock.lock()
        defer { lock.unlock() }
        notificationPreferences.sounds[category] = sound
        return notificationPreferences
    }

    public func setLockScreenPrivacy(_ privacy: APLockScreenPrivacy) -> APNotificationPreferences {
        lock.lock()
        defer { lock.unlock() }
        notificationPreferences.lockScreenPrivacy = privacy
        return notificationPreferences
    }
}
