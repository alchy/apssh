import Darwin
import Foundation
import APDesignSystem

// MARK: - File Backup Exclusion Helper (M-35)

/// Ensures directory exists with 0700 POSIX permissions and sets `URLResourceValues.isExcludedFromBackup = true`.
public func apCoreProtectDirectory(_ directoryURL: URL) throws {
    try FileManager.default.createDirectory(
        at: directoryURL,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: NSNumber(value: Int16(0o700))]
    )
    _ = Darwin.chmod(directoryURL.path, S_IRWXU)
    var mutableURL = directoryURL
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try mutableURL.setResourceValues(values)
}

// MARK: - Domain Models (1:1 projection of apchat_c_v2.h snapshots & events)

public enum APSafetyCodeFormatter {
    public static func canonicalHex(_ raw: String) -> String {
        raw.replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "·", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
    }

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

public enum APGatewayUrlNormalizer {
    /// Extracts bare host from `https://host:port/...` or `host:443` or `[::1]:8443`.
    public static func extractHost(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return "" }
        for prefix in ["https://", "http://", "wss://", "ws://"] {
            if s.lowercased().hasPrefix(prefix) {
                s = String(s.dropFirst(prefix.count))
                break
            }
        }
        if let slash = s.firstIndex(of: "/") {
            s = String(s[..<slash])
        }
        if s.hasPrefix("[") {
            if let close = s.firstIndex(of: "]") {
                return String(s[s.index(after: s.startIndex)..<close])
            }
            return s
        }
        if let colon = s.lastIndex(of: ":") {
            let portPart = s[s.index(after: colon)...]
            if !portPart.isEmpty && portPart.allSatisfy(\.isNumber) && !s[..<colon].contains(":") {
                return String(s[..<colon])
            }
        }
        return s
    }

    /// Normalizes a single FQDN or `host:port` into `host:port` (applying default port 443 when omitted).
    public static func normalizeEndpoint(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return "" }
        for prefix in ["https://", "http://", "wss://", "ws://"] {
            if s.lowercased().hasPrefix(prefix) {
                s = String(s.dropFirst(prefix.count))
                break
            }
        }
        if let slash = s.firstIndex(of: "/") {
            s = String(s[..<slash])
        }
        guard !s.isEmpty, !s.contains(where: \.isWhitespace) else { return "" }
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return "" }
            let after = s.index(after: close)
            if after == s.endIndex {
                return "\(s):443"
            }
            return s
        }
        if let colon = s.lastIndex(of: ":") {
            let portPart = s[s.index(after: colon)...]
            if !portPart.isEmpty && portPart.allSatisfy(\.isNumber) {
                return s
            }
        }
        return "\(s):443"
    }

    public static func isValidFqdnOrHostPort(_ raw: String) -> Bool {
        let normalized = normalizeEndpoint(raw)
        guard !normalized.isEmpty else { return false }
        let host: Substring
        let portStr: Substring
        if normalized.hasPrefix("[") {
            guard let close = normalized.firstIndex(of: "]") else { return false }
            host = normalized[normalized.index(after: normalized.startIndex)..<close]
            let after = normalized.index(after: close)
            guard after < normalized.endIndex, normalized[after] == ":" else { return false }
            portStr = normalized[normalized.index(after: after)...]
        } else {
            guard let colon = normalized.lastIndex(of: ":") else { return false }
            host = normalized[..<colon]
            portStr = normalized[normalized.index(after: colon)...]
            guard !host.contains(":") else { return false }
        }
        guard !host.isEmpty,
              !portStr.isEmpty,
              portStr.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = Int(portStr),
              (1...65535).contains(port) else {
            return false
        }
        return true
    }
}

public enum APRegistrationMode: String, Sendable, Equatable, CaseIterable, Identifiable {
    case r1RegisterAccount
    case r2PairDevice

    public var id: String { rawValue }

    public var title: String {
        localizedTitle(in: .cs)
    }

    public func localizedTitle(in lang: APLanguage) -> String {
        switch self {
        case .r1RegisterAccount:
            return lang.tr("Nemám registraci", "New registration")
        case .r2PairDevice:
            return lang.tr("Již mám registraci", "I have an account")
        }
    }
}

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

public struct APOnboardingStep: Identifiable, Sendable, Equatable {
    public let id: String
    public let state: String
    public let detail: String

    public init(id: String, state: String, detail: String) {
        self.id = id
        self.state = state
        self.detail = detail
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
    public let pinSource: String
    public let primaryPinMismatch: Bool
    public let primaryServiceKeyHex: String
    public let invisible: Bool
    public let userId: String
    public let selfDeviceId: String
    public let safetyCodeHex: String
    public let pairingCodeHex: String
    public let pendingOperation: String
    public let pendingRequests: [APPendingDeviceRequest]
    public let onboardingSteps: [APOnboardingStep]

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
        pinSource: String = "none",
        primaryPinMismatch: Bool = false,
        primaryServiceKeyHex: String = "",
        invisible: Bool = false,
        userId: String = "",
        selfDeviceId: String = "",
        safetyCodeHex: String = "",
        pairingCodeHex: String = "",
        pendingOperation: String = "none",
        pendingRequests: [APPendingDeviceRequest] = [],
        onboardingSteps: [APOnboardingStep] = []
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
        self.pinSource = pinSource
        self.primaryPinMismatch = primaryPinMismatch
        self.primaryServiceKeyHex = primaryServiceKeyHex
        self.invisible = invisible
        self.userId = userId
        self.selfDeviceId = selfDeviceId
        self.safetyCodeHex = safetyCodeHex
        self.pairingCodeHex = pairingCodeHex
        self.pendingOperation = pendingOperation
        self.pendingRequests = pendingRequests
        self.onboardingSteps = onboardingSteps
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

/// Structured C ABI error from `apchat_v2_last_error_json` (H-18: includes `error_domain`, `subcode`, `message`, `rc`).
public struct APStructuredCoreError: Error, Sendable, Equatable {
    public let rc: Int32
    public let code: String
    public let category: String
    public let errorDomain: String
    public let subcode: String
    public let message: String
    public let relayError: String
    public let retryAfterSec: Int

    public init(
        rc: Int32 = 0,
        code: String,
        category: String,
        errorDomain: String = "",
        subcode: String = "",
        message: String = "",
        relayError: String = "",
        retryAfterSec: Int = 0
    ) {
        self.rc = rc
        self.code = code
        self.category = category
        self.errorDomain = errorDomain
        self.subcode = subcode
        self.message = message
        self.relayError = relayError
        self.retryAfterSec = retryAfterSec
    }

    public var displayDetail: String {
        if !relayError.isEmpty { return relayError }
        if !message.isEmpty { return message }
        if !subcode.isEmpty { return "\(errorDomain).\(subcode)" }
        return code
    }
}

public enum APDiagnosticState: Sendable, Equatable {
    case dnsOffline(detail: String)
    /// Non-dismissible red MITM banner on X25519 pin mismatch — NEVER has an "Ignore" button.
    case mitmPinMismatch(relayAddress: String, detail: String)
    case totpLockout(retryAfterSeconds: Int, detail: String)
    case secondaryRelayFailover(primaryRelay: String, secondaryRelay: String)
    case secureEnclaveError(detail: String)
    case storageCorruptOrFull(detail: String)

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
        let detail = structuredError.displayDetail
        switch structuredError.category.lowercased() {
        case "mitm":
            // Only gateway/transport pin mismatch raises the sticky gateway MITM lock;
            // invite safety-code mismatch is surfaced via structured invite error without locking the relay!
            if structuredError.errorDomain.lowercased() == "invite" {
                return nil
            }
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

    public var isChecklist: Bool {
        let lowerTitle = title.lowercased()
        let firstLine = content.split(separator: "\n", maxSplits: 1).first.map(String.init) ?? ""
        let trimmedLine = firstLine.trimmingCharacters(in: .whitespaces)
        return lowerTitle.contains("checklist")
            || lowerTitle.contains("seznam")
            || lowerTitle.contains("list")
            || trimmedLine.hasPrefix("-")
            || trimmedLine.hasPrefix("[ ]")
            || trimmedLine.hasPrefix("[x]")
    }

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
    public var isKeyVerified: Bool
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
        isKeyVerified: Bool = false,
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
        self.isKeyVerified = isKeyVerified
        self.presence = presence
        self.onlineAlertEnabled = onlineAlertEnabled
        self.lastSeen = lastSeen
        self.safetyCode = safetyCode
        self.userFingerprint = userFingerprint
    }
}

// MARK: - Canonical Invite & Two-Phase Contact Safety Verification Models (C-04, M-33, M-41)

public struct APInviteParsed: Sendable, Equatable {
    public let valid: Bool
    public let uri: String
    public let code: String
    public let compactCode: String
    public let handleHex: String

    public init(valid: Bool, uri: String, code: String, compactCode: String, handleHex: String) {
        self.valid = valid
        self.uri = uri
        self.code = code
        self.compactCode = compactCode
        self.handleHex = handleHex
    }
}

public enum APPairingRole: String, Sendable, Equatable {
    case initiator
    case acceptor
}

public struct APPairingSession: Identifiable, Sendable, Equatable {
    public let id: String
    public let role: APPairingRole
    public let handleHex: String
    /// Canonical `apchat://invite/v2/<41-chars>` URI (NEVER synthetic!).
    public let qrPayload: String
    /// 41-character Crockford Base32 invite code.
    public let manualCode: String
    public let boxAHex: String
    public let boxBHex: String
    public let peerUserFp: String
    /// Full 64-hex safetyCode for two-phase verification (`apchat_v2_verify_contact_safety_code`).
    public var safetyCode: String
    public var proposedName: String
    public var alias: String
    public let expiresAt: Date
    public var safetyCodeConfirmed: Bool

    public init(
        id: String = UUID().uuidString,
        role: APPairingRole = .initiator,
        handleHex: String = "",
        qrPayload: String,
        manualCode: String = "",
        boxAHex: String = "",
        boxBHex: String = "",
        peerUserFp: String = "",
        safetyCode: String,
        proposedName: String = "",
        alias: String = "",
        expiresAt: Date,
        safetyCodeConfirmed: Bool = false
    ) {
        self.id = id
        self.role = role
        self.handleHex = handleHex
        self.qrPayload = qrPayload
        self.manualCode = manualCode
        self.boxAHex = boxAHex
        self.boxBHex = boxBHex
        self.peerUserFp = peerUserFp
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
    public let createdAt: Date
    public let text: String
    public var state: APReminderState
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
        createdAt: Date = Date(),
        text: String,
        state: APReminderState,
        repeatWeekdaysMask: UInt8 = 0
    ) {
        self.id = id
        self.conversationId = conversationId
        self.senderName = senderName
        self.isOutgoing = isOutgoing
        self.fireAt = fireAt
        self.createdAt = createdAt
        self.text = text
        self.state = state
        self.repeatWeekdaysMask = repeatWeekdaysMask & 0x7F
    }

    /// Computes remaining progress ratio in `[0.03, 1.0]` for the draining time bar in *Píšu sám sobě*.
    public func drainingProgress(at now: Date = Date()) -> Double {
        if state == .ringing { return 1.0 }
        let remaining = max(0.0, fireAt.timeIntervalSince(now))
        let totalWindow = max(60.0, fireAt.timeIntervalSince(createdAt) > 60 ? fireAt.timeIntervalSince(createdAt) : (remaining > 86_400 ? 7 * 86_400.0 : 86_400.0))
        return min(1.0, max(0.03, remaining / totalWindow))
    }

    public func nextRepeatingFireDate(after referenceDate: Date, calendar: Calendar = .current) -> Date? {
        let mask = repeatWeekdaysMask & 0x7F
        guard mask != 0 else { return nil }

        let timeComps = calendar.dateComponents([.hour, .minute, .second], from: fireAt)
        for dayOffset in 1...7 {
            guard let candidateDay = calendar.date(byAdding: .day, value: dayOffset, to: referenceDate) else {
                continue
            }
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

// MARK: - Notification Categories, Sound Gallery (Systémový A..F · 440–880 Hz) & Lock Screen Privacy

public enum APNotificationCategory: String, Sendable, Equatable, CaseIterable, Identifiable {
    case directMessage
    case groupMessage
    case contactOnline
    case bigTransfer
    case reminder
    case securityAlert

    public var id: String { rawValue }

    public var title: String {
        localizedTitle(in: .cs)
    }

    public func localizedTitle(in lang: APLanguage) -> String {
        switch self {
        case .directMessage: return lang.tr("Přímá zpráva (1:1)", "Direct message (1:1)")
        case .groupMessage: return lang.tr("Skupinová zpráva", "Group message")
        case .contactOnline: return lang.tr("Kontakt je online", "Contact online alert")
        case .bigTransfer: return lang.tr("Big Transfer (> 8 MB)", "Big Transfer (> 8 MB)")
        case .reminder: return lang.tr("Časová připomínka / Budík", "Timed reminder / Alarm")
        case .securityAlert: return lang.tr("Bezpečnostní upozornění", "Security alert")
        }
    }

    public func localizedDescription(in lang: APLanguage) -> String {
        switch self {
        case .directMessage: return lang.tr("Příchozí E2EE zpráva od kontaktu", "Incoming E2EE message from contact")
        case .groupMessage: return lang.tr("Zpráva ve skupinové konverzaci", "Message in group conversation")
        case .contactOnline: return lang.tr("Upozornění po návratu kontaktu online", "Alert when watched contact returns online")
        case .bigTransfer: return lang.tr("Žádost nebo dokončení velkého přenosu", "Large transfer offer or completion")
        case .reminder: return lang.tr("Opakované vyzvánění budíku do potvrzení", "Looping alarm ring until confirmed")
        case .securityAlert: return lang.tr("Žádost R2 o schválení nového zařízení", "R2 new device approval request")
        }
    }

    public var isLoopingAlarm: Bool {
        self == .reminder
    }

    public var systemImage: String {
        switch self {
        case .directMessage: return "bubble.left.fill"
        case .groupMessage: return "person.3.fill"
        case .contactOnline: return "circle.fill"
        case .bigTransfer: return "arrow.down.doc.fill"
        case .reminder: return "alarm.fill"
        case .securityAlert: return "checkmark.shield.fill"
        }
    }
}

/// Variant 2 Sound Gallery (`Systémový A..F` `440–880 Hz` + `Ticho / Silent`).
public enum APNotificationSound: String, Sendable, Equatable, CaseIterable, Identifiable {
    case systemA = "system_a"
    case systemB = "system_b"
    case systemC = "system_c"
    case systemD = "system_d"
    case systemE = "system_e"
    case systemF = "system_f"
    case silent = "silent"

    // Legacy raw-value decoding compatibility
    public static func fromWireValue(_ raw: String) -> APNotificationSound {
        if let direct = APNotificationSound(rawValue: raw) {
            return direct
        }
        switch raw {
        case "systemDefault": return .systemA
        case "cleanChime": return .systemB
        case "softTap": return .systemC
        case "pianoChord": return .systemE
        default: return .systemA
        }
    }

    public var id: String { rawValue }

    public var frequencyHz: Int {
        switch self {
        case .systemA: return 440
        case .systemB: return 528
        case .systemC: return 587
        case .systemD: return 659
        case .systemE: return 740
        case .systemF: return 880
        case .silent: return 0
        }
    }

    public var isTriangleWave: Bool {
        self == .systemC || self == .systemF
    }

    public var title: String {
        localizedTitle(in: .cs)
    }

    public func localizedTitle(in lang: APLanguage) -> String {
        switch self {
        case .systemA: return lang.tr("Systémový A", "System A")
        case .systemB: return lang.tr("Systémový B", "System B")
        case .systemC: return lang.tr("Systémový C", "System C")
        case .systemD: return lang.tr("Systémový D", "System D")
        case .systemE: return lang.tr("Systémový E", "System E")
        case .systemF: return lang.tr("Systémový F", "System F")
        case .silent: return lang.tr("Ticho", "Silent")
        }
    }

    public func badgeLabel(in lang: APLanguage) -> String {
        if self == .silent {
            return localizedTitle(in: lang)
        }
        return "\(localizedTitle(in: lang)) · \(frequencyHz) Hz"
    }
}

public enum APLockScreenPrivacy: String, Sendable, Equatable, CaseIterable, Identifiable {
    case senderOnly
    case fullPreview
    case hidden

    public var id: String { rawValue }

    public var title: String {
        localizedTitle(in: .cs)
    }

    public func localizedTitle(in lang: APLanguage) -> String {
        switch self {
        case .senderOnly: return APStrings.string("lock.sender.title", language: lang)
        case .fullPreview: return APStrings.string("lock.full.title", language: lang)
        case .hidden: return APStrings.string("lock.hidden.title", language: lang)
        }
    }

    public func localizedLegend(in lang: APLanguage) -> String {
        switch self {
        case .senderOnly: return APStrings.string("lock.sender.legend", language: lang)
        case .fullPreview: return APStrings.string("lock.full.legend", language: lang)
        case .hidden: return APStrings.string("lock.hidden.legend", language: lang)
        }
    }

    public func previewTitle(in lang: APLanguage) -> String {
        switch self {
        case .senderOnly, .fullPreview: return "Martin Novák"
        case .hidden: return "APChat"
        }
    }

    public func previewBody(in lang: APLanguage) -> String {
        switch self {
        case .senderOnly: return lang.tr("Nová šifrovaná zpráva", "New encrypted message")
        case .fullPreview: return lang.tr("Jasně, platí. Pošlu ti podklady.", "Sounds good. Sending the files over.")
        case .hidden: return lang.tr("Máte novou zprávu", "You have a new message")
        }
    }
}

public struct APNotificationPreferences: Sendable, Equatable {
    public var sounds: [APNotificationCategory: APNotificationSound]
    public var lockScreenPrivacy: APLockScreenPrivacy

    public static let `default` = APNotificationPreferences(
        sounds: [
            .directMessage: .systemB,
            .groupMessage: .systemC,
            .contactOnline: .systemD,
            .bigTransfer: .systemA,
            .reminder: .systemE,
            .securityAlert: .systemF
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
        sounds[category] ?? .systemA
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

// MARK: - Core Port Protocol (Direct bridge target for apchat_c_v2.h · Zero Preview Fallbacks in Sources/)

public protocol APChatCorePort: Sendable {
    var isDeviceRegistered: Bool { get }
    var selfDeviceIdHex: String { get }
    var selfUserFpHex: String { get }
    func setWakeCallback(_ callback: (@Sendable () -> Void)?)
    func drainEvents() -> [APCoreEvent]

    func onForeground()
    func onBackground()
    func onNetworkChanged()

    func gatewayState() -> APGatewayState
    func fetchGatewaySnapshot() -> APGatewaySnapshot
    func fetchDevices() -> [APAccountDevice]

    /// Configures gateway via `apchat_v2_gateway_configure`:
    /// empty `primaryServiceKeyHex` automatically uses `_ap.<FQDN>` DNS TXT lookup over DoH!
    func configureGateway(
        primaryRelay: String,
        primaryServiceKeyHex: String?,
        secondaryRelay: String?,
        secondaryServiceKeyHex: String?,
        connect: Bool
    ) throws -> APGatewaySnapshot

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
    func submitTotpCode(_ totpCode: String) throws -> APGatewaySnapshot
    func pairApprove(pairingIdHex: String, approve: Bool) throws -> APGatewaySnapshot
    func revokeDevice(deviceIdHex: String) throws

    func exportBackup(path: String, passphrase: String, includeBlobs: Bool) throws
    func importBackup(path: String, passphrase: String) throws -> APBackupImportSummary

    func myPresence() -> APPresenceState
    func setMyPresence(_ state: APPresenceState)

    func fetchConversations() -> [APConversation]
    func fetchMessages(conversationId: String) -> [APMessage]
    func sendMessage(conversationId: String, text: String, isQuickAck: Bool) -> APMessage
    /// Sends a read receipt ONLY (`mark_read`) with zero text message bubble!
    func markConversationRead(conversationId: String) throws
    func importAttachmentFile(url: URL, conversationId: String, caption: String?) throws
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

    // Canonical Invite & Two-Phase Safety Code Verification (C-04, M-33, M-41)
    func parseInvite(_ uriOrCode: String) throws -> APInviteParsed
    func createInvite(displayName: String) throws -> APPairingSession
    func acceptInvite(uriOrCode: String, boxAHex: String?, displayName: String) throws -> APPairingSession
    func completeInvite(handleHex: String, boxBHex: String?) throws -> APPairingSession
    func verifyContactSafetyCode(userFpHex: String, safetyCode: String) throws

    func createPairingSession() -> APPairingSession?
    func verifyInviteCode(_ code: String) -> APPairingSession?
    func completePairing(sessionId: String, alias: String) -> APContact?
    func rejectPairing(sessionId: String)

    func lastStructuredError() -> APStructuredCoreError?
    func wipeDevice() throws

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
    var isDeviceRegistered: Bool { false }
    var selfDeviceIdHex: String { "" }
    var selfUserFpHex: String { "" }
    func onForeground() {}
    func onBackground() {}
    func onNetworkChanged() {}
    func fetchDevices() -> [APAccountDevice] { [] }

    func configureGateway(
        primaryRelay: String,
        primaryServiceKeyHex: String? = nil,
        secondaryRelay: String? = nil,
        secondaryServiceKeyHex: String? = nil,
        connect: Bool = true
    ) throws -> APGatewaySnapshot {
        var snap = try setRelayConfiguration(
            primaryRelay: primaryRelay,
            primaryServiceKeyHex: primaryServiceKeyHex ?? "",
            secondaryRelay: secondaryRelay,
            secondaryServiceKeyHex: secondaryServiceKeyHex
        )
        if connect && snap.hasTransport {
            snap = try connectGateway()
        }
        return snap
    }

    func submitTotpCode(_ totpCode: String) throws -> APGatewaySnapshot {
        try registerAccount(email: nil, totpCode: totpCode, cancel: false)
    }

    func markConversationRead(conversationId: String) throws {}
    func importAttachmentFile(url: URL, conversationId: String, caption: String? = nil) throws {}

    func parseInvite(_ uriOrCode: String) throws -> APInviteParsed {
        throw APStructuredCoreError(rc: 5, code: "unsupported", category: "protocol", errorDomain: "invite", subcode: "unsupported")
    }
    func createInvite(displayName: String) throws -> APPairingSession {
        throw APStructuredCoreError(rc: 5, code: "unsupported", category: "protocol", errorDomain: "invite", subcode: "unsupported")
    }
    func acceptInvite(uriOrCode: String, boxAHex: String? = nil, displayName: String) throws -> APPairingSession {
        throw APStructuredCoreError(rc: 5, code: "unsupported", category: "protocol", errorDomain: "invite", subcode: "unsupported")
    }
    func completeInvite(handleHex: String, boxBHex: String? = nil) throws -> APPairingSession {
        throw APStructuredCoreError(rc: 5, code: "unsupported", category: "protocol", errorDomain: "invite", subcode: "unsupported")
    }
    func verifyContactSafetyCode(userFpHex: String, safetyCode: String) throws {}

    func sendReminder(conversationId: String, fireAt: Date, text: String) -> APReminder {
        sendReminder(conversationId: conversationId, fireAt: fireAt, text: text, repeatWeekdaysMask: 0)
    }
}
