import Foundation
import Observation
import SwiftUI

// MARK: - Navigation & Filter Enums

public enum APAppTab: String, CaseIterable, Identifiable, Sendable {
    case contacts
    case chats
    case settings
    case totp

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .contacts: return "Kontakty"
        case .chats: return "Chaty"
        case .settings: return "Nastavení"
        case .totp: return "TOTP"
        }
    }

    public var systemImage: String {
        switch self {
        case .contacts: return "person.2.fill"
        case .chats: return "bubble.left.and.bubble.right.fill"
        case .settings: return "slider.horizontal.3"
        case .totp: return "key.viewfinder"
        }
    }
}

public enum APConversationFilter: String, CaseIterable, Identifiable, Sendable {
    case all
    case unread
    case groups

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .all: return "Vše"
        case .unread: return "Nepřečtené"
        case .groups: return "Skupiny"
        }
    }
}

public enum APComposerAction: Sendable, Equatable {
    case send
    case quickAck

    public var buttonTitle: String {
        switch self {
        case .send: return "Odeslat"
        case .quickAck: return "Mám to ✓"
        }
    }

    public var systemImage: String {
        switch self {
        case .send: return "arrow.up.circle.fill"
        case .quickAck: return "checkmark.circle.fill"
        }
    }
}

// MARK: - Thread-Safe Wake Coalescer

private final class WakeCoalescer: @unchecked Sendable {
    private let lock = NSLock()
    private var scheduled: Bool = false

    func trySchedule() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if scheduled { return false }
        scheduled = true
        return true
    }

    func reset() {
        lock.lock()
        scheduled = false
        lock.unlock()
    }
}

// MARK: - Main App ViewModel (Layer 1 — Zero UI layout logic, Zero TOTP secrets)

@MainActor
@Observable
public final class AppViewModel {
    private let core: APChatCorePort
    @ObservationIgnored private let wakeCoalescer = WakeCoalescer()
    @ObservationIgnored private var wakeScheduled: Bool = false

    public var gatewayState: APGatewayState
    public var gatewaySnapshot: APGatewaySnapshot
    public var accountDevices: [APAccountDevice]
    public var backupStatusMessage: String?
    /// Effective presence reported to core (`.unavailable` whenever `isInvisible == true`).
    public var myPresence: APPresenceState
    /// Separated global visibility state (DRY §2.2): toggling Sleep NEVER exposes an invisible user.
    public var isInvisible: Bool
    /// Separated Sleep mode state (DRY §2.2): independent from `isInvisible`.
    public var isSleep: Bool
    public var conversations: [APConversation]
    public var selectedConversationId: String?
    public var conversationFilter: APConversationFilter = .all
    public var searchText: String = ""

    public var messages: [APMessage] = []
    public var reminders: [APReminder] = []
    public var allReminders: [APReminder] = []
    public var draftText: String = ""

    public var scratchpads: [APScratchpad] = []
    public var selectedScratchpadId: String?
    public var isShowingScratchpad: Bool = false

    public var contacts: [APContact]
    public var selectedContactId: String?
    public var activePairingSession: APPairingSession?
    public var pairingRejectionNotice: String?

    public var activeCall: APActiveCall?
    public var notificationPreferences: APNotificationPreferences

    /// 6stavova R1/R2 diagnostika (DNS/offline, MITM bez Ignorovat, TOTP lockout, failover, SE, DB/disk).
    public var diagnosticState: APDiagnosticState?
    public private(set) var diagnosticLockoutUntil: Date?

    /// First-run onboarding gate: `true` for registered devices / preview tests,
    /// `false` when production core reports an unregistered device.
    public var isRegistered: Bool
    public private(set) var registrationResult: APDeviceRegistrationResult?

    public var selectedTab: APAppTab = .chats
    /// Variant 2 default is Dark Mode (Deep Graphite `#121316`).
    public var colorScheme: ColorScheme = .dark
    /// Active calm color palette (`terracotta`, `nocturno`, `niceday`, `slate`).
    public var paletteId: String = "terracotta"
    /// Surface translucency over wallpaper (Dark 0.72...1.0, Light 0.80...1.0).
    public var surfaceAlpha: Double = 0.90
    /// Background wallpaper style (`outline`, `grid`, `none`).
    public var wallpaperId: String = "outline"

    /// Hook invoked immediately when user navigates away from `.totp` tab,
    /// allowing the isolated `TotpVaultViewModel` to lock without sharing state with `APChatCorePort`.
    public var onLeaveTotpTab: (() -> Void)?

    public init(core: APChatCorePort, isRegistered: Bool? = nil) {
        self.core = core
        let initialGatewaySnapshot = core.fetchGatewaySnapshot()
        self.gatewaySnapshot = initialGatewaySnapshot
        self.accountDevices = core.fetchDevices()
        self.isRegistered = isRegistered ?? core.isDeviceRegistered
        self.gatewayState = core.gatewayState()
        let initialPresence = core.myPresence()
        self.myPresence = initialPresence
        self.isInvisible = initialGatewaySnapshot.invisible || (initialPresence == .unavailable)
        self.isSleep = (initialPresence == .sleep)
        self.conversations = core.fetchConversations()
        self.contacts = core.fetchContacts()
        self.notificationPreferences = core.fetchNotificationPreferences()
        self.allReminders = core.fetchAllReminders()
        self.activeCall = core.fetchActiveCall()

        if initialGatewaySnapshot.gatewayStateCode == .pinMismatchMitm {
            self.diagnosticState = .mitmPinMismatch(
                relayAddress: initialGatewaySnapshot.relay.isEmpty ? "relay.example.test:443" : initialGatewaySnapshot.relay,
                detail: "pin_mismatch_mitm"
            )
        }

        let initialConversation = conversations.first(where: { $0.id == "conv-klara" }) ?? conversations.first
        self.selectedConversationId = initialConversation?.id
        self.selectedContactId = contacts.first?.id

        if let convId = selectedConversationId {
            self.messages = core.fetchMessages(conversationId: convId)
            self.reminders = core.fetchReminders(conversationId: convId)
            self.scratchpads = core.fetchScratchpads(conversationId: convId)
            self.selectedScratchpadId = scratchpads.first?.id
        }

        // Zero-polling wake callback registration with coalescing (maps directly to apchat_set_wake_callback).
        let coalescer = self.wakeCoalescer
        core.setWakeCallback { [weak self] in
            guard coalescer.trySchedule() else { return }
            Task { @MainActor [weak self] in
                guard let self else {
                    coalescer.reset()
                    return
                }
                self.wakeScheduled = true
                self.handleCoreWake()
            }
        }
    }

    // MARK: - Computed Projections

    public var composerAction: APComposerAction {
        draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? .quickAck : .send
    }

    public var selectedConversation: APConversation? {
        guard let selectedConversationId else { return nil }
        return conversations.first(where: { $0.id == selectedConversationId })
    }

    public var selectedContact: APContact? {
        guard let selectedContactId else { return nil }
        return contacts.first(where: { $0.id == selectedContactId })
    }

    public var selectedScratchpad: APScratchpad? {
        guard let selectedScratchpadId else { return scratchpads.first }
        return scratchpads.first(where: { $0.id == selectedScratchpadId }) ?? scratchpads.first
    }

    /// Chronological queue of active alarms across all conversations (ringing first, then earliest `fireAt`).
    public var nextActiveAlarm: APReminder? {
        allReminders
            .filter { $0.state == .ringing || $0.state == .accepted }
            .sorted { lhs, rhs in
                if (lhs.state == .ringing) != (rhs.state == .ringing) {
                    return lhs.state == .ringing
                }
                if lhs.fireAt != rhs.fireAt {
                    return lhs.fireAt < rhs.fireAt
                }
                return lhs.id < rhs.id
            }
            .first
    }

    /// Port jadra (nikdy nenese TOTP tajemstvi).
    public var corePort: APChatCorePort {
        core
    }

    /// Vlastni budiky patrici do konverzace Pisu sam sobe (`conv-self` nebo `.selfNotes`), serazene chronologicky.
    public var selfReminders: [APReminder] {
        let selfConvIds: Set<String> = {
            var ids: Set<String> = ["conv-self"]
            for conv in conversations where conv.kind == .selfNotes {
                ids.insert(conv.id)
            }
            return ids
        }()
        return allReminders
            .filter { selfConvIds.contains($0.conversationId) && $0.state != .declined && $0.state != .acknowledged }
            .sorted { lhs, rhs in
                if (lhs.state == .ringing) != (rhs.state == .ringing) {
                    return lhs.state == .ringing
                }
                return lhs.fireAt < rhs.fireAt
            }
    }

    public var filteredConversations: [APConversation] {
        let trimmedSearch = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return conversations.filter { conv in
            let matchesFilter: Bool
            switch conversationFilter {
            case .all:
                matchesFilter = true
            case .unread:
                matchesFilter = conv.unreadCount > 0
            case .groups:
                if case .group = conv.kind {
                    matchesFilter = true
                } else {
                    matchesFilter = false
                }
            }
            guard matchesFilter else { return false }
            if trimmedSearch.isEmpty { return true }
            return conv.title.lowercased().contains(trimmedSearch)
                || conv.lastMessagePreview.lowercased().contains(trimmedSearch)
        }
    }

    // MARK: - Navigation & Theme

    public func selectTab(_ newTab: APAppTab) {
        let previous = selectedTab
        selectedTab = newTab
        if previous == .totp && newTab != .totp {
            onLeaveTotpTab?()
        }
    }

    public func toggleColorScheme() {
        colorScheme = (colorScheme == .dark) ? .light : .dark
    }

    // MARK: - 6-State R1/R2 Diagnostics & Zero-Brick Device Wipe

    public func applyDiagnosticState(_ state: APDiagnosticState?, now: Date = Date()) {
        diagnosticState = state
        if case .totpLockout(let seconds, _) = state {
            diagnosticLockoutUntil = now.addingTimeInterval(TimeInterval(max(1, seconds)))
        } else {
            diagnosticLockoutUntil = nil
        }
    }

    public func applyStructuredError(
        _ error: APStructuredCoreError,
        relayAddress: String = "",
        now: Date = Date()
    ) {
        if let mapped = APDiagnosticState.from(structuredError: error, relayAddress: relayAddress) {
            applyDiagnosticState(mapped, now: now)
        }
    }

    /// Zavre diagnosticky banner pouze pokud to stav dovoluje.
    /// MITM pin mismatch banner (`mitmPinMismatch` / `pin_mismatch_mitm`) NIKDY nelze ignorovat ani zavrit.
    @discardableResult
    public func dismissDiagnosticBanner() -> Bool {
        if gatewaySnapshot.gatewayStateCode == .pinMismatchMitm {
            return false
        }
        guard let current = diagnosticState, current.canDismissOrIgnore else {
            return false
        }
        diagnosticState = nil
        diagnosticLockoutUntil = nil
        return true
    }

    public func diagnosticLockoutRemainingSeconds(at date: Date = Date()) -> Int {
        guard let until = diagnosticLockoutUntil else {
            if case .totpLockout(let seconds, _) = diagnosticState {
                return max(0, seconds)
            }
            return 0
        }
        return max(0, Int(ceil(until.timeIntervalSince(date))))
    }

    public func syncDiagnosticsFromCore(now: Date = Date()) {
        gatewaySnapshot = core.fetchGatewaySnapshot()
        accountDevices = core.fetchDevices()
        gatewayState = core.gatewayState()

        if gatewaySnapshot.gatewayStateCode == .pinMismatchMitm {
            applyDiagnosticState(
                .mitmPinMismatch(
                    relayAddress: gatewaySnapshot.relay.isEmpty ? "relay.example.test:443" : gatewaySnapshot.relay,
                    detail: "pin_mismatch_mitm"
                ),
                now: now
            )
            return
        }

        if gatewaySnapshot.gatewayStateCode == .connectedSecondary {
            applyDiagnosticState(
                .secondaryRelayFailover(
                    primaryRelay: gatewaySnapshot.relay.isEmpty ? "relay.example.test:443" : gatewaySnapshot.relay,
                    secondaryRelay: gatewaySnapshot.secondaryRelay.isEmpty ? "relay2.example.test:443" : gatewaySnapshot.secondaryRelay
                ),
                now: now
            )
            return
        }

        if case .failover(_, let primary, let secondary) = gatewayState {
            applyDiagnosticState(.secondaryRelayFailover(primaryRelay: primary, secondaryRelay: secondary), now: now)
            return
        }

        if gatewaySnapshot.gatewayStateCode == .offlineRetrying {
            if case .mitmPinMismatch = diagnosticState {
                return
            }
            applyDiagnosticState(.dnsOffline(detail: "offline_retrying"), now: now)
            return
        }

        if let err = core.lastStructuredError() {
            applyStructuredError(err, relayAddress: gatewaySnapshot.relay, now: now)
        }
    }

    @discardableResult
    public func wipeDevice() -> Bool {
        do {
            try core.wipeDevice()
            isRegistered = false
            registrationResult = nil
            activePairingSession = nil
            return true
        } catch {
            applyDiagnosticState(.storageCorruptOrFull(detail: error.localizedDescription))
            return false
        }
    }

    // MARK: - Device Registration (R1 / R2), Relay Configuration & Encrypted Backup

    /// Ulozi dokonceny vysledek registrace (R1 nebo R2), odemkne First-Run branu a prepne na Chaty.
    public func completeRegistration(_ result: APDeviceRegistrationResult) {
        let trimmedId = result.deviceIdSha256.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else { return }
        registrationResult = result
        gatewaySnapshot = core.fetchGatewaySnapshot()
        accountDevices = core.fetchDevices()
        isRegistered = true
        selectedTab = .chats
    }

    public func completeRegistration(deviceIdSha256: String) {
        completeRegistration(APDeviceRegistrationResult(deviceIdSha256: deviceIdSha256))
    }

    @discardableResult
    public func configureRelaysAndConnect(
        primaryRelay: String,
        primaryServiceKeyHex: String,
        secondaryRelay: String? = nil,
        secondaryServiceKeyHex: String? = nil,
        connectImmediately: Bool = true
    ) throws -> APGatewaySnapshot {
        var snap = try core.setRelayConfiguration(
            primaryRelay: primaryRelay,
            primaryServiceKeyHex: primaryServiceKeyHex,
            secondaryRelay: secondaryRelay,
            secondaryServiceKeyHex: secondaryServiceKeyHex
        )
        if connectImmediately && snap.hasTransport {
            snap = try core.connectGateway()
        }
        gatewaySnapshot = snap
        syncDiagnosticsFromCore()
        return snap
    }

    @discardableResult
    public func registerAccountR1(email: String? = nil, totpCode: String? = nil, cancel: Bool = false) throws -> APGatewaySnapshot {
        let snap = try core.registerAccount(email: email, totpCode: totpCode, cancel: cancel)
        gatewaySnapshot = snap
        if snap.registered {
            isRegistered = true
        }
        syncDiagnosticsFromCore()
        return snap
    }

    @discardableResult
    public func pairDeviceR2(
        email: String? = nil,
        totpCode: String? = nil,
        confirmPairing: Bool = false,
        discard: Bool = false
    ) throws -> APGatewaySnapshot {
        let snap = try core.pairStart(
            email: email,
            totpCode: totpCode,
            confirmPairing: confirmPairing,
            discard: discard
        )
        gatewaySnapshot = snap
        if snap.registered {
            isRegistered = true
        }
        syncDiagnosticsFromCore()
        return snap
    }

    @discardableResult
    public func approvePendingDeviceRequest(pairingIdHex: String, approve: Bool) -> Bool {
        do {
            gatewaySnapshot = try core.pairApprove(pairingIdHex: pairingIdHex, approve: approve)
            accountDevices = core.fetchDevices()
            return true
        } catch {
            syncDiagnosticsFromCore()
            return false
        }
    }

    @discardableResult
    public func revokeAccountDevice(deviceIdHex: String) -> Bool {
        do {
            try core.revokeDevice(deviceIdHex: deviceIdHex)
            accountDevices = core.fetchDevices()
            return true
        } catch {
            syncDiagnosticsFromCore()
            return false
        }
    }

    @discardableResult
    public func exportEncryptedBackup(path: String, passphrase: String, includeBlobs: Bool = true) -> Bool {
        do {
            try core.exportBackup(path: path, passphrase: passphrase, includeBlobs: includeBlobs)
            backupStatusMessage = "Šifrovaná záloha úspěšně exportována."
            return true
        } catch {
            backupStatusMessage = "Export zálohy selhal: \(error.localizedDescription)"
            syncDiagnosticsFromCore()
            return false
        }
    }

    @discardableResult
    public func importEncryptedBackup(path: String, passphrase: String) -> APBackupImportSummary? {
        do {
            let summary = try core.importBackup(path: path, passphrase: passphrase)
            conversations = core.fetchConversations()
            contacts = core.fetchContacts()
            allReminders = core.fetchAllReminders()
            if let convId = selectedConversationId {
                messages = core.fetchMessages(conversationId: convId)
                reminders = core.fetchReminders(conversationId: convId)
                scratchpads = core.fetchScratchpads(conversationId: convId)
            }
            backupStatusMessage = "Záloha obnovena (\(summary.dbBytesRestored) B DB, \(summary.blobsImported) příloh)."
            return summary
        } catch {
            backupStatusMessage = "Import zálohy selhal: \(error.localizedDescription)"
            syncDiagnosticsFromCore()
            return nil
        }
    }

    // MARK: - Core Event Wake & Lifecycle

    public func handleCoreWake() {
        wakeScheduled = false
        wakeCoalescer.reset()

        let events = core.drainEvents()
        guard !events.isEmpty else { return }
        for event in events {
            if case .callUpdated(let updatedCall) = event {
                activeCall = updatedCall
            }
        }
        conversations = core.fetchConversations()
        contacts = core.fetchContacts()
        allReminders = core.fetchAllReminders()
        activeCall = core.fetchActiveCall() ?? activeCall
        syncDiagnosticsFromCore()
        if let convId = selectedConversationId {
            messages = core.fetchMessages(conversationId: convId)
            reminders = core.fetchReminders(conversationId: convId)
            scratchpads = core.fetchScratchpads(conversationId: convId)
        }
    }

    public func onForeground() {
        core.onForeground()
        syncDiagnosticsFromCore()
    }

    public func onBackground() {
        core.onBackground()
    }

    public func onNetworkChanged() {
        core.onNetworkChanged()
    }

    // MARK: - Presence & Conversations

    private var effectivePresence: APPresenceState {
        if isInvisible { return .unavailable }
        return isSleep ? .sleep : .available
    }

    private func syncEffectivePresenceToCore() {
        let next = effectivePresence
        myPresence = next
        core.setInvisible(isInvisible)
        core.setMyPresence(next)
    }

    public func setMyPresence(_ state: APPresenceState) {
        switch state {
        case .unavailable:
            isInvisible = true
        case .sleep:
            isInvisible = false
            isSleep = true
        case .available:
            isInvisible = false
            isSleep = false
        }
        syncEffectivePresenceToCore()
    }

    /// Prepinac globalni viditelnosti v horni liste: Online (`isInvisible = false`) <-> Skryty (`isInvisible = true`).
    /// Never alters `isSleep`.
    public func toggleGlobalVisibility() {
        isInvisible.toggle()
        syncEffectivePresenceToCore()
    }

    /// Independent Sleep mode toggle: clicking Sleep while `isInvisible == true` NEVER exposes the user!
    public func toggleSleepMode() {
        isSleep.toggle()
        syncEffectivePresenceToCore()
    }

    public func selectConversation(_ conversationId: String) {
        selectedConversationId = conversationId
        messages = core.fetchMessages(conversationId: conversationId)
        reminders = core.fetchReminders(conversationId: conversationId)
        scratchpads = core.fetchScratchpads(conversationId: conversationId)
        selectedScratchpadId = scratchpads.first?.id
        isShowingScratchpad = false
    }

    // MARK: - Messaging & Big Transfer

    /// Executes the contextual composer button:
    /// - Empty draft -> sends quick acknowledgement (`isQuickAck: true`)
    /// - Non-empty draft -> sends the trimmed message (`isQuickAck: false`)
    @discardableResult
    public func submitComposer() -> APMessage? {
        guard let conversationId = selectedConversationId else { return nil }
        let action = composerAction
        let message: APMessage

        switch action {
        case .quickAck:
            message = core.sendMessage(conversationId: conversationId, text: "Mám to ✓", isQuickAck: true)
        case .send:
            let trimmed = draftText.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return nil }
            draftText = ""
            message = core.sendMessage(conversationId: conversationId, text: trimmed, isQuickAck: false)
        }

        messages = core.fetchMessages(conversationId: conversationId)
        conversations = core.fetchConversations()
        return message
    }

    public func acceptBigTransfer(messageId: String) {
        guard let conversationId = selectedConversationId else { return }
        _ = core.acceptBigTransfer(conversationId: conversationId, messageId: messageId)
        messages = core.fetchMessages(conversationId: conversationId)
    }

    // MARK: - Scratchpads

    public func createScratchpad(title: String) {
        guard let conversationId = selectedConversationId else { return }
        let pad = core.createScratchpad(conversationId: conversationId, title: title)
        scratchpads = core.fetchScratchpads(conversationId: conversationId)
        selectedScratchpadId = pad.id
    }

    public func renameScratchpad(padId: String, newTitle: String) {
        guard let conversationId = selectedConversationId else { return }
        _ = core.renameScratchpad(conversationId: conversationId, padId: padId, newTitle: newTitle)
        scratchpads = core.fetchScratchpads(conversationId: conversationId)
    }

    public func commitScratchpadWordBoundary(padId: String, newContent: String) {
        guard let conversationId = selectedConversationId else { return }
        _ = core.commitScratchpadWordBoundary(conversationId: conversationId, padId: padId, newContent: newContent)
        scratchpads = core.fetchScratchpads(conversationId: conversationId)
    }

    /// Evaluates word-boundary commit rules in the ViewModel layer (zero business logic in Views).
    public func handleScratchpadTextChange(padId: String, newContent: String) {
        guard let last = newContent.last, last.isWhitespace || ".!?,;:".contains(last) else {
            return
        }
        commitScratchpadWordBoundary(padId: padId, newContent: newContent)
    }

    // MARK: - Contacts & QR Pairing

    public func updateContact(_ contact: APContact) {
        core.updateContact(contact)
        contacts = core.fetchContacts()
    }

    public func removeContact(contactId: String) {
        core.removeContact(contactId: contactId)
        contacts = core.fetchContacts()
        if selectedContactId == contactId {
            selectedContactId = contacts.first?.id
        }
    }

    public func toggleContactBlocked(contactId: String) {
        guard var contact = contacts.first(where: { $0.id == contactId }) else { return }
        contact.isBlocked.toggle()
        core.updateContact(contact)
        contacts = core.fetchContacts()
    }

    @discardableResult
    public func createGroup(title: String, memberCount: Int = 2) -> APConversation {
        let created = core.createGroupConversation(title: title, memberCount: memberCount)
        conversations = core.fetchConversations()
        selectedConversationId = created.id
        return created
    }

    public func toggleContactVisibility(contactId: String) {
        guard let contact = contacts.first(where: { $0.id == contactId }) else { return }
        let next: APContactVisibility = (contact.visibility == .visible) ? .invisible : .visible
        core.updateContactVisibility(contactId: contactId, visibility: next)
        contacts = core.fetchContacts()
    }

    public func toggleContactOnlineAlert(contactId: String) {
        guard let contact = contacts.first(where: { $0.id == contactId }) else { return }
        core.updateContactOnlineAlert(contactId: contactId, enabled: !contact.onlineAlertEnabled)
        contacts = core.fetchContacts()
    }

    public func addContactAttribute(contactId: String, key: String, value: String) {
        let trimmedKey = key.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedVal = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKey.isEmpty, !trimmedVal.isEmpty else { return }
        core.addCustomAttribute(contactId: contactId, key: trimmedKey, value: trimmedVal)
        contacts = core.fetchContacts()
    }

    public func startPairingSession() {
        pairingRejectionNotice = nil
        activePairingSession = core.createPairingSession()
    }

    public func refreshPairingSession() {
        if let current = activePairingSession {
            core.rejectPairing(sessionId: current.id)
        }
        pairingRejectionNotice = nil
        activePairingSession = core.createPairingSession()
    }

    @discardableResult
    public func verifyManualInviteCode(_ code: String) -> Bool {
        guard let verified = core.verifyInviteCode(code) else {
            return false
        }
        pairingRejectionNotice = nil
        activePairingSession = verified
        return true
    }

    /// Odmitne parovani pri nesouladu 64-hex safetyCode (`invite_reject`).
    public func rejectPairingSession() {
        guard let session = activePairingSession else { return }
        core.rejectPairing(sessionId: session.id)
        activePairingSession = nil
        pairingRejectionNotice = "Párování bylo zamítnuto (nesoulad kódu bezpečnosti · invite_reject)."
    }

    public func updatePairingAlias(_ alias: String) {
        activePairingSession?.alias = alias
    }

    public func togglePairingSafetyConfirmed() {
        activePairingSession?.safetyCodeConfirmed.toggle()
    }

    public func canCompletePairing(at date: Date = Date()) -> Bool {
        guard let session = activePairingSession else { return false }
        let trimmedAlias = session.alias.trimmingCharacters(in: .whitespacesAndNewlines)
        return session.safetyCodeConfirmed && !trimmedAlias.isEmpty && session.expiresAt > date
    }

    @discardableResult
    public func completePairing(alias: String? = nil, at date: Date = Date()) -> APContact? {
        guard let session = activePairingSession else { return nil }
        let chosenAlias = (alias ?? session.alias).trimmingCharacters(in: .whitespacesAndNewlines)
        guard session.safetyCodeConfirmed, !chosenAlias.isEmpty, session.expiresAt > date else {
            return nil
        }
        guard let added = core.completePairing(sessionId: session.id, alias: chosenAlias) else {
            return nil
        }
        contacts = core.fetchContacts()
        selectedContactId = added.id
        activePairingSession = nil
        return added
    }

    public func dismissPairingSession() {
        activePairingSession = nil
    }

    // MARK: - Calls

    public func startCall(peerName: String, kind: APCallKind) {
        activeCall = core.startCall(conversationId: selectedConversationId, peerName: peerName, kind: kind)
    }

    public func toggleMusicMode() {
        activeCall = core.toggleCallMusicMode()
    }

    public func toggleMute() {
        activeCall = core.toggleCallMute()
    }

    public func toggleCamera() {
        activeCall = core.toggleCallCamera()
    }

    public func endCall() {
        core.endCall()
        activeCall = nil
    }

    // MARK: - Reminders / Alarms

    private func refreshReminders() {
        allReminders = core.fetchAllReminders()
        if let convId = selectedConversationId {
            reminders = core.fetchReminders(conversationId: convId)
        }
    }

    @discardableResult
    public func sendReminder(
        fireAt: Date,
        text: String,
        repeatWeekdaysMask: UInt8 = 0,
        conversationId: String? = nil
    ) -> APReminder? {
        guard let targetConvId = conversationId ?? selectedConversationId else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let created = core.sendReminder(
            conversationId: targetConvId,
            fireAt: fireAt,
            text: trimmed,
            repeatWeekdaysMask: repeatWeekdaysMask
        )
        refreshReminders()
        return created
    }

    public func acceptReminder(_ reminderId: String, conversationId: String? = nil) {
        guard let targetConvId = conversationId
                ?? allReminders.first(where: { $0.id == reminderId })?.conversationId
                ?? selectedConversationId else { return }
        _ = core.acceptReminder(conversationId: targetConvId, reminderId: reminderId)
        refreshReminders()
    }

    public func declineReminder(_ reminderId: String, conversationId: String? = nil) {
        guard let targetConvId = conversationId
                ?? allReminders.first(where: { $0.id == reminderId })?.conversationId
                ?? selectedConversationId else { return }
        _ = core.declineReminder(conversationId: targetConvId, reminderId: reminderId)
        refreshReminders()
    }

    public func acknowledgeReminder(_ reminderId: String, conversationId: String? = nil) {
        guard let targetConvId = conversationId
                ?? allReminders.first(where: { $0.id == reminderId })?.conversationId
                ?? selectedConversationId else { return }
        _ = core.acknowledgeReminder(conversationId: targetConvId, reminderId: reminderId)
        refreshReminders()
    }

    /// Snoozes an active/ringing alarm by `minutes` (default 5 min) and updates the chronological alarm queue.
    @discardableResult
    public func snooze(reminderId: String, byMinutes minutes: Int = 5, conversationId: String? = nil) -> APReminder? {
        guard let targetConvId = conversationId
                ?? allReminders.first(where: { $0.id == reminderId })?.conversationId
                ?? selectedConversationId else { return nil }
        let updated = core.snoozeReminder(conversationId: targetConvId, reminderId: reminderId, byMinutes: minutes)
        refreshReminders()
        return updated
    }

    // MARK: - Notification Audio & Lock Screen Privacy

    public func setNotificationSound(_ sound: APNotificationSound, for category: APNotificationCategory) {
        notificationPreferences = core.setNotificationSound(sound, for: category)
    }

    public func setLockScreenPrivacy(_ privacy: APLockScreenPrivacy) {
        notificationPreferences = core.setLockScreenPrivacy(privacy)
    }
}
