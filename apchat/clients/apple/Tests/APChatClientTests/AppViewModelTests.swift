import Foundation
import Testing
@testable import APCoreBridge
@testable import APDesignSystem

@MainActor
@Suite("AppViewModel")
struct AppViewModelTests {

    @Test("Default color scheme is Variant 2 Dark Mode and toggles to Light")
    func defaultColorSchemeIsDarkVariant2() {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        #expect(vm.colorScheme == .dark)

        vm.toggleColorScheme()
        #expect(vm.colorScheme == .light)
    }

    @Test("Contextual composer button switches between Mám to ✓ and Odeslat")
    func contextualComposerButtonSwitchesBetweenQuickAckAndSend() {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        vm.selectConversation("conv-klara")

        // Empty draft -> "Mám to ✓"
        vm.draftText = ""
        #expect(vm.composerAction == .quickAck)
        #expect(vm.composerAction.buttonTitle == "Mám to ✓")

        // Whitespace-only draft -> still "Mám to ✓"
        vm.draftText = "   \n  "
        #expect(vm.composerAction == .quickAck)

        let ackMsg = vm.submitComposer()
        #expect(ackMsg != nil)
        #expect(ackMsg?.body == "Mám to ✓")
        #expect(ackMsg?.isQuickAck == true)

        // Non-empty draft -> "Odeslat"
        vm.draftText = "Ahoj Kláro, děkuji za nahrávku!"
        #expect(vm.composerAction == .send)
        #expect(vm.composerAction.buttonTitle == "Odeslat")

        let textMsg = vm.submitComposer()
        #expect(textMsg != nil)
        #expect(textMsg?.body == "Ahoj Kláro, děkuji za nahrávku!")
        #expect(textMsg?.isQuickAck == false)
        #expect(vm.draftText.isEmpty)
        #expect(vm.composerAction == .quickAck)
    }

    @Test("Presence switch (Available / Sleep) and conversation filters")
    func presenceSwitchAndConversationFilters() {
        let vm = AppViewModel(core: PreviewCoreAdapter())

        #expect(vm.myPresence == .available)
        vm.setMyPresence(.sleep)
        #expect(vm.myPresence == .sleep)

        vm.conversationFilter = .groups
        #expect(!vm.filteredConversations.isEmpty)
        #expect(vm.filteredConversations.allSatisfy {
            if case .group = $0.kind { return true }
            return false
        })

        vm.conversationFilter = .unread
        #expect(vm.filteredConversations.allSatisfy { $0.unreadCount > 0 })
    }

    @Test("Big Transfer (> 8 MB) acceptance and Scratchpad word-boundary commit")
    func bigTransferAcceptanceAndScratchpadCommit() throws {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        vm.selectConversation("conv-klara")

        let bigMsg = try #require(vm.messages.first(where: { $0.attachment?.isBigTransfer == true }))
        #expect(bigMsg.attachment?.status == .pendingApproval)

        vm.acceptBigTransfer(messageId: bigMsg.id)
        let updated = vm.messages.first(where: { $0.id == bigMsg.id })
        let isTransferring: Bool = {
            if case .transferring = updated?.attachment?.status { return true }
            return false
        }()
        #expect(isTransferring)

        // Scratchpad word-boundary commit increments Lamport counter and clears conflict
        let pad = try #require(vm.selectedScratchpad)
        let oldCounter = pad.lamportCounter
        vm.commitScratchpadWordBoundary(padId: pad.id, newContent: pad.content + " Přidáno ")
        let updatedPad = try #require(vm.scratchpads.first(where: { $0.id == pad.id }))
        #expect(updatedPad.lamportCounter == oldCounter + 1)
        #expect(updatedPad.hasConcurrentEditConflict == false)
    }

    @Test("Call Music Mode switches audio codec to PCM 48 kHz")
    func callMusicModeSwitchesToPCM48kHz() {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        vm.startCall(peerName: "Klára Nováková", kind: .voice)

        #expect(vm.activeCall != nil)
        #expect(vm.activeCall?.isMusicModeEnabled == false)

        vm.toggleMusicMode()
        #expect(vm.activeCall?.isMusicModeEnabled == true)
        #expect(vm.activeCall?.audioCodecLabel.contains("PCM 48 kHz") == true)

        vm.endCall()
        #expect(vm.activeCall == nil)
    }

    @Test("QR pairing requires both local alias and safety code confirmation")
    func qrPairingRequiresBothAliasAndSafetyConfirmation() {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        let initialCount = vm.contacts.count

        vm.startPairingSession()
        #expect(vm.activePairingSession != nil)
        #expect(vm.activePairingSession?.proposedName == "Jakub Marek")
        #expect(!vm.canCompletePairing())
        #expect(vm.completePairing() == nil)

        // Alias alone is not enough without safety code confirmation
        vm.updatePairingAlias("Jakub – Studio")
        #expect(!vm.canCompletePairing())
        #expect(vm.completePairing() == nil)

        // Safety code confirmation alone without alias is not enough
        vm.updatePairingAlias("   ")
        vm.togglePairingSafetyConfirmed()
        #expect(!vm.canCompletePairing())
        #expect(vm.completePairing() == nil)

        // Both alias + safety code confirmed -> completes pairing and adds contact
        vm.updatePairingAlias("Jakub – Studio")
        #expect(vm.canCompletePairing())
        let added = vm.completePairing()
        #expect(added != nil)
        #expect(added?.nickname == "Jakub – Studio")
        #expect(vm.contacts.count == initialCount + 1)
        #expect(vm.selectedContactId == added?.id)
        #expect(vm.activePairingSession == nil)
    }

    @Test("Scratchpad word-boundary commit detection runs in AppViewModel")
    func scratchpadWordBoundaryDetectionLivesInViewModel() throws {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        vm.selectConversation("conv-klara")

        let pad = try #require(vm.selectedScratchpad)
        let startCounter = pad.lamportCounter

        // Mid-word edit does not commit
        vm.handleScratchpadTextChange(padId: pad.id, newContent: pad.content + "Slovo")
        let afterMidWord = try #require(vm.scratchpads.first(where: { $0.id == pad.id }))
        #expect(afterMidWord.lamportCounter == startCounter)

        // Trailing space (word boundary) commits and increments Lamport counter
        vm.handleScratchpadTextChange(padId: pad.id, newContent: pad.content + "Slovo ")
        let afterBoundary = try #require(vm.scratchpads.first(where: { $0.id == pad.id }))
        #expect(afterBoundary.lamportCounter == startCounter + 1)
    }

    @Test("Reminder lifecycle: send, accept, decline and acknowledge alarm")
    func reminderAcceptAndAcknowledgeFlow() throws {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        vm.selectConversation("conv-klara")

        // Pending incoming reminder can be accepted and then acknowledged
        let pending = try #require(vm.reminders.first(where: { $0.state == .pending }))
        vm.acceptReminder(pending.id)
        let accepted = try #require(vm.reminders.first(where: { $0.id == pending.id }))
        #expect(accepted.state == .accepted)

        // Ringing incoming reminder transitions to acknowledged ("Mám to ✓")
        let ringing = try #require(vm.reminders.first(where: { $0.state == .ringing }))
        vm.acknowledgeReminder(ringing.id)
        let acked = try #require(vm.reminders.first(where: { $0.id == ringing.id }))
        #expect(acked.state == .acknowledged)

        // Sending a new reminder appends it in .pending state and supports declining
        let created = try #require(vm.sendReminder(fireAt: Date().addingTimeInterval(1800), text: "Zkontrolovat záznam"))
        #expect(created.state == .pending)
        vm.declineReminder(created.id)
        let declined = try #require(vm.reminders.first(where: { $0.id == created.id }))
        #expect(declined.state == .declined)
    }

    @Test("Notification audio per category and lock screen privacy defaults & updates")
    func notificationSoundAndLockScreenPrivacyPreferences() {
        let vm = AppViewModel(core: PreviewCoreAdapter())

        // Default lock screen privacy is senderOnly
        #expect(vm.notificationPreferences.lockScreenPrivacy == .senderOnly)
        #expect(vm.notificationPreferences.sound(for: .reminder) == .pianoChord)

        vm.setNotificationSound(.silent, for: .groupMessage)
        vm.setNotificationSound(.pianoChord, for: .directMessage)
        vm.setLockScreenPrivacy(.hidden)

        #expect(vm.notificationPreferences.sound(for: .groupMessage) == .silent)
        #expect(vm.notificationPreferences.sound(for: .directMessage) == .pianoChord)
        #expect(vm.notificationPreferences.lockScreenPrivacy == .hidden)
    }
}
