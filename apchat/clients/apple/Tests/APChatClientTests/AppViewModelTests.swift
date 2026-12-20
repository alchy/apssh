import Foundation
import Testing
@testable import APCoreBridge
@testable import APDesignSystem
@testable import APTotpContract
@testable import APLayouts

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

        // Prazdny koncept -> rychla odpoved
        vm.draftText = ""
        #expect(vm.composerAction == .quickAck)
        #expect(vm.composerAction.buttonTitle == "Mám to ✓")

        // Koncept pouze s bilymi znaky -> stale rychla odpoved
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

        // Vyzvanejici prichozi pripominka prejde do stavu acknowledged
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

    @Test("DRY 4 calm palettes (Dark & Light <= #EEEEEE, zero #FFFFFF) and surfaceAlpha clamping")
    func fourCalmPalettesAndLightCeiling() {
        #expect(APColorPalette.allCases == [.terracotta, .nocturno, .niceday, .slate])

        // Verify signature Dark tokens for all 4 palettes
        let terraDark = APTheme(palette: .terracotta, isDark: true)
        #expect(terraDark.hexPalette.bgCanvas == 0x121316)
        #expect(terraDark.hexPalette.accent == 0xB8643B)

        let noctDark = APTheme(palette: .nocturno, isDark: true)
        #expect(noctDark.hexPalette.bgCanvas == 0x0B1019)
        #expect(noctDark.hexPalette.accent == 0x5E84B5)

        let niceDark = APTheme(palette: .niceday, isDark: true)
        #expect(niceDark.hexPalette.bgCanvas == 0x121714)
        #expect(niceDark.hexPalette.accent == 0x5A8F70)
        #expect(niceDark.hexPalette.statusSleep == 0xC2A152)

        let slateDark = APTheme(palette: .slate, isDark: true)
        #expect(slateDark.hexPalette.bgCanvas == 0x131518)
        #expect(slateDark.hexPalette.accent == 0x5C8A8E)

        // Verify ALL 4 Light palettes have ZERO #FFFFFF and every channel <= 0xEE
        for palette in APColorPalette.allCases {
            let lightTheme = APTheme(palette: palette, isDark: false)
            for hex in lightTheme.hexPalette.allHexValues {
                #expect(hex != 0xFFFFFF, "Light palette \(palette.rawValue) must never contain #FFFFFF")
                let r = (hex >> 16) & 0xFF
                let g = (hex >> 8) & 0xFF
                let b = hex & 0xFF
                #expect(r <= 0xEE && g <= 0xEE && b <= 0xEE, "Light palette \(palette.rawValue) channel exceeded 0xEE: \(String(format: "#%06X", hex))")
            }
        }

        // Verify surfaceAlpha clamping (Dark 0.72...1.0, Light 0.80...1.0)
        #expect(APTheme(palette: .terracotta, isDark: true, surfaceAlpha: 0.50).surfaceAlpha == 0.72)
        #expect(APTheme(palette: .terracotta, isDark: false, surfaceAlpha: 0.50).surfaceAlpha == 0.80)
        #expect(APTheme(palette: .terracotta, isDark: false, surfaceAlpha: 1.25).surfaceAlpha == 1.0)
    }

    @Test("Separated isInvisible vs isSleep: toggling Sleep while Skrytý NEVER exposes user")
    func separatedInvisibleAndSleepStates() {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        #expect(!vm.isInvisible)
        #expect(!vm.isSleep)
        #expect(vm.myPresence == .available)

        // Prepnuti do rezimu Skryty
        vm.toggleGlobalVisibility()
        #expect(vm.isInvisible)
        #expect(!vm.isSleep)
        #expect(vm.myPresence == .unavailable)

        // Kliknuti na Sleep behem rezimu Skryty MUSI zachovat isInvisible == true a myPresence == .unavailable
        vm.toggleSleepMode()
        #expect(vm.isInvisible)
        #expect(vm.isSleep)
        #expect(vm.myPresence == .unavailable)

        // Vypnuti Sleep behem rezimu Skryty ponecha uzivatele skryteho
        vm.toggleSleepMode()
        #expect(vm.isInvisible)
        #expect(!vm.isSleep)
        #expect(vm.myPresence == .unavailable)

        // Vypnuti rezimu Skryty obnovi stav Online (.available)
        vm.toggleGlobalVisibility()
        #expect(!vm.isInvisible)
        #expect(vm.myPresence == .available)
    }

    @Test("Chronological alarm queue, snooze(+5 min), and repeatWeekdaysMask rescheduling")
    func alarmQueueSnoozeAndWeekdayRepeat() throws {
        let vm = AppViewModel(core: PreviewCoreAdapter())
        let now = Date()

        // PreviewCoreAdapter starts with ringing alarm `rem-klara-2` -> must be first in queue
        let first = try #require(vm.nextActiveAlarm)
        #expect(first.id == "rem-klara-2")
        #expect(first.state == .ringing)

        // Pridani drivejsiho vlastniho budiku (za 2 minuty) v konverzaci Pisu sam sobe
        let earlierOwn = try #require(
            vm.sendReminder(
                fireAt: now.addingTimeInterval(120),
                text: "Brzký vlastní budík",
                repeatWeekdaysMask: 0,
                conversationId: "conv-self"
            )
        )
        #expect(earlierOwn.state == .accepted)

        // Ringing alarm still has priority until snoozed or acknowledged
        #expect(vm.nextActiveAlarm?.id == "rem-klara-2")

        // Snooze ringing alarm by +5 min -> shifts behind earlierOwn (+2 min), so queue switches immediately!
        let snoozed = try #require(vm.snooze(reminderId: "rem-klara-2", byMinutes: 5))
        #expect(snoozed.state == .accepted)
        #expect(snoozed.fireAt.timeIntervalSince(now) >= 295)
        #expect(vm.nextActiveAlarm?.id == earlierOwn.id)

        // Opakovany budik (Po | St | Pa = 0b0010101): potvrzeni preplanuje na dalsi den v tydnu
        let repeatMask: UInt8 = (1 << 0) | (1 << 2) | (1 << 4)
        let repeating = try #require(
            vm.sendReminder(
                fireAt: now.addingTimeInterval(60),
                text: "Opakovaný budík Po/St/Pá",
                repeatWeekdaysMask: repeatMask,
                conversationId: "conv-self"
            )
        )
        #expect(repeating.repeatWeekdaysMask == repeatMask)
        let originalFireAt = repeating.fireAt

        vm.acknowledgeReminder(repeating.id, conversationId: "conv-self")
        let rescheduled = try #require(vm.allReminders.first(where: { $0.id == repeating.id }))
        #expect(rescheduled.state == .accepted)
        #expect(rescheduled.fireAt > originalFireAt)
    }

    @Test("APDeviceRegistrationWizard: strict 32B non-zero X25519 validation, fail-closed SE default, and TOTP enclave delegation")
    func deviceRegistrationWizardDelegationAndIsolation() throws {
        let enclave = PreviewTotpEnclaveAdapter(expectedPin: "123456")
        try enclave.unlockWithPin("123456")
        let initialTotpCount = enclave.currentCodes(at: Date()).count

        let wizard = APDeviceRegistrationWizardModel(realm: "apchat")
        // No dummy defaults
        #expect(wizard.primaryRelayAddress.isEmpty)
        #expect(wizard.deviceName.isEmpty)
        #expect(APDeviceRegistrationWizardModel.keychainTag(forRealm: "apchat") == "com.ithaca.apchat.realm.apchat.device.p256")

        let primaryBytes = Data((1...32).map { UInt8($0) })
        let secondaryBytes = Data((33...64).map { UInt8($0) })
        let primaryHex = primaryBytes.map { String(format: "%02x", $0) }.joined()
        let primaryBase64 = primaryBytes.base64EncodedString()
        let secondaryHex = "x25519:" + secondaryBytes.map { String(format: "%02x", $0) }.joined()
        let allZeroHex = String(repeating: "00", count: 32)
        let allZeroBase64 = Data(repeating: 0, count: 32).base64EncodedString()

        // Step 1: rejects invalid host:port (missing port, port 0, port 65536)
        wizard.primaryServiceKeyX25519 = primaryHex
        wizard.primaryRelayAddress = "relay.example.test"
        #expect(!wizard.advanceFromStep1())
        wizard.primaryRelayAddress = "relay.example.test:0"
        #expect(!wizard.advanceFromStep1())
        wizard.primaryRelayAddress = "relay.example.test:65536"
        #expect(!wizard.advanceFromStep1())

        // Step 1: rejects empty, malformed, short, and all-zero X25519 keys (zero TOFU)
        wizard.primaryRelayAddress = "relay.example.test:443"
        wizard.primaryServiceKeyX25519 = ""
        #expect(!wizard.advanceFromStep1())

        wizard.primaryServiceKeyX25519 = "not-a-valid-32-byte-key"
        #expect(!wizard.advanceFromStep1())

        wizard.primaryServiceKeyX25519 = allZeroHex
        #expect(!wizard.advanceFromStep1())

        wizard.primaryServiceKeyX25519 = allZeroBase64
        #expect(!wizard.advanceFromStep1())

        // Step 1: rejects secondary relay reusing primary X25519 key even across hex vs Base64 encoding!
        wizard.primaryServiceKeyX25519 = primaryHex
        wizard.secondaryRelayAddress = "relay2.example.test:443"
        wizard.secondaryServiceKeyX25519 = primaryBase64
        #expect(!wizard.advanceFromStep1())

        // Step 1: rejects all-zero secondary key
        wizard.secondaryServiceKeyX25519 = allZeroHex
        #expect(!wizard.advanceFromStep1())

        // Step 1: accepts valid independent non-zero 32B secondary key (with x25519: prefix)
        wizard.secondaryServiceKeyX25519 = secondaryHex
        #expect(wizard.advanceFromStep1())
        #expect(wizard.currentStep == 2)

        // Step 2: rejects mismatched issuer (apssh != apchat) and wipes sensitive input even on error
        wizard.accountIdentifier = "alice@relay.example.test"
        wizard.totpSecretOrUriInput = "otpauth://totp/APSSH:alice@relay.example.test?secret=JBSWY3DPEHPK3PXP&issuer=APSSH"
        #expect(!wizard.provisionTotpDirectlyInEnclave(using: enclave))
        #expect(!wizard.totpProvisioned)
        #expect(wizard.totpSecretOrUriInput.isEmpty) // Wiped even on error!

        // Step 2: inline unlock when locked solves Catch-22
        enclave.lock()
        #expect(!enclave.isUnlocked)
        wizard.enclavePinInput = "123456"
        #expect(wizard.unlockEnclaveWithPin(using: enclave))
        #expect(enclave.isUnlocked)
        #expect(wizard.enclavePinInput.isEmpty)

        // Step 2: provisions otpauth:// URI with matching issuer directly into TotpEnclavePort and wipes input immediately
        wizard.totpSecretOrUriInput = "otpauth://totp/APChat:alice@relay.example.test?secret=JBSWY3DPEHPK3PXP&issuer=APChat"
        let provisioned = wizard.provisionTotpDirectlyInEnclave(using: enclave)
        #expect(provisioned)
        #expect(wizard.totpProvisioned)
        #expect(wizard.totpSecretOrUriInput.isEmpty) // Wiped from wizard state immediately
        #expect(enclave.currentCodes(at: Date()).count == initialTotpCount + 1)
        #expect(wizard.advanceFromStep2())
        #expect(wizard.currentStep == 3)

        // Step 3: canonical device_id matches SHA-256("ap-device/1\0" || 65B SEC1)
        let fakeSec1 = Data([0x04]) + Data(repeating: 0x11, count: 64)
        let canonicalId = try SecureEnclaveAdapter.canonicalDeviceIdSha256(publicKeyX963: fakeSec1)
        #expect(canonicalId.count == 64)

        // Step 3: default storagePolicy is fail-closed `.requireSecureEnclave` (never silently falls back to software)
        wizard.deviceName = "MacBook Pro Studio"
        let strictResult = wizard.generateDeviceKeyAndFinish()
        if strictResult {
            #expect(wizard.isHardwareBackedKey)
            #expect(wizard.currentStep == 4)
            #expect(wizard.deviceIdSha256.count == 64)
        } else {
            #expect(wizard.currentStep == 3)
            #expect(wizard.stepError != nil)
            // Explicit software fallback works in unsigned CLI test environment
            #expect(wizard.generateDeviceKeyAndFinish(storagePolicy: .allowSoftwareFallback))
            #expect(wizard.currentStep == 4)
            #expect(wizard.deviceIdSha256.count == 64)
        }
    }

    @Test("First-run onboarding gate: defaults true for PreviewCoreAdapter, false when core is unregistered, unlocks on completeRegistration")
    func firstRunOnboardingGateAndCompleteRegistration() {
        // PreviewCoreAdapter defaults to registered for existing unit tests / previews
        let previewVM = AppViewModel(core: PreviewCoreAdapter())
        #expect(previewVM.isRegistered == true)
        #expect(previewVM.registrationResult == nil)

        // Unregistered core starts behind the onboarding gate
        let unregisteredVM = AppViewModel(core: PreviewCoreAdapter(isRegistered: false))
        #expect(unregisteredVM.isRegistered == false)
        unregisteredVM.selectTab(.settings)
        #expect(unregisteredVM.selectedTab == .settings)

        // Blank deviceIdSha256 is rejected (gate stays locked)
        unregisteredVM.completeRegistration(APDeviceRegistrationResult(deviceIdSha256: "   "))
        #expect(unregisteredVM.isRegistered == false)
        #expect(unregisteredVM.registrationResult == nil)

        // Valid registration result unlocks the gate, stores the result, and navigates to Chats
        let validId = String(repeating: "a", count: 64)
        let result = APDeviceRegistrationResult(
            deviceIdSha256: validId,
            deviceName: "MacBook Pro Studio",
            primaryRelayAddress: "relay.example.test:443",
            primaryServiceKeyX25519: String(repeating: "1", count: 64),
            secondaryRelayAddress: "relay2.example.test:443",
            secondaryServiceKeyX25519: String(repeating: "2", count: 64),
            accountIdentifier: "alice@relay.example.test",
            isHardwareBackedKey: true
        )
        unregisteredVM.completeRegistration(result)
        #expect(unregisteredVM.isRegistered == true)
        #expect(unregisteredVM.registrationResult == result)
        #expect(unregisteredVM.selectedTab == .chats)
    }

    @Test("R1/R2 wizard mode switch, full 64-hex safetyCode formatter, and non-dismissible pin_mismatch_mitm gateway state")
    func r1R2WizardModeFull64HexSafetyCodeAndNonDismissibleMitm() {
        // Full 64-hex safetyCode formatter preserves all 64 nibbles (never truncates to 16 chars)
        let full64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        let formatted = APSafetyCodeFormatter.formatDisplay(full64)
        #expect(formatted.split(separator: " ").count == 8)
        #expect(APSafetyCodeFormatter.canonicalHex(formatted) == full64)
        #expect(APSafetyCodeFormatter.canonicalHex(formatted).count == 64)

        // R2 wizard mode requires account + 6-digit TOTP code without provisioning a new seed
        let r2Wizard = APDeviceRegistrationWizardModel(realm: "apchat", mode: .r2PairDevice)
        #expect(r2Wizard.registrationMode == .r2PairDevice)
        r2Wizard.accountIdentifier = "alice@relay.example.test"
        #expect(!r2Wizard.canProceedFromStep2)
        r2Wizard.oneTimeTotpCode = "654321"
        #expect(r2Wizard.canProceedFromStep2)
        #expect(r2Wizard.advanceFromStep2())
        #expect(r2Wizard.currentStep == 3)
        #expect(r2Wizard.oneTimeTotpCode.isEmpty) // Wiped after step 2

        // 6-state gateway snapshot `pin_mismatch_mitm` raises non-dismissible MITM diagnostic banner
        let preview = PreviewCoreAdapter()
        preview.setPreviewGatewaySnapshot(
            APGatewaySnapshot(
                gatewayStateCode: .pinMismatchMitm,
                hasTransport: true,
                started: true,
                connected: false,
                registered: true,
                registrationState: "registered",
                relay: "relay.example.test:443"
            )
        )
        let vm = AppViewModel(core: preview)
        #expect(vm.gatewaySnapshot.gatewayStateCode == .pinMismatchMitm)
        #expect(vm.diagnosticState == .mitmPinMismatch(relayAddress: "relay.example.test:443", detail: "pin_mismatch_mitm"))
        #expect(vm.diagnosticState?.canDismissOrIgnore == false)
        #expect(vm.dismissDiagnosticBanner() == false)
        #expect(vm.diagnosticState != nil)
    }
}
