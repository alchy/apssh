import Foundation
import Testing
@testable import APCoreBridge
@testable import APTotpContract

@MainActor
@Suite("TotpEnclavePort & Isolation")
struct TotpEnclaveTests {

    @Test("Vault starts locked and exposes no codes")
    func vaultStartsLockedAndReturnsNoCodes() {
        let enclave = PreviewTotpEnclaveAdapter(expectedPin: "123456")
        let totpVM = TotpVaultViewModel(enclave: enclave)

        #expect(!totpVM.isUnlocked)
        #expect(totpVM.accounts.isEmpty)
        #expect(enclave.currentCodes(at: Date()).isEmpty)
    }

    @Test("Invalid PIN increments failed attempts and valid 6-digit PIN unlocks")
    func invalidPinIncrementsAttemptsAndValidPinUnlocks() {
        let enclave = PreviewTotpEnclaveAdapter(expectedPin: "654321", maxAttempts: 3)
        let totpVM = TotpVaultViewModel(enclave: enclave)

        totpVM.submitPin("000000")
        #expect(!totpVM.isUnlocked)
        #expect(enclave.failedPinAttempts == 1)
        #expect(totpVM.errorMessage != nil)

        for digit in ["6", "5", "4", "3", "2", "1"] {
            totpVM.appendPinDigit(digit)
        }
        #expect(totpVM.isUnlocked)
        #expect(enclave.failedPinAttempts == 0)
        #expect(totpVM.errorMessage == nil)
        #expect(!totpVM.accounts.isEmpty)
    }

    @Test("Leaving TOTP tab immediately locks enclave and wipes in-memory codes")
    func leavingTotpTabImmediatelyLocksEnclave() {
        let core = PreviewCoreAdapter()
        let enclave = PreviewTotpEnclaveAdapter(expectedPin: "123456")
        let appVM = AppViewModel(core: core)
        let totpVM = TotpVaultViewModel(enclave: enclave)

        appVM.onLeaveTotpTab = { [weak totpVM] in
            totpVM?.lockImmediately()
        }

        // Navigate to TOTP tab and unlock via biometrics
        appVM.selectTab(.totp)
        totpVM.unlockWithBiometrics()
        #expect(totpVM.isUnlocked)
        #expect(enclave.isUnlocked)
        #expect(!totpVM.accounts.isEmpty)

        // Leave TOTP tab -> enclave MUST lock immediately and clear in-memory codes
        appVM.selectTab(.chats)
        #expect(!totpVM.isUnlocked)
        #expect(!enclave.isUnlocked)
        #expect(totpVM.accounts.isEmpty)
        #expect(enclave.currentCodes(at: Date()).isEmpty)
    }

    @Test("Idle timeout automatically locks vault and activity resets countdown")
    func idleTimeoutAutoLocksVaultAndActivityResetsTimer() async throws {
        let enclave = PreviewTotpEnclaveAdapter(expectedPin: "123456")
        let totpVM = TotpVaultViewModel(enclave: enclave, idleTimeout: .milliseconds(80))

        totpVM.unlockWithBiometrics()
        #expect(totpVM.isUnlocked)
        #expect(!totpVM.accounts.isEmpty)

        // Activity before timeout expires resets the timer
        try await Task.sleep(for: .milliseconds(45))
        totpVM.recordActivity()
        #expect(totpVM.isUnlocked)

        // Still unlocked shortly after reset
        try await Task.sleep(for: .milliseconds(45))
        #expect(totpVM.isUnlocked)

        // After full idle timeout without activity -> auto-locked and wiped
        try await Task.sleep(for: .milliseconds(120))
        #expect(!totpVM.isUnlocked)
        #expect(!enclave.isUnlocked)
        #expect(totpVM.accounts.isEmpty)
    }

    @Test("Removing a TOTP entry deletes it from enclave and resets idle timer")
    func removeEntryDeletesFromEnclaveAndResetsIdleTimer() async throws {
        let enclave = PreviewTotpEnclaveAdapter(expectedPin: "123456")
        let totpVM = TotpVaultViewModel(enclave: enclave, idleTimeout: .milliseconds(100))

        // Locked enclave rejects removal
        #expect(throws: APTotpUnlockError.self) {
            try enclave.removeEntry(id: "totp-relay")
        }

        totpVM.unlockWithBiometrics()
        let initialCount = totpVM.accounts.count
        #expect(initialCount >= 2)

        try await Task.sleep(for: .milliseconds(55))
        totpVM.removeEntry(id: "totp-relay")

        #expect(totpVM.accounts.count == initialCount - 1)
        #expect(!totpVM.accounts.contains(where: { $0.id == "totp-relay" }))

        // Idle timer was reset by removeEntry -> still unlocked after 55ms more
        try await Task.sleep(for: .milliseconds(55))
        #expect(totpVM.isUnlocked)

        // Locks after full timeout without further activity
        try await Task.sleep(for: .milliseconds(120))
        #expect(!totpVM.isUnlocked)
    }
}
