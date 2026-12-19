import Foundation
import Security
import SwiftUI
import APCoreBridge
import APTotpContract
import APTotpBridge
import APLayouts

/// Produkcni vstupni bod APChat (iOS / macOS).
/// Pouziva zivy `LiveAPChatCoreAdapter` (libapchat_v2) a fyzicky izolovany `LiveTotpEnclaveAdapter` (libapchat_totp).
/// `PreviewCoreAdapter` a `PreviewTotpEnclaveAdapter` jsou urceny vyhradne pro `#Preview` a unit testy.
@main
struct APChatApp: App {
    @State private var appViewModel: AppViewModel
    @State private var totpViewModel: TotpVaultViewModel

    init() {
        let baseSupportDir = Self.applicationSupportDirectory()
        let chatStoreDir = baseSupportDir.appendingPathComponent("v2", isDirectory: true)
        let totpDir = baseSupportDir.appendingPathComponent("totp", isDirectory: true)

        try? FileManager.default.createDirectory(at: chatStoreDir, withIntermediateDirectories: true)
        try? FileManager.default.createDirectory(at: totpDir, withIntermediateDirectories: true)

        let masterKeyHex = Self.loadOrCreateMasterKeyHex()

        let core: any APChatCorePort
        var startupDiagnostic: APDiagnosticState?
        do {
            let liveCore = try LiveAPChatCoreAdapter(
                config: LiveAPChatCoreConfig(
                    storeDir: chatStoreDir.path,
                    masterKeyHex: masterKeyHex
                )
            )
            core = liveCore
        } catch {
            // Fail-closed: pri chybe uloziste / DB nepouzije tise fake data bez diagnostiky
            startupDiagnostic = .storageCorruptOrFull(detail: error.localizedDescription)
            core = PreviewCoreAdapter(isRegistered: false)
        }

        let totpVaultPath = totpDir.appendingPathComponent("apchat.totp.vault").path
        let enclave: any TotpEnclavePort
        do {
            // kdfIterations == 0 -> produkcni OWASP vychozi 600 000 PBKDF2-HMAC-SHA256
            enclave = try LiveTotpEnclaveAdapter(vaultPath: totpVaultPath, kdfIterations: 0)
        } catch {
            if startupDiagnostic == nil {
                startupDiagnostic = .storageCorruptOrFull(detail: "TOTP enkláva: \(error.localizedDescription)")
            }
            enclave = PreviewTotpEnclaveAdapter()
        }

        let appVM = AppViewModel(core: core)
        if let startupDiagnostic {
            appVM.applyDiagnosticState(startupDiagnostic)
        }
        let totpVM = TotpVaultViewModel(enclave: enclave)

        // Izolace enklavy: opusteni zalozky TOTP okamzite zamkne TotpVaultViewModel
        // bez toho, aby AppViewModel nebo APChatCorePort mel kdy pristup k TOTP tajemstvim.
        appVM.onLeaveTotpTab = { [weak totpVM] in
            totpVM?.lockImmediately()
        }

        _appViewModel = State(initialValue: appVM)
        _totpViewModel = State(initialValue: totpVM)
    }

    var body: some Scene {
        WindowGroup("APChat") {
            APChatRootView(viewModel: appViewModel, totpViewModel: totpViewModel)
                #if os(macOS)
                .frame(minWidth: 960, minHeight: 640)
                #endif
        }
        #if os(macOS)
        .defaultSize(width: 1180, height: 760)
        #endif
    }

    private static func applicationSupportDirectory() -> URL {
        let fm = FileManager.default
        let root = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.temporaryDirectory
        return root.appendingPathComponent("APChat", isDirectory: true)
    }

    /// Nacte nebo vygeneruje 32B AES-256 master klic pro sifrovane uloziste APChat v2 v Keychain.
    private static func loadOrCreateMasterKeyHex() -> String {
        let service = "com.ithaca.apchat.store.masterkey"
        let account = "v2-default"

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
           let data = item as? Data,
           data.count == 32 {
            return data.map { String(format: "%02x", $0) }.joined()
        }

        var keyBytes = [UInt8](repeating: 0, count: 32)
        let rndStatus = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
        if rndStatus != errSecSuccess {
            for i in 0..<keyBytes.count {
                keyBytes[i] = UInt8.random(in: 0...255)
            }
        }
        let keyData = Data(keyBytes)
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: keyData
        ]
        _ = SecItemAdd(addQuery as CFDictionary, nil)
        return keyBytes.map { String(format: "%02x", $0) }.joined()
    }
}

#if DEBUG
struct APChatApp_Previews: PreviewProvider {
    static var previews: some View {
        let previewCore = PreviewCoreAdapter()
        let previewEnclave = PreviewTotpEnclaveAdapter()
        APChatRootView(
            viewModel: AppViewModel(core: previewCore),
            totpViewModel: TotpVaultViewModel(enclave: previewEnclave)
        )
    }
}
#endif
