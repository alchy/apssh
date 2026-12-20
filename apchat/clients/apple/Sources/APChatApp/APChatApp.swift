import Darwin
import Foundation
import Security
import SwiftUI
import APCoreBridge
import APDesignSystem
import APTotpContract
import APTotpBridge
import APLayouts

/// Chyba produkcniho startu (nikdy nedovoluje tichy fallback na preview / demo data).
private enum APProductionStartupError: LocalizedError {
    case directoryCreationFailed(String)
    case masterKeyUnavailable(OSStatus)
    case coreOpenFailed(String)
    case totpOpenFailed(String)

    var errorDescription: String? {
        switch self {
        case .directoryCreationFailed(let detail):
            return "Nepodařilo se připravit adresář aplikace: \(detail)"
        case .masterKeyUnavailable(let status):
            return "Nepodařilo se načíst ani uložit šifrovací klíč úložiště v Apple Keychain (OSStatus \(status))."
        case .coreOpenFailed(let detail):
            return "Jádro APChat v2 (libapchat_v2 / Secure Enclave): \(detail)"
        case .totpOpenFailed(let detail):
            return "Izolovaná TOTP enkláva (libapchat_totp): \(detail)"
        }
    }
}

@MainActor
private enum APAppRuntimeState {
    case ready(appViewModel: AppViewModel, totpViewModel: TotpVaultViewModel)
    case failed(title: String, detail: String)
}

/// Produkcni vstupni bod APChat (iOS / macOS) s prisnym Fail-Closed startem (REV-CRIT-12).
/// V produkci NIKDY nepada do `PreviewCoreAdapter` ani `PreviewTotpEnclaveAdapter`.
@main
struct APChatApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var runtimeState: APAppRuntimeState

    init() {
        _runtimeState = State(initialValue: Self.bootstrapProductionRuntime())
    }

    var body: some Scene {
        WindowGroup("APChat") {
            ZStack {
                switch runtimeState {
                case .ready(let appViewModel, let totpViewModel):
                    APChatRootView(viewModel: appViewModel, totpViewModel: totpViewModel)
                        #if os(macOS)
                        .frame(minWidth: 960, minHeight: 640)
                        #endif

                case .failed(let title, let detail):
                    APStartupFailureView(
                        title: title,
                        detail: detail,
                        onRetry: {
                            runtimeState = Self.bootstrapProductionRuntime()
                        }
                    )
                    #if os(macOS)
                    .frame(minWidth: 720, minHeight: 480)
                    #endif
                }

                #if os(iOS)
                if scenePhase != .active {
                    APPrivacyOverlayView()
                        .environment(\.apTheme, APTheme.dark)
                        .transition(.opacity)
                }
                #endif
            }
            .onChange(of: scenePhase) { oldPhase, newPhase in
                guard case .ready(let appVM, let totpVM) = runtimeState else { return }
                switch newPhase {
                case .active:
                    if oldPhase != .active {
                        appVM.onForeground()
                    }
                case .inactive:
                    totpVM.lockImmediately()
                case .background:
                    totpVM.lockImmediately()
                    appVM.onBackground()
                @unknown default:
                    totpVM.lockImmediately()
                }
            }
        }
        #if os(macOS)
        .defaultSize(width: 1180, height: 760)
        #endif
    }

    @MainActor
    private static func bootstrapProductionRuntime() -> APAppRuntimeState {
        do {
            let baseSupportDir = applicationSupportDirectory()
            let chatStoreDir = baseSupportDir.appendingPathComponent("v2", isDirectory: true)
            let profileDir = baseSupportDir.appendingPathComponent("profile", isDirectory: true)
            let totpDir = baseSupportDir.appendingPathComponent("totp", isDirectory: true)

            do {
                try FileManager.default.createDirectory(at: chatStoreDir, withIntermediateDirectories: true)
                try FileManager.default.createDirectory(at: profileDir, withIntermediateDirectories: true)
                try FileManager.default.createDirectory(at: totpDir, withIntermediateDirectories: true)
            } catch {
                throw APProductionStartupError.directoryCreationFailed(error.localizedDescription)
            }

            let masterKeyHex = try loadOrCreateMasterKeyHex()

            let liveCore: LiveAPChatCoreAdapter
            do {
                liveCore = try LiveAPChatCoreAdapter(
                    config: LiveAPChatCoreConfig(
                        storeDir: chatStoreDir.path,
                        masterKeyHex: masterKeyHex,
                        profileDir: profileDir.path,
                        deviceKeyBaseTag: APDeviceRegistrationWizardModel.keychainTag(forRealm: "apchat"),
                        keyStoragePolicy: .requireSecureEnclave
                    )
                )
            } catch {
                throw APProductionStartupError.coreOpenFailed(error.localizedDescription)
            }

            let totpVaultPath = totpDir.appendingPathComponent("apchat.totp.vault").path
            let liveEnclave: LiveTotpEnclaveAdapter
            do {
                // kdfIterations == 0 -> produkcni OWASP vychozi 600 000 PBKDF2-HMAC-SHA256
                liveEnclave = try LiveTotpEnclaveAdapter(vaultPath: totpVaultPath, kdfIterations: 0)
            } catch {
                try? liveCore.close()
                throw APProductionStartupError.totpOpenFailed(error.localizedDescription)
            }

            let appVM = AppViewModel(core: liveCore)
            let totpVM = TotpVaultViewModel(enclave: liveEnclave)

            // Izolace enklavy: opusteni zalozky TOTP okamzite zamkne TotpVaultViewModel.
            appVM.onLeaveTotpTab = { [weak totpVM] in
                totpVM?.lockImmediately()
            }

            return .ready(appViewModel: appVM, totpViewModel: totpVM)
        } catch {
            return .failed(
                title: "Nelze bezpečně spustit APChat",
                detail: error.localizedDescription
            )
        }
    }

    private static func applicationSupportDirectory() -> URL {
        let fm = FileManager.default
        let root = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.temporaryDirectory
        return root.appendingPathComponent("APChat", isDirectory: true)
    }

    /// Nacte nebo bezpecne vygeneruje a ulozi 32B AES-256 master klic v Apple Keychain (Fail-Closed).
    private static func loadOrCreateMasterKeyHex() throws -> String {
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
        let copyStatus = SecItemCopyMatching(query as CFDictionary, &item)
        if copyStatus == errSecSuccess,
           var data = item as? Data,
           data.count == 32 {
            defer { secureZeroData(&data) }
            return data.map { String(format: "%02x", $0) }.joined()
        }
        if copyStatus != errSecItemNotFound {
            throw APProductionStartupError.masterKeyUnavailable(copyStatus)
        }

        var keyBytes = [UInt8](repeating: 0, count: 32)
        defer {
            let count = keyBytes.count
            keyBytes.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress {
                    _ = memset_s(base, count, 0, count)
                }
            }
        }
        let rndStatus = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
        guard rndStatus == errSecSuccess else {
            throw APProductionStartupError.masterKeyUnavailable(rndStatus)
        }

        var keyData = Data(keyBytes)
        defer { secureZeroData(&keyData) }

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: keyData
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw APProductionStartupError.masterKeyUnavailable(addStatus)
        }
        return keyBytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func secureZeroData(_ data: inout Data) {
        let count = data.count
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
    }
}
