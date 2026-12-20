import APSSHCoreBridge
import APSSHDesignSystem
import APSSHLayouts
import Foundation
import SwiftUI

/// Produkcni vstupni bod APSSH pro macOS a iOS.
/// VZDY otevre zivy `LiveAPSSHAdapter` nad `libapssh.dylib` v profilu `Application Support/APSSH`
/// (nikdy nepouziva tichy fallback na `PreviewAPSSHAdapter` ani falesna demo zarizeni!).
@main
struct APSSHApp: App {
    @Environment(\.scenePhase) private var scenePhase

    @State private var liveAdapter: LiveAPSSHAdapter?
    @State private var viewModel: APSSHAppViewModel?
    @State private var startupFailure: APSSHStartupFailure?

    init() {
        let boot = Self.bootstrapLiveClient()
        _liveAdapter = State(initialValue: boot.adapter)
        _viewModel = State(initialValue: boot.viewModel)
        _startupFailure = State(initialValue: boot.failure)
    }

    var body: some Scene {
        WindowGroup("APSSH") {
            ZStack {
                if let viewModel {
                    APSSHRootView(viewModel: viewModel)
                } else if let startupFailure {
                    APSSHFailClosedErrorView(failure: startupFailure) {
                        retryInitialization()
                    }
                }

                if APSSHPrivacyOverlayView.shouldShowPrivacyOverlay(
                    for: scenePhase,
                    isIOS: Self.isIOSPlatform
                ) {
                    APSSHPrivacyOverlayView(theme: viewModel?.theme ?? .dark)
                        .transition(.opacity)
                        .zIndex(100)
                }
            }
            #if os(macOS)
            .frame(minWidth: 1020, minHeight: 680)
            #endif
        }
        #if os(macOS)
        .defaultSize(width: 1240, height: 780)
        #endif
    }

    private func retryInitialization() {
        liveAdapter?.close()
        let boot = Self.bootstrapLiveClient()
        liveAdapter = boot.adapter
        viewModel = boot.viewModel
        startupFailure = boot.failure
    }

    private static var isIOSPlatform: Bool {
        #if os(iOS)
        return true
        #else
        return false
        #endif
    }

    private static func applicationSupportProfileDirectory() -> URL {
        let fm = FileManager.default
        let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.temporaryDirectory
        return base.appendingPathComponent("APSSH", isDirectory: true)
    }

    @MainActor
    private static func bootstrapLiveClient() -> (
        adapter: LiveAPSSHAdapter?,
        viewModel: APSSHAppViewModel?,
        failure: APSSHStartupFailure?
    ) {
        let profileURL = applicationSupportProfileDirectory()
        do {
            let config = LiveAPSSHConfig(
                profileDirectory: profileURL.path,
                realm: "apssh",
                role: "client",
                deviceClass: LiveAPSSHConfig.defaultDeviceClass,
                keyStoragePolicy: .requireSecureEnclave,
                requireServiceKeyPin: true,
                logToProfile: true
            )
            let adapter = try LiveAPSSHAdapter(config: config)
            let vm = APSSHAppViewModel(core: adapter)
            return (adapter, vm, nil)
        } catch let coreErr as LiveAPSSHCoreError {
            return (
                nil,
                nil,
                APSSHStartupFailure(
                    title: "Nelze inicializovat živý profil APSSH",
                    detail: "Jádro libapssh odmítlo otevřít profil: \(coreErr.message) (\(coreErr.errorName)). Aplikace běží v režimu Fail-Closed a nezobrazuje žádná falešná zařízení.",
                    profilePath: profileURL.path,
                    errorCode: coreErr.code
                )
            )
        } catch let seErr as APSSHSecureEnclaveError {
            return (
                nil,
                nil,
                APSSHStartupFailure(
                    title: "Hardwarové klíče v Apple Secure Enclave nejsou dostupné",
                    detail: "\(seErr.description). Produkční režim APSSH vyžaduje neexportovatelné P-256 klíče v Secure Enclave (Fail-Closed).",
                    profilePath: profileURL.path,
                    errorCode: nil
                )
            )
        } catch {
            return (
                nil,
                nil,
                APSSHStartupFailure(
                    title: "Fatální chyba inicializace APSSH",
                    detail: error.localizedDescription,
                    profilePath: profileURL.path,
                    errorCode: nil
                )
            )
        }
    }
}
