import SwiftUI
import APCoreBridge
import APTotpContract
import APLayouts

@main
struct APChatApp: App {
    @State private var appViewModel: AppViewModel
    @State private var totpViewModel: TotpVaultViewModel

    init() {
        let core = PreviewCoreAdapter()
        let enclave = PreviewTotpEnclaveAdapter()
        let appVM = AppViewModel(core: core)
        let totpVM = TotpVaultViewModel(enclave: enclave)

        // Enclave isolation: leaving the TOTP tab locks TotpVaultViewModel immediately
        // without AppViewModel or APChatCorePort ever accessing TOTP secrets.
        appVM.onLeaveTotpTab = { [weak totpVM] in
            totpVM?.lockImmediately()
        }

        _appViewModel = State(initialValue: appVM)
        _totpViewModel = State(initialValue: totpVM)
    }

    var body: some Scene {
        WindowGroup("APChat") {
            APChatRootView(viewModel: appViewModel, totpViewModel: totpViewModel)
                .frame(minWidth: 960, minHeight: 640)
        }
        #if os(macOS)
        .defaultSize(width: 1180, height: 760)
        #endif
    }
}
