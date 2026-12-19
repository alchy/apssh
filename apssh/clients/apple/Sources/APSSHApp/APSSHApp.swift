import APSSHCoreBridge
import APSSHLayouts
import SwiftUI

@main
struct APSSHApp: App {
    @State private var viewModel = APSSHAppViewModel()

    var body: some Scene {
        WindowGroup("APSSH") {
            APSSHRootView(viewModel: viewModel)
                .frame(minWidth: 1020, minHeight: 680)
        }
        .defaultSize(width: 1240, height: 780)
    }
}
