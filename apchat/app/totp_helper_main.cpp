// @component apchat-totp-helper
// @purpose   Vstupni bod samostatneho procesu apchat-totp-helper (okno nad ithaca::gui nebo bez-tajemstvi --ipc-stdio).
// @depends   gui
// @thread    main
#include "totp_helper_app.h"

#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>

#include <cstdio>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    bool        ipc_stdio = false;
    std::string vault_path;

    std::vector<char*> gui_argv;
    gui_argv.reserve(static_cast<size_t>(argc) + 1);
    if (argc > 0) gui_argv.push_back(argv[0]);

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--ipc-stdio") {
            ipc_stdio = true;
        } else if (arg == "--vault" && i + 1 < argc) {
            vault_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            std::printf("Použití: apchat-totp-helper [--vault <soubor>] [--ipc-stdio] [--hidden] [--frames N] [--screenshot <png>]\n");
            return 0;
        } else {
            gui_argv.push_back(argv[i]);
        }
    }
    gui_argv.push_back(nullptr);

    if (vault_path.empty()) {
        vault_path = apchat::totp_helper::defaultTotpVaultPath();
    }

    if (ipc_stdio) {
        return apchat::totp_helper::runTotpIpcStdioLoop(vault_path);
    }

    ithaca::gui::AppSpec spec;
    spec.app_id     = "apchat-totp-helper";
    spec.title      = "APChat — Izolovaný TOTP trezor";
    spec.width      = 920;
    spec.height     = 640;
    spec.min_width  = 680;
    spec.min_height = 480;
    spec.theme      = ithaca::gui::ThemeId::TerracottaDark;

    apchat::totp_helper::TotpHelperConfig cfg;
    cfg.vault_path    = vault_path;
    cfg.initial_theme = spec.theme;

    const int gui_argc = static_cast<int>(gui_argv.size() - 1);
    return ithaca::gui::runApp(
        spec,
        [cfg](ithaca::gui::AppServices& services) {
            return std::make_unique<apchat::totp_helper::TotpHelperApp>(services, cfg);
        },
        gui_argc, gui_argv.data());
}
