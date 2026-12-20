// @component apchat-totp-helper
// @purpose   Vstupni bod samostatneho procesu apchat-totp-helper (single-instance FileLock H-13, okno nad ithaca::gui s kamerovym QR skenerem nebo uzke --ipc-stdio M-15).
// @depends   core, io, gui
// @thread    main
#include "totp_helper_app.h"

#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>

#include <cstdio>
#include <string>
#include <vector>

namespace {

constexpr int kExitOk      = 0;
constexpr int kExitFailed  = 1;
constexpr int kExitBusy    = 4;

}  // namespace

int main(int argc, char** argv) {
    bool        ipc_stdio = false;
    std::string vault_path;
    std::string language = "cs";

    std::vector<char*> gui_argv;
    gui_argv.reserve(static_cast<size_t>(argc) + 1);
    if (argc > 0) gui_argv.push_back(argv[0]);

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--ipc-stdio") {
            ipc_stdio = true;
        } else if (arg == "--vault" && i + 1 < argc) {
            vault_path = argv[++i];
        } else if (arg == "--lang" && i + 1 < argc) {
            const std::string l = argv[++i];
            if (l == "en" || l == "cs") language = l;
        } else if (arg == "--help" || arg == "-h") {
            if (language == "en") {
                std::printf("Usage: apchat-totp-helper [--vault <file>] [--lang cs|en] [--ipc-stdio]\n");
            } else {
                std::printf("Použití: apchat-totp-helper [--vault <soubor>] [--lang cs|en] [--ipc-stdio]\n");
            }
            return kExitOk;
        } else {
            gui_argv.push_back(argv[i]);
        }
    }
    gui_argv.push_back(nullptr);

    if (vault_path.empty()) {
        vault_path = apchat::totp_helper::defaultTotpVaultPath();
    }

    const int gui_argc = static_cast<int>(gui_argv.size() - 1);
    if (ipc_stdio) {
        return apchat::totp_helper::runTotpIpcStdioLoop(
            vault_path, apchat::totp::VaultOptions{}, language, gui_argc, gui_argv.data());
    }

    // Single-instance FileLock (H-13) v 0700 slozce pred otevrenim trezoru i okna.
    auto instance_lock = apchat::totp_helper::acquireTotpInstanceLock(vault_path);
    if (!instance_lock.ok()) {
        if (instance_lock.error().code == ithaca::ErrorCode::Busy) {
            std::fprintf(stderr, "%s\n",
                         language == "en"
                             ? "error: TOTP vault is already open in another apchat-totp-helper instance."
                             : "chyba: TOTP trezor je již otevřen v jiné instanci apchat-totp-helper.");
            return kExitBusy;
        }
        std::fprintf(stderr, "error: %s\n", ithaca::errorText(instance_lock.error()).c_str());
        return kExitFailed;
    }

    ithaca::gui::AppSpec spec;
    spec.app_id     = "apchat-totp-helper";
    spec.title      = (language == "en") ? "APChat — Isolated TOTP Vault" : "APChat — Izolovaný TOTP trezor";
    spec.width      = 940;
    spec.height     = 660;
    spec.min_width  = 680;
    spec.min_height = 480;
    spec.theme      = ithaca::gui::ThemeId::TerracottaDark;
#if defined(APCHAT_ENABLE_TEST_HOOKS)
    spec.allow_test_capture_hooks = true;
#else
    spec.allow_test_capture_hooks = false;
#endif

    apchat::totp_helper::TotpHelperConfig cfg;
    cfg.vault_path    = vault_path;
    cfg.language      = language;
    cfg.initial_theme = spec.theme;

    return ithaca::gui::runApp(
        spec,
        [cfg](ithaca::gui::AppServices& services) {
            return std::make_unique<apchat::totp_helper::TotpHelperApp>(services, cfg);
        },
        gui_argc, gui_argv.data());
}
