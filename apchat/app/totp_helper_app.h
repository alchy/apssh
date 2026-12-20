// @component apchat-totp-helper
// @purpose   Izolovana desktopova aplikace TOTP enklavy (GUI nad ithaca::gui + bez-tajemstvi JSON-Lines IPC rezim --ipc-stdio).
// @depends   view, gui, apchat_totp
// @thread    gui
#pragma once

#include <apchat/totp/totp.h>
#include <apchat/totp/totp_export.h>
#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>
#include <ithaca/view/app.h>
#include <ithaca/view/ui.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::totp_helper {

// Seznam 8 klidnych produkcnich motivu (4 tmave + 4 svetle se stropem jasu 0xEE).
struct CalmThemeOption {
    ithaca::gui::ThemeId id;
    const char*          label;
};

inline constexpr CalmThemeOption kCalmThemes[8] = {
    {ithaca::gui::ThemeId::TerracottaDark,  "Terracotta (tmavý)"},
    {ithaca::gui::ThemeId::TerracottaLight, "Terracotta (světlý)"},
    {ithaca::gui::ThemeId::NocturnoDark,    "Nocturno (tmavý)"},
    {ithaca::gui::ThemeId::NocturnoLight,   "Nocturno (světlý)"},
    {ithaca::gui::ThemeId::NiceDayDark,     "Pěkný den (tmavý)"},
    {ithaca::gui::ThemeId::NiceDayLight,    "Pěkný den (světlý)"},
    {ithaca::gui::ThemeId::SlateDark,       "Břidlice (tmavý)"},
    {ithaca::gui::ThemeId::SlateLight,      "Břidlice (světlý)"},
};

// Vychozi cesta k souboru izolovaneho TOTP trezoru (oddelene od apchat.store).
std::string defaultTotpVaultPath();

// Zpracuje jeden radek JSON-Lines v rezimu --ipc-stdio.
// Prijima VYHRADNE bez-tajemstvi prikazy:
//   {"cmd":"status"}
//   {"cmd":"lock"}
//   {"cmd":"verify_code","code":"123456","entry_id":""}
// Jakykoli pokus o zaslani PINu, otpauth://, seedu nebo now_sec je okamzite odmitnut.
std::string handleTotpIpcLine(apchat::totp::TotpVault& vault,
                              const std::string&       vault_path,
                              std::string_view         json_line);

// Spusti blokujici smycku --ipc-stdio nad stdin/stdout.
int runTotpIpcStdioLoop(const std::string& vault_path,
                        apchat::totp::VaultOptions vault_options = {});

struct TotpHelperConfig {
    std::string                vault_path;
    apchat::totp::VaultOptions vault_options{};
    ithaca::gui::ThemeId       initial_theme = ithaca::gui::ThemeId::TerracottaDark;
};

// Izolovane GUI okno apchat-totp-helper nad ithaca::gui a ithaca::view.
class TotpHelperApp final : public ithaca::view::IApp {
public:
    TotpHelperApp(ithaca::gui::AppServices& services, TotpHelperConfig config);
    ~TotpHelperApp() override;

    TotpHelperApp(const TotpHelperApp&) = delete;
    TotpHelperApp& operator=(const TotpHelperApp&) = delete;

    void onFrameBegin(const ithaca::view::FrameInfo& frame) override;
    void draw(ithaca::view::Ui& ui) override;
    void onShutdown() override;

    // Inspekcni metody pro bezokenni C++ UI testy (test_apchat_gui.cpp).
    bool        isVaultUnlocked() const noexcept { return vault_.isUnlocked(); }
    bool        vaultFileExists() const noexcept { return vault_exists_; }
    size_t      liveCodeCount() const noexcept { return live_codes_.size(); }
    std::string firstLiveCode() const { return live_codes_.empty() ? std::string() : live_codes_.front().code; }
    size_t      multiQrFrameCount() const noexcept { return qr_export_frames_.size(); }
    int         activeTab() const noexcept { return active_tab_; }
    void        setActiveTabForTest(int tab) noexcept { active_tab_ = tab; }

    // Programove akce pro bezokenni C++ UI testy.
    ithaca::Status createVaultWithPinForTest(std::string_view pin);
    ithaca::Status unlockVaultWithPinForTest(std::string_view pin);
    ithaca::Status addOtpAuthUriForTest(std::string_view uri);
    ithaca::Status startMultiQrExportForTest(std::string_view pin6);

private:
    struct LiveCodeRow {
        apchat::totp::TotpEntryId id{};
        std::string               id_hex;
        std::string               issuer;
        std::string               account;
        std::string               code;
        uint32_t                  period        = 30;
        uint32_t                  remaining_sec = 30;
    };

    void refreshVaultFileState();
    void refreshLiveCodes(uint64_t now_sec);
    void wipeSensitiveInputs() noexcept;

    void drawHeaderBar(ithaca::view::Ui& ui);
    void drawLockedView(ithaca::view::Ui& ui);
    void drawUnlockedView(ithaca::view::Ui& ui);
    void drawCodesTab(ithaca::view::Ui& ui);
    void drawAddTab(ithaca::view::Ui& ui);
    void drawBackupTab(ithaca::view::Ui& ui);
    void drawMultiQrTab(ithaca::view::Ui& ui);

    ithaca::gui::AppServices& services_;
    std::string               vault_path_;
    apchat::totp::TotpVault   vault_;

    bool     vault_exists_              = false;
    bool     screen_capture_protected_  = true;
    int      theme_index_               = 0;
    int      active_tab_                = 0;
    uint64_t now_ms_                    = 0;
    uint64_t last_refresh_sec_          = 0;

    std::string status_message_;
    bool        status_is_error_ = false;

    // Vstupni pole (vsechna citliva pole se po pouziti i pri zamknuti nulují pres secureZero).
    std::string pin_input_;
    std::string pin_confirm_input_;
    std::string otpauth_uri_input_;

    // .aptotp zaloha
    std::string backup_file_path_;
    std::string backup_passphrase_;

    // Multi-QR export / import
    std::string              qr_pin6_input_;
    std::string              qr_export_key_hex_;
    std::string              qr_export_transfer_hex_;
    std::vector<std::string> qr_export_frames_;
    int                      qr_export_index_ = 0;

    apchat::totp::MultiQrAssembler qr_assembler_;
    std::string                    qr_import_frame_input_;
    std::string                    qr_import_key_hex_;
    std::string                    qr_import_pin6_;

    // Potvrzeni resetu trezoru
    bool confirm_reset_armed_ = false;

    std::vector<LiveCodeRow> live_codes_;
};

}  // namespace apchat::totp_helper
