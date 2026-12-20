// @component apchat-totp-helper
// @purpose   Izolovana desktopova aplikace TOTP enklavy (GUI nad ithaca::gui s zivym QR skenerem kamery, 90s auto-lockem, FileLock single-instance zamkem a uzkym JSON-Lines IPC --ipc-stdio).
// @depends   core, io, view, gui, apchat_totp
// @thread    gui
#pragma once

#include <apchat/totp/totp.h>
#include <apchat/totp/totp_export.h>
#include <ithaca/core/result.h>
#include <ithaca/gui/app.h>
#include <ithaca/gui/camera.h>
#include <ithaca/gui/theme.h>
#include <ithaca/io/image.h>
#include <ithaca/io/private_file.h>
#include <ithaca/view/app.h>
#include <ithaca/view/ui.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::totp_helper {

// Seznam 8 klidnych produkcnich motivu (4 tmave + 4 svetle se stropem jasu <= #EEEEEE).
struct CalmThemeOption {
    ithaca::gui::ThemeId id;
    const char*          label_cs;
    const char*          label_en;
};

inline constexpr CalmThemeOption kCalmThemes[8] = {
    {ithaca::gui::ThemeId::TerracottaDark,  "Terracotta (tmavý)",  "Terracotta (Dark)"},
    {ithaca::gui::ThemeId::TerracottaLight, "Terracotta (světlý)", "Terracotta (Light)"},
    {ithaca::gui::ThemeId::NocturnoDark,    "Nocturno (tmavý)",    "Nocturno (Dark)"},
    {ithaca::gui::ThemeId::NocturnoLight,   "Nocturno (světlý)",   "Nocturno (Light)"},
    {ithaca::gui::ThemeId::NiceDayDark,     "Pěkný den (tmavý)",   "Nice Day (Dark)"},
    {ithaca::gui::ThemeId::NiceDayLight,    "Pěkný den (světlý)",  "Nice Day (Light)"},
    {ithaca::gui::ThemeId::SlateDark,       "Břidlice (tmavý)",    "Slate (Dark)"},
    {ithaca::gui::ThemeId::SlateLight,      "Břidlice (světlý)",   "Slate (Light)"},
};

inline constexpr uint64_t kAutoLockIdleTimeoutMs = 90000ull;  // 90 sekund bez vstupu uzivatele (M-45)

// Vychozi cesta k souboru izolovaneho TOTP trezoru (oddelene od apchat.store).
std::string defaultTotpVaultPath();

// Vytvori 0700 slozku trezoru pres ensurePrivateDirectory a ziska single-instance FileLock
// na `<vault_dir>/apchat.totp.lock` (H-13). Dve soubezne instance nikdy nezavodi.
ithaca::Result<std::unique_ptr<ithaca::io::FileLock>> acquireTotpInstanceLock(const std::string& vault_path);

// Zpracuje jeden radek JSON-Lines v rezimu --ipc-stdio (M-15).
// Povoluje VYHRADNE uzke prikazy:
//   - {"cmd":"status"} -> {"ok":true,"initialized":bool,"exists":bool,"unlocked":bool,...}
//   - {"cmd":"open_ui"} -> {"ok":true} (vyvola open_ui_cb pro otevreni okna trezoru)
//   - {"cmd":"store_gateway_totp","host":"...","account":"...","otpauth_uri":"..." | "secret":"..."} (jen odemknuto)
//   - {"cmd":"autofill_code","host":"...","account":"..."} -> {"ok":true,"code":"123456"} (jen odemknuto, NULA tajemstvi!)
//   - {"cmd":"lock"}
//   - {"cmd":"verify_code","code":"123456","entry_id":""}
// NIKDY neprijima PIN a NIKDY neexportuje surovy secret pres IPC!
std::string handleTotpIpcLine(apchat::totp::TotpVault& vault,
                              const std::string&       vault_path,
                              std::string_view         json_line,
                              const std::function<void()>& on_open_ui = {},
                              const std::function<void()>& on_vault_mutated = {});

// Spusti --ipc-stdio rezim (vcetne single-instance FileLock H-13 a podpory open_ui na hlavnim vlakne).
int runTotpIpcStdioLoop(const std::string&         vault_path,
                        apchat::totp::VaultOptions vault_options = {},
                        std::string                language = "cs",
                        int                        gui_argc = 0,
                        char**                     gui_argv = nullptr);

struct SharedVaultState {
    std::mutex              mutex;
    apchat::totp::TotpVault vault;
    std::atomic<uint64_t>   mutation_seq{0};

    SharedVaultState(std::string path, apchat::totp::VaultOptions opts)
        : vault(std::move(path), opts) {}
};

struct TotpHelperConfig {
    std::string                      vault_path;
    apchat::totp::VaultOptions       vault_options{};
    std::string                      language = "cs";
    ithaca::gui::ThemeId             initial_theme = ithaca::gui::ThemeId::TerracottaDark;
    std::shared_ptr<SharedVaultState> shared_vault;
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

    bool        isVaultUnlocked() const noexcept;
    bool        vaultFileExists() const noexcept { return vault_exists_; }
    size_t      liveCodeCount() const noexcept { return live_codes_.size(); }
    std::string firstLiveCode() const { return live_codes_.empty() ? std::string() : live_codes_.front().code; }
    size_t      multiQrFrameCount() const noexcept { return qr_export_frames_.size(); }
    size_t      multiQrImportedReceived() const noexcept { return qr_assembler_.receivedCount(); }
    size_t      multiQrImportedTotal() const noexcept { return qr_assembler_.totalCount(); }
    bool        isCameraOpen() const noexcept { return camera_open_ || synthetic_camera_open_; }
    int         activeTab() const noexcept { return active_tab_; }
    const std::string& language() const noexcept { return lang_; }

#if defined(APCHAT_BUILDING_GUI_TESTS)
    void           selectTab(int tab) noexcept { active_tab_ = tab; }
    void           setLanguage(std::string lang) { lang_ = (lang == "en") ? "en" : "cs"; }
    ithaca::Status createVaultWithPin(std::string_view pin);
    ithaca::Status unlockVaultWithPin(std::string_view pin);
    ithaca::Status addOtpAuthUri(std::string_view uri);
    ithaca::Status startMultiQrExport(std::string_view pin6);
    void           openSyntheticCamera(int target_tab);
    ithaca::Status feedCameraRgbaFrame(const ithaca::io::Image& rgba_frame);
    void           simulateInactivityMs(uint64_t elapsed_ms);
    void           simulateWindowMinimized();
#endif

private:
    enum class CameraTarget : uint8_t {
        None       = 0,
        AddAccount = 1,
        MultiQr    = 2,
    };

    struct LiveCodeRow {
        apchat::totp::TotpEntryId id{};
        std::string               id_hex;
        std::string               issuer;
        std::string               account;
        std::string               code;
        uint32_t                  period        = 30;
        uint32_t                  remaining_sec = 30;
    };

    const char* tr(const char* cs, const char* en) const noexcept {
        return lang_ == "en" ? en : cs;
    }

    void recordUserActivity() noexcept;
    void lockVaultInternal(const char* cs_reason = nullptr, const char* en_reason = nullptr) noexcept;
    void openCameraScanner(CameraTarget target);
    void closeCameraScanner() noexcept;
    void pollAndDecodeCameraFrame();
    void handleDecodedQrPayload(std::string payload);

    void refreshVaultFileState();
    void refreshLiveCodes(uint64_t now_sec);
    void wipeSensitiveInputs() noexcept;

    void drawHeaderBar(ithaca::view::Ui& ui);
    void drawCameraScannerBlock(ithaca::view::Ui& ui, CameraTarget target);
    void drawLockedView(ithaca::view::Ui& ui);
    void drawUnlockedView(ithaca::view::Ui& ui);
    void drawCodesTab(ithaca::view::Ui& ui);
    void drawAddTab(ithaca::view::Ui& ui);
    void drawBackupTab(ithaca::view::Ui& ui);
    void drawMultiQrTab(ithaca::view::Ui& ui);

    ithaca::gui::AppServices&         services_;
    std::string                       vault_path_;
    std::string                       lang_ = "cs";
    std::shared_ptr<SharedVaultState> shared_state_;
    uint64_t                          seen_mutation_seq_ = 0;

    bool     vault_exists_              = false;
    bool     screen_capture_protected_  = true;
    int      theme_index_               = 0;
    int      active_tab_                = 0;
    uint64_t now_ms_                    = 0;
    uint64_t last_refresh_sec_          = 0;
    uint64_t last_activity_steady_ms_   = 0;
    uint64_t last_frame_steady_ms_      = 0;
    ithaca::view::Vec last_mouse_pos_{};
    bool     has_last_mouse_pos_        = false;

    std::string status_message_;
    bool        status_is_error_ = false;

    // Live webkamera pro offline skenovani QR kodu (otpauth:// i Multi-QR AQ1... ramce).
    ithaca::gui::CameraCapture camera_;
    ithaca::io::Image          camera_rgba_;
    ithaca::view::ImageId      camera_tex_{};
    CameraTarget               camera_target_         = CameraTarget::None;
    bool                       camera_open_           = false;
    bool                       synthetic_camera_open_ = false;
    std::string                camera_fallback_msg_;
    std::string                last_qr_payload_;

    // Vstupni pole (vsechna citliva pole se po pouziti i pri zamknuti nuluji pres secureZero).
    std::string pin_input_;
    std::string pin_confirm_input_;
    std::string otpauth_uri_input_;
    std::string manual_issuer_input_;
    std::string manual_account_input_;
    std::string manual_base32_input_;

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
