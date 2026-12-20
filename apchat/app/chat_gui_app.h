// @component apchat-app
// @purpose   Sjednocene desktopove C++20 GUI programu apchat (Varianta 2 UX) nad ithaca::gui, ithaca::view, ChatServiceV2 a IthacaTransportAdapter (0 zavislosti na TOTP v pameti chatu, uzke sibling IPC k apchat-totp-helper).
// @depends   core, io, view, gui, ap_device, apchat_service_v2, apchat_transport_v2
// @thread    gui
#pragma once

#include <apchat/v2/ithaca_transport.h>
#include <apchat/v2/service.h>
#include <ithaca/ap/device/device.h>
#include <ithaca/core/result.h>
#include <ithaca/gui/app.h>
#include <ithaca/gui/camera.h>
#include <ithaca/gui/theme.h>
#include <ithaca/io/image.h>
#include <ithaca/view/app.h>
#include <ithaca/view/ui.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace apchat::app {

struct CalmThemeEntry {
    ithaca::gui::ThemeId id;
    const char*          label_cs;
    const char*          label_en;
};

// 4 klidne palety (Terracotta, Nocturno, Nice Day, Slate) v tmave i svetle variante (strop jasu <= #EEEEEE, 0x #FFFFFF).
inline constexpr CalmThemeEntry kApchatCalmThemes[8] = {
    {ithaca::gui::ThemeId::TerracottaDark,  "Terracotta (tmavý)",  "Terracotta (Dark)"},
    {ithaca::gui::ThemeId::TerracottaLight, "Terracotta (světlý)", "Terracotta (Light)"},
    {ithaca::gui::ThemeId::NocturnoDark,    "Nocturno (tmavý)",    "Nocturno (Dark)"},
    {ithaca::gui::ThemeId::NocturnoLight,   "Nocturno (světlý)",   "Nocturno (Light)"},
    {ithaca::gui::ThemeId::NiceDayDark,     "Nice Day (tmavý)",    "Nice Day (Dark)"},
    {ithaca::gui::ThemeId::NiceDayLight,    "Nice Day (světlý)",   "Nice Day (Light)"},
    {ithaca::gui::ThemeId::SlateDark,       "Břidlice (tmavý)",    "Slate (Dark)"},
    {ithaca::gui::ThemeId::SlateLight,      "Břidlice (světlý)",   "Slate (Light)"},
};

// Hlavni operacni sekce Variant 2 (ZADNA zalozka Pruvodce v hlavni navigaci — M-46!).
enum class ChatMainTab : int {
    Chats       = 0,
    Contacts    = 1,
    Scratchpads = 2,
    Settings    = 3,
};

struct ChatGuiConfig {
    std::string          profile_dir;
    std::string          store_dir;
    std::string          totp_vault_path;
    std::string          primary_relay;
    std::string          primary_pin_hex;
    std::string          secondary_relay;
    std::string          device_name;
    std::string          language;
    bool                 no_connect          = false;
    bool                 fast_kdf_in_tests   = false;
    bool                 allow_software_keys = false;
    ithaca::gui::ThemeId initial_theme       = ithaca::gui::ThemeId::TerracottaDark;
};

struct PreparedChatGuiRuntime {
    std::unique_ptr<apchat::v2::ChatServiceV2>          service;
    std::unique_ptr<apchat::v2::IthacaTransportAdapter> transport;
    std::string                                         profile_dir;
    std::string                                         store_dir;
    std::string                                         enclave_store_kind;
};

ithaca::Result<PreparedChatGuiRuntime> prepareChatGuiRuntime(const ChatGuiConfig& config);

class ChatGuiApp final : public ithaca::view::IApp {
public:
    ChatGuiApp(ithaca::gui::AppServices& services,
               ChatGuiConfig             config,
               PreparedChatGuiRuntime    runtime);
    ~ChatGuiApp() override;

    ChatGuiApp(const ChatGuiApp&) = delete;
    ChatGuiApp& operator=(const ChatGuiApp&) = delete;

    void onFrameBegin(const ithaca::view::FrameInfo& frame) override;
    void draw(ithaca::view::Ui& ui) override;
    void onShutdown() override;

    apchat::v2::ChatServiceV2&       chatService() noexcept { return *service_; }
    const apchat::v2::ChatServiceV2& chatService() const noexcept { return *service_; }
    ithaca::ap::device::GatewayState effectiveGatewayState() const noexcept;

    bool               isDeviceConfigured() const noexcept { return device_configured_; }
    bool               isWizardOpen() const noexcept { return !device_configured_ || wizard_modal_open_; }
    int                wizardStep() const noexcept { return wizard_step_; }
    int                activeMainTab() const noexcept { return main_tab_; }
    int                settingsCategory() const noexcept { return settings_category_; }
    const std::string& language() const noexcept { return lang_; }
    const std::string& enclaveStoreKind() const noexcept { return enclave_store_kind_; }
    size_t             renderedMessageCount() const noexcept { return active_messages_.size(); }
    const std::string& createdInviteUri() const noexcept { return created_invite_uri_; }
    const std::string& createdInviteCode() const noexcept { return created_invite_code_; }
    const std::string& composerText() const noexcept { return chat_input_; }
    uint64_t           readReceiptSentCount() const noexcept { return read_receipts_sent_; }

    ithaca::Status launchTotpHelperWindow();

#if defined(APCHAT_BUILDING_GUI_TESTS)
    void           overrideGatewayState(std::optional<ithaca::ap::device::GatewayState> st) noexcept {
        gateway_override_ = st;
    }
    void           setDeviceConfiguredState(bool configured) noexcept {
        device_configured_ = configured;
        if (!configured) wizard_modal_open_ = false;
    }
    void           selectMainTab(int tab) noexcept;
    void           selectSettingsCategory(int cat) noexcept { settings_category_ = cat; }
    void           selectWizardStep(int step) noexcept { wizard_step_ = std::clamp(step, 0, 3); }
    void           selectWizardAccountMode(int mode) noexcept { wizard_account_mode_ = std::clamp(mode, 0, 1); }
    void           setTotpVaultStatusSnapshot(bool initialized, bool unlocked) noexcept {
        totp_vault_initialized_ = initialized;
        totp_vault_unlocked_    = unlocked;
    }
    void           setWizardAccountVerified(bool verified) noexcept { wizard_account_verified_ = verified; }
    void           setLanguage(std::string lang);
    void           setComposerText(std::string text);
    void           submitComposerAction();
    ithaca::Status sendTextToSelfNotes(std::string_view text);
    ithaca::Status generateInvite(std::string_view display_name);
    void           openSyntheticContactCamera();
    ithaca::Status feedContactCameraRgbaFrame(const ithaca::io::Image& rgba_frame);
    void           waitBackgroundTasks();
#endif

private:
    struct UiMessageRow {
        uint64_t    seq         = 0;
        uint64_t    sent_at_ms  = 0;
        bool        own         = false;
        std::string kind;
        std::string text;
        std::string filename;
        std::string mime;
        uint64_t    blob_size   = 0;
        bool        has_blob    = false;
        apchat::v2::BlobId blob_id{};
    };

    struct PendingPairApproval {
        ithaca::ap::control::Id16 pairing_id{};
        std::string               device_name;
        std::string               pairing_code_formatted;
    };

    struct SoundCategorySetting {
        const char* id;
        const char* label_cs;
        const char* label_en;
        const char* desc_cs;
        const char* desc_en;
        int         preset_idx = 0;      // 0..5 = Systemovy A..F, >=6 = importovany
        int         freq_hz    = 440;    // 260..1100 Hz
        bool        loop       = false;
        std::string imported_file;
    };

    struct TotpIpcRequest {
        std::string cmd;
        std::string host;
        std::string account;
        std::string otpauth_uri;
        std::string secret;
    };

    const char* tr(const char* cs, const char* en) const noexcept {
        return lang_ == "en" ? en : cs;
    }

    // Asynchronni pracovni fronta pro Argon2id .apbackup, prilohy MediaGuard a import zvuku (M-37).
    void enqueueBackgroundJob(std::string busy_label, std::function<std::pair<bool, std::string>()> fn);
    void drainBackgroundResults();

    // Bezpecny sibling IPC klient k apchat-totp-helper (M-15).
    void startTotpIpcWorker();
    void stopTotpIpcWorker();
    void enqueueTotpIpc(TotpIpcRequest req);

    // Kamera pro skenovani QR pozvanky kontaktu (apchat://invite/v2/<41-char>).
    void openContactQrCamera();
    void closeContactQrCamera() noexcept;
    void pollContactQrCamera();
    void handleDecodedContactQr(std::string payload);

    void loadPersistedUiSettings();
    void persistUiSettings();
    void applyComposerEnterLogic(std::string_view prev_text);
    void executeComposerSubmit();

    void refreshSnapshots();
    void refreshActiveConversationHistory();
    void pumpDeviceEventsNonBlocking();
    void wipeSensitiveFields() noexcept;

    void drawTopHeaderAndGatewayBanner(ithaca::view::Ui& ui);
    void drawRegistrationWizard(ithaca::view::Ui& ui, bool as_modal);
    void drawChatsTab(ithaca::view::Ui& ui);
    void drawContactsTab(ithaca::view::Ui& ui);
    void drawScratchpadsTab(ithaca::view::Ui& ui);
    void drawSettingsTab(ithaca::view::Ui& ui);

    ithaca::gui::AppServices&                           services_;
    ChatGuiConfig                                       config_;
    std::unique_ptr<apchat::v2::ChatServiceV2>          service_;
    std::unique_ptr<apchat::v2::IthacaTransportAdapter> transport_;
    std::string                                         enclave_store_kind_;
    std::string                                         lang_ = "cs";

    bool     screen_capture_protected_ = true;
    bool     invisible_mode_           = false;
    bool     sleep_mode_               = false;
    int      theme_index_              = 0;
    int      main_tab_                 = 0;  // 0=Chats, 1=Contacts, 2=Scratchpads, 3=Settings
    uint64_t last_poll_ms_             = 0;

    // First-Run 4-Step Registration Gate & Settings modal re-open (M-46)
    bool        device_configured_        = false;
    bool        wizard_modal_open_        = false;
    int         wizard_step_              = 0;  // 0..3 (Kroky 1..4)
    bool        wizard_adv_open_          = false;
    int         wizard_account_mode_      = 0;  // 0 = Nemam registraci (R1), 1 = Jiz mam registraci (R2)
    bool        wizard_account_verified_  = false;
    std::string relay_input_;
    std::string secondary_relay_input_;
    std::string manual_pin_input_;
    std::string device_name_input_;
    std::string account_email_input_;
    std::string existing_totp_secret_input_;
    std::string gateway_totp_uri_received_;
    std::string totp_code_input_;
    std::string registration_code_shown_;

    std::vector<PendingPairApproval> pending_approvals_;
    std::optional<ithaca::ap::device::GatewayState> gateway_override_;

    std::string status_line_;
    bool        status_is_error_ = false;

    // Konverzace, 2-radkovy rostouci composer, prilohy (M-51) a budiky
    apchat::v2::ConversationId                  self_notes_conv_id_{};
    apchat::v2::ConversationId                  selected_conv_id_{};
    std::vector<apchat::v2::ConversationRecord> conversations_;
    std::vector<UiMessageRow>                   active_messages_;
    std::string                                 chat_search_input_;
    int                                         chat_filter_mode_ = 0;  // 0=Vse, 1=Neprectene, 2=Skupiny
    std::string                                 chat_input_;
    std::string                                 prev_chat_input_;
    uint64_t                                    read_receipts_sent_   = 0;
    std::string                                 last_read_confirm_conv_hex_;

    bool        attachment_panel_open_  = false;
    uint32_t    attach_dialog_ticket_   = 0;
    std::string attachment_path_input_;
    std::string attachment_caption_input_;

    bool        alarm_panel_open_       = false;
    std::string reminder_text_input_;
    int         reminder_minutes_ahead_ = 15;
    int         reminder_repeat_mode_   = 0;  // 0 = Jen jednou, 1 = Opakovane
    uint8_t     reminder_weekdays_mask_ = 0;
    std::vector<apchat::v2::ReminderRecord> reminders_;
    std::vector<apchat::v2::ReminderRecord> all_reminders_;

    // Kontakty, kanonicka QR pozvanka apchat://invite/v2/<41-zn.> (C-03) a explicitni 2-fazove overeni safety_code (M-41)
    std::vector<apchat::v2::ContactRecord>  contacts_;
    std::string                             contact_search_input_;
    bool                                    contact_qr_panel_open_ = false;
    apchat::v2::ContactRecord               contact_edit_draft_{};
    std::string                             new_custom_attr_key_;
    std::string                             new_custom_attr_val_;

    std::string                             my_invite_name_ = "Moje zařízení";
    std::string                             created_invite_code_;
    std::string                             created_invite_uri_;
    std::string                             created_invite_box_a_hex_;
    std::optional<apchat::v2::InviteHandle> created_invite_handle_;

    std::string                             peer_invite_code_input_;
    std::string                             peer_invite_box_a_hex_input_;
    std::string                             peer_box_b_hex_input_;
    std::string                             pending_verify_safety_input_;
    std::string                             last_verified_safety_hex_;
    std::string                             last_verified_safety_formatted_;

    ithaca::gui::CameraCapture              contact_camera_;
    ithaca::io::Image                       contact_camera_rgba_;
    ithaca::view::ImageId                   contact_camera_tex_{};
    bool                                    contact_camera_open_           = false;
    bool                                    synthetic_contact_camera_open_ = false;
    std::string                             contact_camera_fallback_;

    // Pisu sam sobe (Note to self) & Sdilene zapisniky + aktivni budiky
    int                                            pad_scope_ = 0;  // 0 = Pisu sam sobe, 1 = Sdilene zapisniky
    apchat::v2::PadId                              active_pad_id_{};
    std::optional<apchat::v2::ReminderId>          selected_alarm_id_;
    bool                                           show_pad_revisions_ = false;
    std::string                                    pad_title_input_    = "Osobní poznámky";
    std::string                                    pad_body_input_;
    std::vector<apchat::v2::ScratchpadRecord>      scratchpads_;
    std::vector<apchat::v2::ScratchpadRevisionRecord> pad_revisions_;

    // Nastaveni (reset do root kategorie pri odchodu/navratu!), Lock-screen soukromi, Galerie zvuku, .apbackup, Wipe
    int                                     settings_category_  = 0;  // 0..4
    bool                                    settings_adv_open_  = false;
    int                                     lock_privacy_mode_  = 1;  // 0 = Full, 1 = Sender only, 2 = Hidden
    std::array<SoundCategorySetting, 5>     sound_categories_{};
    std::vector<std::string>                imported_sounds_;
    uint32_t                                sound_dialog_ticket_  = 0;
    std::string                             import_sound_path_input_;
    uint32_t                                backup_dialog_ticket_ = 0;
    std::string                             backup_path_input_;
    std::string                             backup_passphrase_input_;
    bool                                    confirm_wipe_armed_ = false;

    // Asynchronni pracovni vlakna (M-37)
    std::mutex                              bg_mutex_;
    std::atomic<bool>                       bg_busy_{false};
    std::string                             bg_busy_label_;
    std::deque<std::pair<bool, std::string>> bg_results_;
    std::vector<std::thread>                bg_threads_;

    // Asynchronni sibling IPC k apchat-totp-helper (M-15)
    std::mutex                              totp_ipc_mutex_;
    std::condition_variable                 totp_ipc_cv_;
    std::deque<TotpIpcRequest>              totp_ipc_queue_;
    std::atomic<bool>                       totp_ipc_stopping_{false};
    std::atomic<bool>                       totp_helper_running_{false};
    std::atomic<bool>                       totp_vault_initialized_{false};
    std::atomic<bool>                       totp_vault_unlocked_{false};
    std::string                             totp_autofilled_code_;
    std::string                             totp_ipc_notice_;
    bool                                    totp_ipc_notice_err_ = false;
    std::thread                             totp_ipc_thread_;
};

// Spusti nativni desktopove okno apchat (vola se z main.cpp pro prikazy window / gui / vychozi).
int runChatGuiWindow(const ChatGuiConfig& config, int gui_argc, char** gui_argv);

}  // namespace apchat::app
