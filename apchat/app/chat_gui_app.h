// @component apchat-app
// @purpose   Sjednocene desktopove C++20 GUI programu apchat nad ithaca::gui, ithaca::view, ChatServiceV2 a IthacaTransportAdapter (0 zavislosti na TOTP).
// @depends   core, view, gui, ap_device, apchat_service_v2, apchat_transport_v2
// @thread    gui
#pragma once

#include <apchat/v2/ithaca_transport.h>
#include <apchat/v2/service.h>
#include <ithaca/ap/device/device.h>
#include <ithaca/core/result.h>
#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>
#include <ithaca/view/app.h>
#include <ithaca/view/ui.h>

#include <atomic>
#include <cstdint>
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
    const char*          label;
};

inline constexpr CalmThemeEntry kApchatCalmThemes[8] = {
    {ithaca::gui::ThemeId::TerracottaDark,  "Terracotta (tmavý)"},
    {ithaca::gui::ThemeId::TerracottaLight, "Terracotta (světlý)"},
    {ithaca::gui::ThemeId::NocturnoDark,    "Nocturno (tmavý)"},
    {ithaca::gui::ThemeId::NocturnoLight,   "Nocturno (světlý)"},
    {ithaca::gui::ThemeId::NiceDayDark,     "Pěkný den (tmavý)"},
    {ithaca::gui::ThemeId::NiceDayLight,    "Pěkný den (světlý)"},
    {ithaca::gui::ThemeId::SlateDark,       "Břidlice (tmavý)"},
    {ithaca::gui::ThemeId::SlateLight,      "Břidlice (světlý)"},
};

struct ChatGuiConfig {
    std::string                 profile_dir;
    std::string                 store_dir;
    std::string                 primary_relay;
    std::string                 device_name;
    std::string                 language;
    std::string                 totp_helper_executable;
    bool                        no_connect            = false;
    bool                        fast_backup_for_tests = false;
    ithaca::gui::ThemeId        initial_theme         = ithaca::gui::ThemeId::TerracottaDark;
};

// Otevre ChatServiceV2 + volitelny IthacaTransportAdapter pred startem GUI smycky (aby pripadny
// ErrorCode::Busy zamku profilu skoncil navratovym kodem 4 jeste pred otevrenim okna).
struct PreparedChatGuiRuntime {
    std::unique_ptr<apchat::v2::ChatServiceV2>          service;
    std::unique_ptr<apchat::v2::IthacaTransportAdapter> transport;
    std::string                                         profile_dir;
    std::string                                         store_dir;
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

    // Inspekcni a testovaci rozhrani pro bezokenni C++ UI testy (test_apchat_gui.cpp).
    apchat::v2::ChatServiceV2&          chatService() noexcept { return *service_; }
    const apchat::v2::ChatServiceV2&    chatService() const noexcept { return *service_; }
    ithaca::ap::device::GatewayState    effectiveGatewayState() const noexcept;
    void setGatewayStateOverrideForTest(std::optional<ithaca::ap::device::GatewayState> override_state) noexcept {
        gateway_override_for_test_ = override_state;
    }
    int  activeMainTab() const noexcept { return main_tab_; }
    void setActiveMainTabForTest(int tab) noexcept { main_tab_ = tab; }
    int  wizardMode() const noexcept { return wizard_mode_; }
    void setWizardModeForTest(int mode) noexcept { wizard_mode_ = mode; }
    size_t renderedMessageCount() const noexcept { return active_messages_.size(); }
    const std::string& createdInviteCode() const noexcept { return created_invite_code_; }

    ithaca::Status sendMessageToSelfNotesForTest(std::string_view text);
    ithaca::Status createInviteForTest(std::string_view display_name);
    ithaca::Status launchTotpHelperWindow();

private:
    struct UiMessageRow {
        uint64_t    seq        = 0;
        uint64_t    sent_at_ms = 0;
        bool        own        = false;
        std::string kind;
        std::string text;
    };

    void refreshSnapshots();
    void refreshActiveConversationHistory();
    void pumpDeviceEventsNonBlocking();
    void wipeSensitiveFields() noexcept;

    void drawTopHeaderAndGatewayBanner(ithaca::view::Ui& ui);
    void drawFirstRunTab(ithaca::view::Ui& ui);
    void drawChatTab(ithaca::view::Ui& ui);
    void drawContactsTab(ithaca::view::Ui& ui);
    void drawScratchpadsTab(ithaca::view::Ui& ui);
    void drawRemindersTab(ithaca::view::Ui& ui);
    void drawSettingsTab(ithaca::view::Ui& ui);

    ithaca::gui::AppServices&                           services_;
    ChatGuiConfig                                       config_;
    std::unique_ptr<apchat::v2::ChatServiceV2>          service_;
    std::unique_ptr<apchat::v2::IthacaTransportAdapter> transport_;

    bool     screen_capture_protected_ = true;
    bool     invisible_mode_           = false;
    int      theme_index_              = 0;
    int      main_tab_                 = 0;
    uint64_t last_poll_ms_             = 0;

    std::optional<ithaca::ap::device::GatewayState> gateway_override_for_test_;

    std::string status_line_;
    bool        status_is_error_ = false;

    // First-Run R1/R2 pruvodce
    int         wizard_mode_  = 0;  // 0 = R1 (novy ucet), 1 = R2 (pripojit zarizeni QR)
    int         wizard_step_  = 0;  // 0..2
    std::string relay_input_;
    std::string device_name_input_;
    std::string account_email_input_;
    std::string totp_code_input_;
    std::string registration_code_shown_;
    std::string pairing_qr_payload_;

    struct PendingPairApproval {
        ithaca::ap::control::Id16 pairing_id{};
        std::string               device_name;
        std::string               pairing_code_formatted;
    };
    std::vector<PendingPairApproval> pending_approvals_;

    // Konverzace a E2EE chat
    apchat::v2::ConversationId                  self_notes_conv_id_{};
    apchat::v2::ConversationId                  selected_conv_id_{};
    std::vector<apchat::v2::ConversationRecord> conversations_;
    std::vector<UiMessageRow>                   active_messages_;
    std::string                                 chat_input_;

    // Kontakty a pozvanky
    std::vector<apchat::v2::ContactRecord> contacts_;
    std::string                            my_invite_name_ = "Moje zařízení";
    std::string                            created_invite_code_;
    std::string                            created_invite_box_a_hex_;
    std::string                            created_invite_qr_payload_;
    std::optional<apchat::v2::InviteHandle> created_invite_handle_;

    std::string peer_invite_code_input_;
    std::string peer_invite_box_a_hex_input_;
    std::string peer_box_b_hex_input_;
    std::string last_verified_safety_hex_;
    std::string last_verified_safety_formatted_;

    // Zapisniky (scratchpads)
    apchat::v2::PadId                         active_pad_id_{};
    std::string                               pad_title_input_ = "Společný zápisník";
    std::string                               pad_body_input_;
    std::vector<apchat::v2::ScratchpadRecord> scratchpads_;

    // Pripominky (reminders)
    std::string                               reminder_text_input_;
    int                                       reminder_minutes_ahead_ = 15;
    std::vector<apchat::v2::ReminderRecord>   reminders_;

    // Nastaveni: .apbackup, wipe a samostatny proces apchat-totp-helper
    std::string backup_path_input_;
    std::string backup_passphrase_input_;
    bool        confirm_wipe_armed_ = false;

    std::mutex              totp_proc_mutex_;
    std::atomic<bool>       totp_proc_stopping_{false};
    std::atomic<bool>       totp_helper_running_{false};
    std::vector<std::thread> totp_launcher_threads_;
};

// Spusti nativni desktopove okno apchat (vola se z main.cpp pro prikazy window / gui / vychozi).
int runChatGuiWindow(const ChatGuiConfig& config, int gui_argc, char** gui_argv);

}  // namespace apchat::app
