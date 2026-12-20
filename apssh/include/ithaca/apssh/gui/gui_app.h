// @component apssh_gui
// @purpose   Sjednocene nativni C++20 desktopove rozhrani apssh gui nad ithaca::gui a ithaca::view: GuiController a ApsshGuiApp (6stavovy diagnosticky pruh, zjednoduseny 4krokovy pruvodce registraci s automatickym _ap.DNS TXT bez vestaveneho TOTP trezoru, 5 operacnich zalozek, platno mapy cest, terminal exec se SecretBytes, sprava AccessService a CS/EN lokalizace).
// @depends   core, crypto, net, gui, view, ap_device, apssh_access, apssh_ssh, osauth
// @thread    gui
#pragma once

#include <ithaca/ap/device/device.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>
#include <ithaca/net/route.h>
#include <ithaca/view/app.h>
#include <ithaca/view/ui.h>

#if defined(APSSH_WITH_SSH)
#  include <ithaca/apssh/access/remote_access.h>
#  include <ithaca/apssh/ssh/command_runner.h>
#  include <ithaca/osauth/password_verifier.h>
#endif

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ithaca::apssh::gui_app {

// Osm klidnych produkcnich motivu (ctyri tmave a ctyri svetle, strop svetleho motivu <= #EEEEEE); NocturnoDark je vychozi.
inline constexpr std::array<ithaca::gui::ThemeId, 8> kCalmThemes = {
    ithaca::gui::ThemeId::NocturnoDark,
    ithaca::gui::ThemeId::NocturnoLight,
    ithaca::gui::ThemeId::TerracottaDark,
    ithaca::gui::ThemeId::TerracottaLight,
    ithaca::gui::ThemeId::NiceDayDark,
    ithaca::gui::ThemeId::NiceDayLight,
    ithaca::gui::ThemeId::SlateDark,
    ithaca::gui::ThemeId::SlateLight,
};

// Popisek produkcniho motivu pro prepinac v nastaveni (CS / EN).
const char* calmThemeDisplayName(ithaca::gui::ThemeId theme, bool english = false) noexcept;

// 5 hlavnich operacnich zalozek okna apssh gui (Varianta 2 UX: pruvodce registraci neni trvala zalozka).
enum class GuiTab : int {
    Devices = 0,
    RouteMap = 1,
    Terminal = 2,
    AccessService = 3,
    Settings = 4,
};

// Rezim pruvodce registrace zarizeni: zalozeni noveho uctu (R1) nebo pripojeni zarizeni k existujicimu uctu (R2).
enum class WizardMode : int {
    RegisterR1 = 0,
    PairDeviceR2 = 1,
};

// Jeden uzel a jeho trasa pro vizualni mapu cest na platne.
struct RoutePeerSnapshot {
    ap::secure::DeviceId       device_id{};
    std::string                name;
    bool                       this_device = false;
    bool                       online = false;
    std::string                path = "relay";   // "direct" | "relay" | "none"
    std::string                endpoint;
    std::string                reason;
    uint32_t                   rtt_ms = 0;
    std::vector<net::RouteHop> relay_hops;
    std::vector<net::RouteHop> direct_hops;
};

// Jedno povoleni (grant) v prichozi sluzbe AccessService.
struct AccessGrantEntry {
    ap::secure::DeviceId device_id{};
    std::string          device_id_hex;
    std::string          device_name;
    uint64_t             granted_at_ms = 0;
};

// Snimek stavu prichozi sluzby AccessService.
struct AccessServiceSnapshot {
    bool                          available = false;
    std::string                   account;
    std::string                   host_key_fingerprint;
    bool                          allow_exec = false;
    bool                          password_set = false;
    std::string                   verifier;
    bool                          verifier_available = false;
    bool                          verifier_test_only = false;
    size_t                        connections = 0;
    std::vector<AccessGrantEntry> grants;
};

// Jeden radek vystupu vzdaleneho prikazu v terminalu.
struct TerminalOutputLine {
    enum class Stream : uint8_t { Info, Stdout, Stderr };
    Stream      stream = Stream::Stdout;
    std::string text;
};

// Snimek stavu terminalu pro vzdalene prikazy (exec).
struct TerminalSnapshot {
    bool                            running = false;
    std::string                     target_name;
    std::string                     last_command;
    std::optional<int>              exit_status;
    bool                            used_password = false;
    std::string                     host_key_fingerprint;
    std::string                     error_message;
    std::vector<TerminalOutputLine> lines;
};

// Kompletni snimek stavu pro vykresleni jednoho snimku okna (bez blokovani GUI vlakna).
struct GuiSnapshot {
    ap::device::DeviceStatus                status;
    ap::device::GatewayState                gateway_state = ap::device::GatewayState::Unconfigured;
    std::vector<ap::device::DeviceRecord>   devices;
    std::vector<ap::device::PendingRequest> pending_requests;
    std::vector<RoutePeerSnapshot>          routes;
    AccessServiceSnapshot                   access;
    TerminalSnapshot                        terminal;
    std::string                             secondary_relay;
    std::string                             manual_pin_hex;
    std::string                             registration_code;
    std::string                             last_notice;
    std::string                             last_error;
};

// Radic nativniho okna nad ap::device::Device a volitelnou AccessService.
// Vsechny blokujici sitove operace (connect, exec, mereni cest) spousti na pracovnich vlaknech,
// takze metody volane z vlakna GUI nikdy necekaji na sit.
class GuiController {
public:
    struct Options {
        bool auto_connect = true;
#if defined(APSSH_ENABLE_TEST_HOOKS)
        std::string test_access_password;
#endif
#if defined(APSSH_WITH_SSH)
        std::shared_ptr<osauth::PasswordVerifier> custom_verifier;
        std::shared_ptr<ssh::CommandRunner>       custom_runner;
#endif
    };

    static Result<std::unique_ptr<GuiController>> open(ap::device::Device& device, Options options);
    static Result<std::unique_ptr<GuiController>> open(ap::device::Device& device) {
        return open(device, Options{});
    }
    ~GuiController();
    GuiController(const GuiController&) = delete;
    GuiController& operator=(const GuiController&) = delete;

    // Neblokujici cerpani udalosti fasady Device (vola se jednou na zacatku snimku).
    void pump();
    // Zastavi pracovni vlakna a AccessService pred uzavrenim okna.
    void shutdown();

    GuiSnapshot snapshot() const;

    // --- Nastaveni brany a spojeni ---
    Status saveGatewaySettings(std::string_view relay,
                               std::string_view device_name,
                               std::string_view realm = {},
                               std::string_view primary_pin_hex = {},
                               std::string_view secondary_relay = {});
    Status saveTransportSettings(std::string_view proxy, std::string_view direct, std::string_view language);
    void   startConnect();
    void   disconnect();
    void   reconnectNow();

    // --- Zjednoduseny 4krokovy pruvodce registrace zarizeni (R1 / R2) a sprava uctu ---
    Status startRegistrationR1(std::string_view email);
    Status confirmRegistrationR1(std::string_view totp_code);
    Status cancelRegistrationR1();

    Status startDeviceAddR2(std::string_view email);
    Status confirmDeviceAddR2(std::string_view totp_code);
    Status confirmPairingR2();
    Status discardDeviceAddR2();

    Status approvePendingDevice(const ap::control::Id16& pairing_id);
    Status rejectPendingDevice(const ap::control::Id16& pairing_id);
    Status resetLostAccount();

    // --- Sprava zarizeni uctu a mapy cest ---
    Status renameDevice(const ap::secure::DeviceId& device_id, std::string_view new_name);
    Status revokeAccountDevice(const ap::secure::DeviceId& device_id);
    void   triggerRouteRefresh();

    // --- Vzdaleny prikaz (exec) ---
    // Heslo je predano v SecretBytes (volajici svuj vstupni buffer ihned nuluje).
    void startRemoteExec(const ap::secure::DeviceId& target_id, std::string command, crypto::SecretBytes password);
    void startEndRemoteAccess(const ap::secure::DeviceId& target_id);
    void clearTerminalOutput();

    // --- Sprava prichozi sluzby AccessService ---
    bool   setLocalAccessPassword(crypto::SecretBytes password);
    Status setAllowExec(bool allow);
    bool   revokeAccessGrant(const ap::secure::DeviceId& device_id);
    size_t revokeAllAccessGrants();

    // --- Stavove prekryvy pro deterministicke bezokenni UI testy ---
    void setGatewayStateOverride(std::optional<ap::device::GatewayState> override_state);
    void setSimulatedPeers(std::vector<ap::device::DeviceRecord> peers, std::vector<RoutePeerSnapshot> routes);
#if defined(APSSH_WITH_SSH)
    access::AccessService* accessService() noexcept;
#endif

private:
    struct Impl;
    explicit GuiController(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

// Vychozi popis okna apssh gui (motiv NocturnoDark, rozumna vychozi a minimalni velikost).
ithaca::gui::AppSpec defaultGuiAppSpec(std::string_view config_dir = {});

// Nativni aplikace okna apssh gui nad ithaca::view::IApp.
class ApsshGuiApp final : public ithaca::view::IApp {
public:
    ApsshGuiApp(ithaca::gui::AppServices& services, GuiController& controller);
    ~ApsshGuiApp() override;

    void onFrameBegin(const ithaca::view::FrameInfo& frame) override;
    void draw(ithaca::view::Ui& ui) override;
    void onShutdown() override;

    // Stavove pristupove metody pro ovladani a overeni v bezokennich C++ UI testech.
    GuiTab               activeTab() const noexcept { return active_tab_; }
    void                 setActiveTab(GuiTab tab) noexcept;
    bool                 isDeviceConfigured() const noexcept;
    void                 setDeviceConfigured(std::optional<bool> configured_override) noexcept;
    bool                 isWizardOpen() const noexcept;
    void                 openWizard(int step = 0) noexcept;
    void                 closeWizard() noexcept;
    WizardMode           wizardMode() const noexcept { return wizard_mode_; }
    void                 setWizardMode(WizardMode mode) noexcept { wizard_mode_ = mode; }
    int                  wizardStep() const noexcept { return wizard_step_; }
    void                 setWizardStep(int step) noexcept;
    bool                 isAdvancedGatewayOpen() const noexcept { return wizard_adv_open_; }
    void                 setAdvancedGatewayOpen(bool open) noexcept { wizard_adv_open_ = open; }
    ithaca::gui::ThemeId selectedTheme() const noexcept { return selected_theme_; }
    void                 selectTheme(ithaca::gui::ThemeId theme);
    bool                 screenCaptureProtected() const noexcept { return screen_capture_protected_; }
    bool                 setScreenCaptureProtected(bool enabled);
    std::string_view     language() const noexcept { return language_index_ == 1 ? "en" : "cs"; }
    void                 setLanguage(std::string_view lang);

    void               setExecTargetIndex(int index) noexcept { selected_target_index_ = index; }
    void               setExecCommandInput(std::string command) { exec_command_input_ = std::move(command); }
    void               setExecPasswordInput(std::string password);
    const std::string& execPasswordInput() const noexcept { return exec_password_input_; }
    void               submitExecFromUi();

private:
    const char* tr(const char* cs, const char* en) const noexcept {
        return language_index_ == 1 ? en : cs;
    }
    void wipeSensitiveInputs() noexcept;
    void drawTopHeaderAndDiagnostic(ithaca::view::Ui& ui, const GuiSnapshot& snap);
    void drawRegistrationWizard(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap, bool closable);
    void drawDevicesTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap);
    void drawRouteMapTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap);
    void drawTerminalTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap);
    void drawAccessServiceTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap);
    void drawSettingsTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap);

    ithaca::gui::AppServices& services_;
    GuiController&            controller_;

    GuiTab               active_tab_ = GuiTab::Devices;
    std::optional<bool>  device_configured_override_;
    bool                 wizard_modal_open_ = false;
    WizardMode           wizard_mode_ = WizardMode::RegisterR1;
    int                  wizard_step_ = 0;
    bool                 wizard_adv_open_ = false;
    bool                 settings_adv_open_ = false;
    ithaca::gui::ThemeId selected_theme_ = ithaca::gui::ThemeId::NocturnoDark;
    std::optional<ithaca::gui::ThemeId> pending_theme_;
    bool                 screen_capture_protected_ = false;
    bool                 os_screen_capture_active_ = false;
    bool                 banner_dismissed_ = false;
    ap::device::GatewayState last_banner_state_ = ap::device::GatewayState::Unconfigured;

    // Vstupni pole pruvodce a nastaveni.
    std::string relay_input_;
    std::string secondary_relay_input_;
    std::string device_name_input_;
    std::string realm_input_;
    std::string primary_pin_input_;
    std::string email_input_;
    std::string totp_input_;
    std::string proxy_input_;
    int         direct_mode_index_ = 0;   // 0 = auto, 1 = off
    int         language_index_ = 0;      // 0 = cs, 1 = en

    // Prehled zarizeni.
    int         selected_device_index_ = 0;
    std::string rename_input_;

    // Terminal vzdaleneho prikazu (exec_password_input_ se nuluje pres secureZero ihned po odeslani).
    int         selected_target_index_ = 0;
    std::string exec_command_input_;
    std::string exec_password_input_;

    // Prichozi sluzba AccessService (local_access_password_input_ se nuluje ihned po ulozeni).
    std::string local_access_password_input_;
};

}  // namespace ithaca::apssh::gui_app
