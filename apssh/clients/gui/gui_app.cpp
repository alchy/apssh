// @component apssh_gui
// @purpose   Vykresleni sjednoceneho nativniho C++20 desktopoveho okna apssh gui nad ithaca::gui a ithaca::view: 6stavovy diagnosticky pruh (vcetne DangerLocked MITM), R1/R2 pruvodce se stepHeader a qrCodeWidget, zarizeni, platno mapy cest, terminal exec v Font::Mono a sprava AccessService.
// @depends   core, crypto, gui, view, ap_codec, ap_identity, ap_control, ap_secure, ap_device
// @thread    gui
#include <ithaca/apssh/gui/gui_app.h>

#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/control/common.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/view/canvas.h>
#include <ithaca/view/format.h>
#include <ithaca/view/grid.h>
#include <ithaca/view/qr_code.h>
#include <ithaca/view/style.h>
#include <ithaca/view/widgets_ext.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace ithaca::apssh::gui_app {

namespace {

int findCalmThemeIndex(ithaca::gui::ThemeId theme) noexcept {
    for (size_t i = 0; i < kCalmThemes.size(); ++i) {
        if (kCalmThemes[i] == theme) return static_cast<int>(i);
    }
    return -1;
}

int computeAutoWizardStep(const GuiSnapshot& snap) noexcept {
    if (snap.status.registration == ap::profile::RegistrationState::Registered &&
        snap.status.pending == ap::device::PendingOperation::None) {
        return 3;
    }
    if (snap.status.pending == ap::device::PendingOperation::RegistrationWaitingEmail ||
        snap.status.pending == ap::device::PendingOperation::RegistrationWaitingCode ||
        snap.status.pending == ap::device::PendingOperation::DeviceAddWaitingCode ||
        snap.status.pending == ap::device::PendingOperation::DeviceAddWaitingPairing ||
        snap.status.pending == ap::device::PendingOperation::DeviceAddWaitingApproval) {
        return 2;
    }
    if (!snap.status.settings.relay.empty() && snap.status.connected) {
        return 1;
    }
    return 0;
}

}  // namespace

ithaca::gui::AppSpec defaultGuiAppSpec(std::string_view config_dir) {
    ithaca::gui::AppSpec spec;
    spec.app_id = "apssh";
    spec.title = "APSSH — Vzdálený přístup";
    spec.width = 1280;
    spec.height = 820;
    spec.min_width = 920;
    spec.min_height = 600;
    spec.theme = ithaca::gui::ThemeId::NocturnoDark;
#if defined(APSSH_ENABLE_TEST_HOOKS)
    spec.allow_test_capture_hooks = true;
#else
    spec.allow_test_capture_hooks = false;
#endif
    if (!config_dir.empty()) {
        spec.config_dir = std::string(config_dir);
    }
    return spec;
}

ApsshGuiApp::ApsshGuiApp(ithaca::gui::AppServices& services, GuiController& controller)
    : services_(services), controller_(controller) {
    const ithaca::gui::ThemeId current = ithaca::gui::currentTheme();
    if (findCalmThemeIndex(current) >= 0) {
        selected_theme_ = current;
    } else {
        selected_theme_ = ithaca::gui::ThemeId::NocturnoDark;
        pending_theme_ = ithaca::gui::ThemeId::NocturnoDark;
    }

    const GuiSnapshot snap = controller_.snapshot();
    relay_input_ = snap.status.settings.relay.empty() ? "relay.example.test" : snap.status.settings.relay;
    device_name_input_ = snap.status.settings.name;
    realm_input_ = snap.status.settings.realm.empty() ? "apssh" : snap.status.settings.realm;
    proxy_input_ = snap.status.settings.proxy;
    direct_mode_index_ = (snap.status.settings.direct == "off") ? 1 : 0;
    language_index_ = (snap.status.settings.language == "en") ? 1 : 0;
    inputs_seeded_ = true;

    wizard_step_ = computeAutoWizardStep(snap);
    if (snap.status.registration == ap::profile::RegistrationState::Registered &&
        snap.status.pending == ap::device::PendingOperation::None) {
        active_tab_ = GuiTab::Devices;
    } else {
        active_tab_ = GuiTab::Wizard;
    }
    wizard_initialized_ = true;
}

ApsshGuiApp::~ApsshGuiApp() {
    wipeSensitiveInputs();
}

void ApsshGuiApp::wipeSensitiveInputs() noexcept {
    if (!exec_password_input_.empty()) {
        crypto::secureZero(exec_password_input_.data(), exec_password_input_.size());
        exec_password_input_.clear();
    }
    if (!local_access_password_input_.empty()) {
        crypto::secureZero(local_access_password_input_.data(), local_access_password_input_.size());
        local_access_password_input_.clear();
    }
    if (!totp_input_.empty()) {
        crypto::secureZero(totp_input_.data(), totp_input_.size());
        totp_input_.clear();
    }
}

void ApsshGuiApp::setWizardStep(int step) noexcept {
    wizard_step_ = std::clamp(step, 0, 3);
}

void ApsshGuiApp::selectTheme(ithaca::gui::ThemeId theme) {
    selected_theme_ = theme;
    pending_theme_ = theme;
}

bool ApsshGuiApp::setScreenCaptureProtected(bool enabled) {
    screen_capture_protected_ = enabled;
    os_screen_capture_active_ = services_.setScreenCaptureProtected(enabled);
    return os_screen_capture_active_;
}

void ApsshGuiApp::setExecPasswordInput(std::string password) {
    if (!exec_password_input_.empty()) {
        crypto::secureZero(exec_password_input_.data(), exec_password_input_.size());
    }
    exec_password_input_ = std::move(password);
}

void ApsshGuiApp::submitExecFromUi() {
    const GuiSnapshot snap = controller_.snapshot();
    ap::secure::DeviceId target_id{};
    std::vector<ap::device::DeviceRecord> candidates;
    for (const ap::device::DeviceRecord& rec : snap.devices) {
        if (!rec.this_device) candidates.push_back(rec);
    }
    if (candidates.empty() && !snap.devices.empty()) {
        candidates = snap.devices;
    }
    if (!candidates.empty()) {
        const int idx = std::clamp(selected_target_index_, 0, static_cast<int>(candidates.size()) - 1);
        target_id = candidates[static_cast<size_t>(idx)].device_id;
    }

    crypto::SecretBytes secret;
    if (!exec_password_input_.empty()) {
        secret = crypto::SecretBytes(crypto::ByteView(
            reinterpret_cast<const uint8_t*>(exec_password_input_.data()), exec_password_input_.size()));
        crypto::secureZero(exec_password_input_.data(), exec_password_input_.size());
        exec_password_input_.clear();
    }
    controller_.startRemoteExec(target_id, exec_command_input_, std::move(secret));
}

void ApsshGuiApp::onFrameBegin(const ithaca::view::FrameInfo& /*frame*/) {
    if (pending_theme_.has_value()) {
        ithaca::gui::setTheme(*pending_theme_);
        pending_theme_.reset();
    }
    controller_.pump();
}

void ApsshGuiApp::onShutdown() {
    wipeSensitiveInputs();
    controller_.shutdown();
}

void ApsshGuiApp::drawTopHeaderAndDiagnostic(ithaca::view::Ui& ui, const GuiSnapshot& snap) {
    using namespace ithaca::view;

    if (snap.gateway_state != last_banner_state_) {
        last_banner_state_ = snap.gateway_state;
        banner_dismissed_ = false;
    }

    // Hlavicka aplikace: znacka, stav uctu, indikator ochrany obrazovky a rychly prepinac motivu.
    ui.beginGroup();
    ui.brand("APSSH");
    ui.sameLine(14.f);
    ui.alignTextToFrame();
    const std::string subtitle =
        snap.status.user_id.empty()
            ? ("Profil: " + snap.status.settings.name + " · nepřihlášeno k účtu")
            : ("Účet: " + snap.status.user_id + " · zařízení: " + snap.status.settings.name);
    ui.textInk(Ink::Label, subtitle.c_str());

    ui.sameLine(24.f);
    const char* theme_btn_label = ithaca::gui::isDarkTheme() ? "Světlý motiv" : "Tmavý motiv";
    if (ui.smallButton("quick_theme_toggle", theme_btn_label).clicked) {
        if (ithaca::gui::isDarkTheme()) {
            selectTheme(ithaca::gui::ThemeId::NocturnoLight);
        } else {
            selectTheme(ithaca::gui::ThemeId::NocturnoDark);
        }
    }
    ui.sameLine(8.f);
    const char* shield_label = screen_capture_protected_ ? "Ochrana obrazovky: ZAP" : "Ochrana obrazovky: VYP";
    if (ui.smallButton("quick_capture_shield", shield_label).clicked) {
        setScreenCaptureProtected(!screen_capture_protected_);
    }
    ui.endGroup();
    ui.spacing(4.f);

    // 6stavovy diagnosticky pruh (GatewayState): u PinMismatchMitm vzdy nezaviratelny DangerLocked!
    DiagnosticKind kind = DiagnosticKind::Info;
    DiagnosticBannerOptions opts;
    const char* message = "";

    switch (snap.gateway_state) {
        case ap::device::GatewayState::Unconfigured:
            kind = DiagnosticKind::Info;
            opts.title = "Brána není nastavena";
            message = "Zadejte adresu relay serveru (např. relay.example.test) v průvodci připojením.";
            opts.action_label = "Průvodce";
            opts.closable = false;
            break;
        case ap::device::GatewayState::Connecting:
            kind = DiagnosticKind::Info;
            opts.title = "Navazování spojení s bránou";
            message = "Ověřuje se připnutý klíč služby relay serveru a otevírá se šifrovaný kanál…";
            opts.closable = false;
            break;
        case ap::device::GatewayState::ConnectedPrimary:
            kind = DiagnosticKind::Success;
            opts.title = "Připojeno k primární bráně";
            message = "Šifrované řídicí spojení s primárním relay serverem je aktivní a ověřené.";
            opts.closable = true;
            break;
        case ap::device::GatewayState::ConnectedSecondary:
            kind = DiagnosticKind::Warning;
            opts.title = "Záložní brána aktivní (failover)";
            message = "Primární brána neodpovídá — spojení běží přes ověřený sekundární relay server.";
            opts.action_label = "Zkusit primární";
            opts.closable = true;
            break;
        case ap::device::GatewayState::OfflineRetrying:
            kind = DiagnosticKind::Warning;
            opts.title = "Spojení přerušeno — opakování pokusů";
            message = "Spojení s relay bránou je dočasně nedostupné, probíhá automatická obnova na pozadí.";
            opts.action_label = "Zkusit ihned";
            opts.closable = false;
            break;
        case ap::device::GatewayState::PinMismatchMitm:
            kind = DiagnosticKind::DangerLocked;
            opts.title = "KRITICKÉ BEZPEČNOSTNÍ VAROVÁNÍ — Neshoda klíče brány (možný útok MITM)";
            message = "Relay server předložil jiný veřejný klíč X25519, než je připnutý v profilu! "
                      "Spojení bylo okamžitě zablokováno. Nikdy tento stav neignorujte.";
            opts.action_label = "Zkontrolovat nastavení";
            opts.closable = false;   // DangerLocked nikdy nema zaviraci tlacitko
            break;
    }

    const bool force_visible = (kind == DiagnosticKind::DangerLocked) || !opts.closable;
    if (force_visible || !banner_dismissed_) {
        const DiagnosticBannerResult res = diagnosticBanner(ui, "gateway_banner", kind, message, opts);
        if (res.closed && kind != DiagnosticKind::DangerLocked) {
            banner_dismissed_ = true;
        }
        if (res.action_clicked) {
            if (snap.gateway_state == ap::device::GatewayState::Unconfigured) {
                active_tab_ = GuiTab::Wizard;
                wizard_step_ = 0;
            } else if (snap.gateway_state == ap::device::GatewayState::PinMismatchMitm) {
                active_tab_ = GuiTab::Settings;
            } else {
                controller_.reconnectNow();
            }
        }
        ui.spacing(4.f);
    }

    if (!snap.last_error.empty()) {
        ui.textInk(Ink::Error, snap.last_error.c_str());
    } else if (!snap.last_notice.empty()) {
        ui.textInk(Ink::Sage, snap.last_notice.c_str());
    }
}

void ApsshGuiApp::draw(ithaca::view::Ui& ui) {
    using namespace ithaca::view;

    const GuiSnapshot snap = controller_.snapshot();
    const Box full = ui.area().inset(14.f);

    PanelStyle root_style;
    root_style.background = true;
    root_style.border = false;
    root_style.padding = 0.f;
    if (!ui.beginPanel("apssh_root", full, root_style)) {
        return;
    }

    drawTopHeaderAndDiagnostic(ui, snap);

    static constexpr const char* kTabLabels[6] = {
        "Průvodce",
        "Zařízení",
        "Mapa cest",
        "Terminál",
        "Příchozí služba",
        "Nastavení",
    };
    int tab_idx = static_cast<int>(active_tab_);
    if (ui.tabBar("main_tabs", kTabLabels, 6, tab_idx).changed) {
        active_tab_ = static_cast<GuiTab>(std::clamp(tab_idx, 0, 5));
    }
    ui.spacing(6.f);

    const Vec pos = ui.cursorPos();
    const Vec avail = ui.available();
    const float status_h = 26.f * ui.scale();
    const Box content_box{pos.x, pos.y, std::max(200.f, avail.x), std::max(120.f, avail.y - status_h - 6.f)};

    switch (active_tab_) {
        case GuiTab::Wizard:        drawWizardTab(ui, content_box, snap); break;
        case GuiTab::Devices:       drawDevicesTab(ui, content_box, snap); break;
        case GuiTab::RouteMap:      drawRouteMapTab(ui, content_box, snap); break;
        case GuiTab::Terminal:      drawTerminalTab(ui, content_box, snap); break;
        case GuiTab::AccessService: drawAccessServiceTab(ui, content_box, snap); break;
        case GuiTab::Settings:      drawSettingsTab(ui, content_box, snap); break;
    }

    ui.setCursorPos({pos.x, content_box.bottom() + 6.f});
    StatusKind bar_kind = StatusKind::Info;
    if (snap.gateway_state == ap::device::GatewayState::PinMismatchMitm) bar_kind = StatusKind::Error;
    else if (snap.gateway_state == ap::device::GatewayState::ConnectedPrimary) bar_kind = StatusKind::Ok;
    else if (snap.gateway_state == ap::device::GatewayState::Connecting) bar_kind = StatusKind::Busy;
    else if (snap.gateway_state == ap::device::GatewayState::ConnectedSecondary ||
             snap.gateway_state == ap::device::GatewayState::OfflineRetrying) bar_kind = StatusKind::Warn;

    const std::string bar_text =
        "Realm: " + (snap.status.settings.realm.empty() ? std::string("apssh") : snap.status.settings.realm) +
        " · Zařízení v účtu: " + std::to_string(snap.devices.size()) +
        " · Příchozí SSH: " + (snap.access.allow_exec ? std::string("povoleno") : std::string("zakázáno"));
    ui.statusBar(bar_text.c_str(), bar_kind);

    ui.endPanel();
}

void ApsshGuiApp::drawWizardTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap) {
    using namespace ithaca::view;

    PanelStyle panel_style;
    panel_style.border = true;
    panel_style.radius = 8.f;
    panel_style.scroll_y = true;
    if (!ui.beginPanel("wizard_panel", box, panel_style)) return;

    static constexpr const char* kWizardSteps[4] = {
        "1. Brána a zařízení",
        "2. Režim R1 / R2",
        "3. Ověření a QR kód",
        "4. Dokončeno",
    };
    stepHeader(ui, "wizard_steps", kWizardSteps, 4, wizard_step_);
    ui.spacing(8.f);

    // Navigace kroku a vyber rezimu R1 / R2.
    static constexpr const char* kModes[2] = {
        "Založit nový účet (R1)",
        "Připojit k existujícímu účtu (R2)",
    };
    int mode_idx = static_cast<int>(wizard_mode_);
    if (ui.segmented("wizard_mode", kModes, 2, mode_idx).changed) {
        wizard_mode_ = static_cast<WizardMode>(std::clamp(mode_idx, 0, 1));
    }
    ui.sameLine(16.f);
    ui.beginDisabled(wizard_step_ <= 0);
    if (ui.smallButton("wizard_prev_step", "Předchozí krok").clicked) {
        wizard_step_ = std::max(0, wizard_step_ - 1);
    }
    ui.endDisabled();
    ui.sameLine(6.f);
    ui.beginDisabled(wizard_step_ >= 3);
    if (ui.smallButton("wizard_next_step", "Další krok").clicked) {
        wizard_step_ = std::min(3, wizard_step_ + 1);
    }
    ui.endDisabled();

    ui.separator();
    ui.spacing(6.f);

    // Dvousloupcovy obsah: vlevo formular aktivniho kroku, vpravo QR kod pro parovani / kontrolu.
    const Vec row_start = ui.cursorPos();
    const Vec avail = ui.available();
    const float qr_col_w = std::min(280.f * ui.scale(), std::max(210.f, avail.x * 0.34f));
    const float left_col_w = std::max(240.f, avail.x - qr_col_w - 16.f);
    const float sub_h = std::max(260.f, avail.y - 8.f);

    PanelStyle sub_style;
    sub_style.background = false;
    sub_style.border = false;
    sub_style.padding = 4.f;
    if (ui.beginPanel("wizard_left", {row_start.x, row_start.y, left_col_w, sub_h}, sub_style)) {
        if (wizard_step_ == 0) {
            ui.eyebrow("KROK 1 — NASTAVENÍ RELAY BRÁNY A IDENTITA ZAŘÍZENÍ");
            ui.text("Adresa relay brány:");
            InputTextOptions relay_opts;
            relay_opts.hint = "relay.example.test";
            ui.setNextWidth(left_col_w - 16.f);
            ui.inputText("wizard_relay", relay_input_, relay_opts);

            ui.spacing(4.f);
            ui.text("Název tohoto zařízení:");
            InputTextOptions name_opts;
            name_opts.hint = "Pracovní stanice";
            ui.setNextWidth(left_col_w - 16.f);
            ui.inputText("wizard_device_name", device_name_input_, name_opts);

            ui.spacing(4.f);
            ui.text("Volitelný Zero-TOFU pin klíče brány (64 hex znaků X25519):");
            InputTextOptions pin_opts;
            pin_opts.hint = "nepovinné — 64 hex znaků veřejného klíče služby";
            ui.setNextWidth(left_col_w - 16.f);
            ui.inputText("wizard_primary_pin", primary_pin_input_, pin_opts);

            ui.spacing(8.f);
            ButtonStyle primary_btn;
            primary_btn.primary = true;
            if (ui.button("wizard_save_connect", "Uložit a připojit k bráně", primary_btn).clicked) {
                if (controller_.saveGatewaySettings(relay_input_, device_name_input_, realm_input_,
                                                    primary_pin_input_)
                        .ok()) {
                    controller_.startConnect();
                    wizard_step_ = 1;
                }
            }
            if (snap.status.started) {
                ui.sameLine(10.f);
                if (ui.button("wizard_disconnect", "Odpojit").clicked) {
                    controller_.disconnect();
                }
            }
        } else if (wizard_step_ == 1) {
            ui.eyebrow(wizard_mode_ == WizardMode::RegisterR1
                           ? "KROK 2 — ZALOŽENÍ NOVÉHO ÚČTU (R1)"
                           : "KROK 2 — PŘIPOJENÍ K EXISTUJÍCÍMU ÚČTU (R2)");

            if (snap.status.registration == ap::profile::RegistrationState::Lost) {
                ui.textInk(Ink::Warn,
                           "Profil obsahuje ztracený účet (zařízení bylo odvoláno). Nejprve účet z profilu vymažte:");
                ButtonStyle warn_btn;
                warn_btn.ink = Ink::Coral;
                if (ui.button("wizard_reset_lost", "Smazat ztracený účet z profilu", warn_btn).clicked) {
                    (void)controller_.resetLostAccount();
                    wizard_mode_ = WizardMode::PairDeviceR2;
                }
                ui.spacing(6.f);
            }

            if (wizard_mode_ == WizardMode::RegisterR1) {
                ui.textWrapped(
                    "Upozornění: Pokud již účet máte, zvolte režim R2 (Připojit k existujícímu účtu). "
                    "Opakované založení účtu se stejným e-mailem nahradí původní účet a odpojí ostatní zařízení.");
            } else {
                ui.textWrapped(
                    "Režim R2 připojí toto zařízení ke stávajícímu účtu. Po ověření TOTP kódu porovnáte "
                    "64znakový párovací otisk (nebo QR kód vpravo) se schvalujícím počítačem účtu.");
            }

            ui.spacing(6.f);
            ui.text("E-mailová adresa účtu:");
            InputTextOptions email_opts;
            email_opts.hint = "uzivatel@relay.example.test";
            ui.setNextWidth(left_col_w - 16.f);
            ui.inputText("wizard_email", email_input_, email_opts);

            ui.spacing(8.f);
            ButtonStyle submit_btn;
            submit_btn.primary = true;
            const char* btn_text = (wizard_mode_ == WizardMode::RegisterR1)
                                       ? "Zahájit registraci účtu (R1)"
                                       : "Požádat o spárování zařízení (R2)";
            if (ui.button("wizard_start_auth", btn_text, submit_btn).clicked) {
                const Status st = (wizard_mode_ == WizardMode::RegisterR1)
                                      ? controller_.startRegistrationR1(email_input_)
                                      : controller_.startDeviceAddR2(email_input_);
                if (st.ok()) {
                    wizard_step_ = 2;
                }
            }
        } else if (wizard_step_ == 2) {
            ui.eyebrow("KROK 3 — OVĚŘENÍ TOTP A KONTROLA PÁROVACÍHO KÓDU");
            if (!snap.registration_code.empty()) {
                const std::string reg_line = "Kontrolní kód z e-mailu: " + snap.registration_code;
                ui.textFont(Font::Mono, reg_line.c_str(), Ink::Aqua);
            }

            ui.text("6místný kód z TOTP autentikátoru:");
            InputTextOptions totp_opts;
            totp_opts.hint = "123456";
            ui.setNextWidth(180.f * ui.scale());
            ui.inputText("wizard_totp", totp_input_, totp_opts);
            ui.sameLine(10.f);
            ButtonStyle confirm_btn;
            confirm_btn.primary = true;
            if (ui.button("wizard_confirm_totp", "Potvrdit TOTP kód", confirm_btn).clicked) {
                const Status st = (wizard_mode_ == WizardMode::RegisterR1)
                                      ? controller_.confirmRegistrationR1(totp_input_)
                                      : controller_.confirmDeviceAddR2(totp_input_);
                crypto::secureZero(totp_input_.data(), totp_input_.size());
                totp_input_.clear();
                if (st.ok() && wizard_mode_ == WizardMode::RegisterR1) {
                    wizard_step_ = 3;
                }
            }

            if (snap.status.pairing_code.has_value()) {
                ui.spacing(8.f);
                ui.text("Párovací kód (64 hex znaků — musí se shodovat na obou zařízeních):");
                const std::string formatted = ap::secure::fingerprintDisplay(*snap.status.pairing_code);
                ui.textFont(Font::Mono, formatted.c_str(), Ink::Text);
                if (ui.button("wizard_confirm_pairing", "Kód souhlasí — potvrdit párování", confirm_btn).clicked) {
                    (void)controller_.confirmPairingR2();
                }
                ui.sameLine(8.f);
                ButtonStyle cancel_btn;
                cancel_btn.ink = Ink::Coral;
                if (ui.button("wizard_discard_pairing", "Kód nesouhlasí — zrušit", cancel_btn).clicked) {
                    (void)controller_.discardDeviceAddR2();
                }
            }
        } else {
            ui.eyebrow("KROK 4 — ZAŘÍZENÍ JE PŘIPRAVENO");
            if (snap.status.registration == ap::profile::RegistrationState::Registered) {
                const std::string ok_msg = "Aktivní účet: " + snap.status.user_id;
                ui.textInk(Ink::Sage, ok_msg.c_str());
                if (snap.status.safety_code.has_value()) {
                    ui.text("Bezpečnostní otisk uživatelského klíče:");
                    const std::string safety = ap::secure::fingerprintDisplay(*snap.status.safety_code);
                    ui.textFont(Font::Mono, safety.c_str(), Ink::Text);
                }
            } else {
                ui.text("Dokončete předchozí kroky průvodce pro aktivaci účtu.");
            }
            ui.spacing(8.f);
            ButtonStyle go_btn;
            go_btn.primary = true;
            if (ui.button("wizard_go_devices", "Přejít na přehled zařízení", go_btn).clicked) {
                active_tab_ = GuiTab::Devices;
            }
        }

        // Schvalovani cekajicich zadosti jinych zarizeni o pridani do uctu.
        if (!snap.pending_requests.empty()) {
            ui.spacing(10.f);
            ui.separatorText("Čekající žádosti o schválení nového zařízení");
            for (size_t i = 0; i < snap.pending_requests.size(); ++i) {
                const ap::device::PendingRequest& req = snap.pending_requests[i];
                ui.pushId(static_cast<int>(i));
                const std::string title = "Zařízení „" + req.device_name + "“ (" + req.client_address + ")";
                ui.textInk(Ink::Aqua, title.c_str());
                const std::string code_disp = ap::secure::fingerprintDisplay(req.pairing_code);
                ui.textFont(Font::Mono, code_disp.c_str(), Ink::Text);
                ButtonStyle ok_style;
                ok_style.primary = true;
                if (ui.button("approve_req", "Schválit zařízení", ok_style).clicked) {
                    (void)controller_.approvePendingDevice(req.pairing_id);
                }
                ui.sameLine(8.f);
                ButtonStyle reject_style;
                reject_style.ink = Ink::Coral;
                if (ui.button("reject_req", "Odmítnout žádost", reject_style).clicked) {
                    (void)controller_.rejectPendingDevice(req.pairing_id);
                }
                ui.popId();
            }
        }
        ui.endPanel();
    }

    // Pravy sloupec: QR kod pro parovani a overeni otisku pres ithaca::view::qrCodeWidget.
    PanelStyle qr_panel_style;
    qr_panel_style.border = true;
    qr_panel_style.radius = 6.f;
    if (ui.beginPanel("wizard_qr_panel", {row_start.x + left_col_w + 16.f, row_start.y, qr_col_w, sub_h},
                      qr_panel_style)) {
        ui.eyebrow("QR KÓD PÁROVÁNÍ A OTISKU");
        const float qr_side = std::clamp(qr_col_w - 32.f, 96.f, 184.f * ui.scale());
        (void)qrCodeWidget(ui, "wizard_qr", snap.qr_payload, qr_side);
        ui.spacing(6.f);
        ui.textFit(snap.qr_payload.c_str(), qr_col_w - 24.f, TextStyle{Ink::Label, Font::Mono});
        ui.spacing(4.f);
        if (ui.smallButton("wizard_copy_qr", "Kopírovat citlivý URI").clicked) {
            services_.setSensitiveClipboardText(snap.qr_payload, 30000);
        }
        ui.endPanel();
    }

    ui.endPanel();
}

void ApsshGuiApp::drawDevicesTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap) {
    using namespace ithaca::view;

    PanelStyle panel_style;
    panel_style.border = true;
    panel_style.radius = 8.f;
    panel_style.scroll_y = true;
    if (!ui.beginPanel("devices_panel", box, panel_style)) return;

    ui.eyebrow("ZAŘÍZENÍ ÚČTU — STAV, ROLE A OKAMŽITÉ ODVOLÁNÍ");
    if (snap.devices.empty()) {
        ui.hint("V profilu zatím nejsou žádná spárovaná zařízení účtu. Spusťte registraci nebo párování v záložce Průvodce.");
        if (ui.button("devices_open_wizard", "Otevřít průvodce R1 / R2").clicked) {
            active_tab_ = GuiTab::Wizard;
        }
        ui.endPanel();
        return;
    }

    TableOptions tbl_opts;
    tbl_opts.row_background = true;
    tbl_opts.borders_inner_h = true;
    if (ui.beginTable("devices_table", 6, tbl_opts)) {
        ui.tableColumn("Název zařízení", TableColumn{0.f, 1.4f});
        ui.tableColumn("Třída / Role", TableColumn{0.f, 1.1f});
        ui.tableColumn("Stav", TableColumn{0.f, 0.8f});
        ui.tableColumn("Trasa", TableColumn{0.f, 0.9f});
        ui.tableColumn("ID zařízení", TableColumn{0.f, 1.1f});
        ui.tableColumn("Akce", TableColumn{0.f, 1.5f});
        ui.tableHeader();

        for (size_t i = 0; i < snap.devices.size(); ++i) {
            const ap::device::DeviceRecord& rec = snap.devices[i];
            ui.tableNextRow();
            ui.pushId(static_cast<int>(i));

            if (ui.tableNextColumn()) {
                std::string label = rec.name;
                if (rec.this_device) label += " (toto zařízení)";
                if (ui.selectable("select_dev", label.c_str(), selected_device_index_ == static_cast<int>(i)).clicked) {
                    selected_device_index_ = static_cast<int>(i);
                    rename_input_ = rec.name;
                }
            }
            if (ui.tableNextColumn()) {
                const std::string cls_role =
                    std::string(ap::identity::deviceClassName(rec.device_class)) + " / " +
                    std::string(ap::control::deviceRoleName(rec.info.role));
                ui.tableCellText(cls_role.c_str());
            }
            if (ui.tableNextColumn()) {
                const Paint st_paint = rec.online ? Paint(Ink::Sage) : Paint(Ink::Hint);
                ui.textInk(st_paint, rec.online ? "Online" : "Offline");
            }
            if (ui.tableNextColumn()) {
                std::string path_label = "Přes relay";
                for (const RoutePeerSnapshot& rt : snap.routes) {
                    if (rt.device_id == rec.device_id && rt.path == "direct") {
                        path_label = "Přímé P2P";
                        break;
                    }
                }
                ui.tableCellText(path_label.c_str());
            }
            if (ui.tableNextColumn()) {
                const std::string short_hex = ap::codec::toHexLower(rec.device_id).substr(0, 12) + "…";
                ui.textFont(Font::Mono, short_hex.c_str(), Ink::Label);
            }
            if (ui.tableNextColumn()) {
                if (!rec.this_device) {
                    if (ui.smallButton("open_term", "Terminál").clicked) {
                        int target_idx = 0;
                        int current_non_self = 0;
                        for (const ap::device::DeviceRecord& cand : snap.devices) {
                            if (cand.this_device) continue;
                            if (cand.device_id == rec.device_id) {
                                target_idx = current_non_self;
                                break;
                            }
                            ++current_non_self;
                        }
                        selected_target_index_ = target_idx;
                        active_tab_ = GuiTab::Terminal;
                    }
                    ui.sameLine(6.f);
                    ButtonStyle revoke_style;
                    revoke_style.ink = Ink::Coral;
                    if (ui.button("revoke_device", "Odvolat", revoke_style).clicked) {
                        (void)controller_.revokeAccountDevice(rec.device_id);
                    }
                } else {
                    ui.hint("Aktivní stanice");
                }
            }
            ui.popId();
        }
        ui.endTable();
    }

    ui.spacing(10.f);
    ui.separatorText("Přejmenování vybraného zařízení");
    const int sel = std::clamp(selected_device_index_, 0, static_cast<int>(snap.devices.size()) - 1);
    InputTextOptions ren_opts;
    ren_opts.hint = "Nový název zařízení";
    ui.setNextWidth(260.f * ui.scale());
    ui.inputText("device_rename_input", rename_input_, ren_opts);
    ui.sameLine(8.f);
    if (ui.button("device_rename_apply", "Přejmenovat zařízení").clicked) {
        (void)controller_.renameDevice(snap.devices[static_cast<size_t>(sel)].device_id, rename_input_);
    }

    ui.endPanel();
}

void ApsshGuiApp::drawRouteMapTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap) {
    using namespace ithaca::view;

    PanelStyle panel_style;
    panel_style.border = true;
    panel_style.radius = 8.f;
    if (!ui.beginPanel("route_map_panel", box, panel_style)) return;

    ui.eyebrow("VIZUÁLNÍ MAPA CEST — LOKÁLNÍ UZEL, RELAY BRÁNA A PŘÍMÉ P2P SPOJENÍ");
    ui.sameLine(20.f);
    if (ui.smallButton("route_refresh", "Přeměřit cesty").clicked) {
        controller_.triggerRouteRefresh();
    }
    ui.spacing(6.f);

    const Vec start = ui.cursorPos();
    const Vec avail = ui.available();
    const Box canvas_box{start.x, start.y, std::max(240.f, avail.x), std::max(180.f, avail.y - 4.f)};

    Canvas& canvas = ui.canvas("route_canvas", canvas_box);
    const float scale = std::max(0.5f, ui.scale());

    // Pozadi platna a jemna orientacni mrizka.
    canvas.setLayer(CanvasLayer::Back);
    canvas.rect(canvas_box, Paint(Ink::Trough), 8.f * scale);
    canvas.frame(canvas_box, Paint(Ink::Line), 8.f * scale, 1.f);

    const Vec center{canvas_box.cx(), canvas_box.cy()};
    canvas.circle(center, std::min(canvas_box.w, canvas_box.h) * 0.34f, Paint(Ink::LineSoft, 0.35f), 1.f);
    canvas.circle(center, std::min(canvas_box.w, canvas_box.h) * 0.20f, Paint(Ink::LineSoft, 0.25f), 1.f);

    const Vec local_pos{canvas_box.x + canvas_box.w * 0.16f, canvas_box.y + canvas_box.h * 0.56f};
    const Vec relay_pos{canvas_box.x + canvas_box.w * 0.50f, canvas_box.y + canvas_box.h * 0.20f};

    // Vyfiltrovat vzdalena zarizeni pro pravou stranu mapy.
    std::vector<RoutePeerSnapshot> remote_peers;
    for (const RoutePeerSnapshot& rt : snap.routes) {
        if (!rt.this_device) remote_peers.push_back(rt);
    }

    // Linka z lokalniho uzlu do Relay brany.
    const Paint relay_link_paint =
        (snap.gateway_state == ap::device::GatewayState::ConnectedPrimary)
            ? Paint(Ink::Cerulean, 0.85f)
            : (snap.gateway_state == ap::device::GatewayState::PinMismatchMitm ? Paint(Ink::Error, 0.9f)
                                                                               : Paint(Ink::Line, 0.65f));
    canvas.bezier(local_pos, {local_pos.x + (relay_pos.x - local_pos.x) * 0.4f, relay_pos.y}, relay_pos,
                  relay_link_paint, 2.f * scale);

    // Spojnice ke vzdalenym uzlum (prime P2P vs. trasa pres relay + RTT v ms).
    for (size_t i = 0; i < remote_peers.size(); ++i) {
        const RoutePeerSnapshot& peer = remote_peers[i];
        const float frac = (remote_peers.size() == 1)
                               ? 0.56f
                               : (0.28f + 0.52f * static_cast<float>(i) / static_cast<float>(remote_peers.size() - 1));
        const Vec peer_pos{canvas_box.x + canvas_box.w * 0.84f, canvas_box.y + canvas_box.h * frac};
        const bool is_direct = (peer.path == "direct");

        if (is_direct) {
            const Vec ctrl{(local_pos.x + peer_pos.x) * 0.5f,
                           std::min(canvas_box.bottom() - 38.f * scale, (local_pos.y + peer_pos.y) * 0.5f + 36.f * scale)};
            canvas.bezier(local_pos, ctrl, peer_pos, Paint(Ink::Sage, 0.95f), 2.8f * scale);
        } else {
            const Vec ctrl{(relay_pos.x + peer_pos.x) * 0.55f, relay_pos.y};
            canvas.bezier(relay_pos, ctrl, peer_pos, Paint(Ink::Cerulean, 0.80f), 1.9f * scale);
            // Mezilehle skoky (routery) na ceste k relay.
            const size_t hop_count = std::min<size_t>(peer.relay_hops.size(), 6);
            for (size_t h = 0; h < hop_count; ++h) {
                const float t = static_cast<float>(h + 1) / static_cast<float>(hop_count + 1);
                const Vec hop_pt{local_pos.x + (relay_pos.x - local_pos.x) * t,
                                 local_pos.y + (relay_pos.y - local_pos.y) * t};
                canvas.disc(hop_pt, 3.2f * scale, Paint(Ink::Apricot, 0.85f));
            }
        }
    }

    canvas.setLayer(CanvasLayer::Front);

    // Vykresleni uzlu Lokalni pocitac.
    const float node_r = 16.f * scale;
    canvas.glow({local_pos.x - node_r, local_pos.y - node_r, node_r * 2.f, node_r * 2.f}, Paint(Ink::Aqua, 0.5f),
                node_r);
    canvas.disc(local_pos, node_r, Paint(Ink::Aqua));
    canvas.circle(local_pos, node_r + 3.f * scale, Paint(Ink::Panel), 1.5f * scale);
    const std::string local_title =
        snap.status.settings.name.empty() ? "Lokální uzel" : snap.status.settings.name;
    canvas.text({local_pos.x, local_pos.y + node_r + 6.f * scale}, local_title.c_str(), Paint(Ink::Text),
                FontSpec(Font::Label, 1.f, FontWeight::Bold), Align::Center);
    canvas.text({local_pos.x, local_pos.y + node_r + 22.f * scale}, "Lokální uzel", Paint(Ink::Label), Font::Small,
                Align::Center);

    // Vykresleni uzlu Relay brana.
    const Paint relay_node_paint =
        (snap.gateway_state == ap::device::GatewayState::PinMismatchMitm)
            ? Paint(Ink::Error)
            : (snap.gateway_state == ap::device::GatewayState::ConnectedSecondary ? Paint(Ink::Warn)
                                                                                  : Paint(Ink::Cerulean));
    canvas.disc(relay_pos, 14.f * scale, relay_node_paint);
    canvas.circle(relay_pos, 17.f * scale, Paint(Ink::Line), 1.3f * scale);
    const std::string relay_label =
        "Relay: " + (snap.status.settings.relay.empty() ? std::string("relay.example.test") : snap.status.settings.relay);
    canvas.text({relay_pos.x, relay_pos.y - 30.f * scale}, relay_label.c_str(), Paint(Ink::Text),
                FontSpec(Font::Label, 1.f, FontWeight::Bold), Align::Center);

    // Vykresleni vzdalenych uzlu a popisku RTT ms.
    if (remote_peers.empty()) {
        canvas.text({canvas_box.x + canvas_box.w * 0.76f, canvas_box.cy() - 8.f * scale},
                    "Žádná další spárovaná zařízení", Paint(Ink::Hint), Font::Body, Align::Center);
    } else {
        for (size_t i = 0; i < remote_peers.size(); ++i) {
            const RoutePeerSnapshot& peer = remote_peers[i];
            const float frac =
                (remote_peers.size() == 1)
                    ? 0.56f
                    : (0.28f + 0.52f * static_cast<float>(i) / static_cast<float>(remote_peers.size() - 1));
            const Vec peer_pos{canvas_box.x + canvas_box.w * 0.84f, canvas_box.y + canvas_box.h * frac};
            const bool is_direct = (peer.path == "direct");
            const Paint peer_paint = peer.online ? (is_direct ? Paint(Ink::Sage) : Paint(Ink::Cerulean))
                                                 : Paint(Ink::Hint);

            canvas.disc(peer_pos, 14.f * scale, peer_paint);
            canvas.circle(peer_pos, 17.f * scale, Paint(Ink::Line), 1.2f * scale);
            canvas.text({peer_pos.x, peer_pos.y + 20.f * scale}, peer.name.c_str(), Paint(Ink::Text),
                        FontSpec(Font::Label, 1.f, FontWeight::Bold), Align::Center);

            const std::string badge =
                (is_direct ? std::string("Přímé P2P") : std::string("Přes relay")) + " · " +
                std::to_string(peer.rtt_ms) + " ms" +
                (peer.endpoint.empty() ? std::string() : (" (" + peer.endpoint + ")"));
            const Vec badge_pos = is_direct
                                      ? Vec{(local_pos.x + peer_pos.x) * 0.5f,
                                            (local_pos.y + peer_pos.y) * 0.5f + 16.f * scale}
                                      : Vec{(relay_pos.x + peer_pos.x) * 0.55f,
                                            (relay_pos.y + peer_pos.y) * 0.5f - 10.f * scale};
            const float bw = canvas.textWidth(badge.c_str(), Font::Small) + 14.f * scale;
            const float bh = canvas.lineHeight(Font::Small) + 6.f * scale;
            const Box pill{badge_pos.x - bw * 0.5f, badge_pos.y - bh * 0.5f, bw, bh};
            canvas.rect(pill, Paint(Ink::Panel, 0.92f), 4.f * scale);
            canvas.frame(pill, is_direct ? Paint(Ink::Sage, 0.8f) : Paint(Ink::Cerulean, 0.7f), 4.f * scale);
            canvas.text({badge_pos.x, pill.y + 3.f * scale}, badge.c_str(),
                        is_direct ? Paint(Ink::Sage) : Paint(Ink::Text), Font::Small, Align::Center);
        }
    }

    // Legenda v levem dolnim rohu platna.
    const float leg_x = canvas_box.x + 14.f * scale;
    const float leg_y = canvas_box.bottom() - 26.f * scale;
    canvas.disc({leg_x + 5.f * scale, leg_y + 6.f * scale}, 4.5f * scale, Paint(Ink::Aqua));
    canvas.text({leg_x + 14.f * scale, leg_y}, "Lokální uzel", Paint(Ink::Label), Font::Small);
    canvas.disc({leg_x + 110.f * scale, leg_y + 6.f * scale}, 4.5f * scale, Paint(Ink::Sage));
    canvas.text({leg_x + 119.f * scale, leg_y}, "Přímé P2P (RTT ms)", Paint(Ink::Label), Font::Small);
    canvas.disc({leg_x + 255.f * scale, leg_y + 6.f * scale}, 4.5f * scale, Paint(Ink::Cerulean));
    canvas.text({leg_x + 264.f * scale, leg_y}, "Trasa přes relay (RTT ms)", Paint(Ink::Label), Font::Small);

    ui.setCursorPos(start);
    ui.spacing(canvas_box.h);
    ui.endPanel();
}

void ApsshGuiApp::drawTerminalTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap) {
    using namespace ithaca::view;

    PanelStyle panel_style;
    panel_style.border = true;
    panel_style.radius = 8.f;
    if (!ui.beginPanel("terminal_panel", box, panel_style)) return;

    ui.eyebrow("VZDÁLENÝ PŘÍKAZ (SSH EXEC UVNITŘ E2EE RELACE)");

    std::vector<std::string> target_names;
    std::vector<ap::secure::DeviceId> target_ids;
    for (const ap::device::DeviceRecord& rec : snap.devices) {
        if (!rec.this_device) {
            target_names.push_back(rec.name + (rec.online ? " [online]" : " [offline]"));
            target_ids.push_back(rec.device_id);
        }
    }
    std::vector<const char*> target_ptrs;
    for (const std::string& nm : target_names) target_ptrs.push_back(nm.c_str());

    if (target_ptrs.empty()) {
        ui.hint("Žádné vzdálené zařízení není v účtu k dispozici (přidejte druhé zařízení v průvodci).");
    } else {
        selected_target_index_ = std::clamp(selected_target_index_, 0, static_cast<int>(target_ptrs.size()) - 1);
        ui.setNextWidth(260.f * ui.scale());
        ui.combo("exec_target", "Cílové zařízení", selected_target_index_, target_ptrs.data(),
                 static_cast<int>(target_ptrs.size()));
    }

    ui.spacing(4.f);
    ui.text("Příkaz:");
    InputTextOptions cmd_opts;
    cmd_opts.hint = "např. uname -a && uptime";
    cmd_opts.commit_on_enter = true;
    ui.setNextWidth(std::max(220.f, ui.available().x - 16.f));
    const bool enter_pressed = ui.inputText("exec_command", exec_command_input_, cmd_opts).edited;

    ui.spacing(4.f);
    ui.text("Přístupové heslo cíle (drží se v SecretBytes a po odeslání se okamžitě nuluje):");
    InputTextOptions pw_opts;
    pw_opts.hint = "Zadejte pouze při prvním spojení s cílem…";
    pw_opts.password = true;
    ui.setNextWidth(280.f * ui.scale());
    ui.inputText("input_password", exec_password_input_, pw_opts);

    ui.sameLine(10.f);
    ButtonStyle run_style;
    run_style.primary = true;
    ui.beginDisabled(snap.terminal.running);
    const bool run_clicked = ui.button("exec_run", "Spustit příkaz", run_style).clicked;
    ui.endDisabled();

    if ((run_clicked || enter_pressed) && !snap.terminal.running) {
        submitExecFromUi();
    }

    ui.sameLine(8.f);
    if (ui.button("exec_end_access", "Zrušit povolení na cíli").clicked && !target_ids.empty()) {
        const int idx = std::clamp(selected_target_index_, 0, static_cast<int>(target_ids.size()) - 1);
        controller_.startEndRemoteAccess(target_ids[static_cast<size_t>(idx)]);
    }
    ui.sameLine(8.f);
    if (ui.smallButton("exec_clear", "Vymazat výstup").clicked) {
        controller_.clearTerminalOutput();
    }

    if (snap.terminal.exit_status.has_value() || !snap.terminal.host_key_fingerprint.empty()) {
        const std::string meta =
            "Poslední kód: " +
            (snap.terminal.exit_status.has_value() ? std::to_string(*snap.terminal.exit_status) : std::string("-")) +
            (snap.terminal.host_key_fingerprint.empty() ? std::string()
                                                        : (" · SSH klíč cíle: " + snap.terminal.host_key_fingerprint));
        ui.textFont(Font::Mono, meta.c_str(), Ink::Label);
    }
    if (!snap.terminal.error_message.empty()) {
        ui.textFont(Font::Mono, snap.terminal.error_message.c_str(), Ink::Error);
    }

    ui.spacing(4.f);
    const Vec log_pos = ui.cursorPos();
    const Vec log_avail = ui.available();
    const Box log_box{log_pos.x, log_pos.y, std::max(160.f, log_avail.x), std::max(100.f, log_avail.y - 4.f)};

    PanelStyle out_panel_style;
    out_panel_style.border = true;
    out_panel_style.radius = 6.f;
    out_panel_style.padding = 4.f;
    if (ui.beginPanel("terminal_output_panel", log_box, out_panel_style)) {
        std::vector<LogLine> rendered_lines;
        rendered_lines.reserve(snap.terminal.lines.size());
        for (const TerminalOutputLine& line : snap.terminal.lines) {
            Ink ink = Ink::Text;
            if (line.stream == TerminalOutputLine::Stream::Stderr) ink = Ink::Coral;
            else if (line.stream == TerminalOutputLine::Stream::Info) ink = Ink::Aqua;
            rendered_lines.push_back(LogLine{ink, line.text.c_str()});
        }
        const Vec inner_pos = ui.cursorPos();
        const Vec inner_avail = ui.available();
        ui.logView("terminal_output", rendered_lines.data(), static_cast<int>(rendered_lines.size()),
                   {inner_pos.x, inner_pos.y, std::max(80.f, inner_avail.x), std::max(60.f, inner_avail.y)});
        ui.endPanel();
    }

    ui.endPanel();
}

void ApsshGuiApp::drawAccessServiceTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap) {
    using namespace ithaca::view;

    PanelStyle panel_style;
    panel_style.border = true;
    panel_style.radius = 8.f;
    panel_style.scroll_y = true;
    if (!ui.beginPanel("access_service_panel", box, panel_style)) return;

    ui.eyebrow("SPRÁVA PŘÍCHOZÍ SLUŽBY VZDÁLENÉHO PŘÍSTUPU (ACCESSSERVICE)");
    if (!snap.access.available) {
        ui.textInk(Ink::Warn, "Služba vzdáleného přístupu SSH není v tomto sestavení dostupná.");
        ui.endPanel();
        return;
    }

    const std::string acc_info =
        "Systémový účet procesu: " + snap.access.account + " · Ověřovač: " + snap.access.verifier +
        " · Aktivní SSH relace: " + std::to_string(snap.access.connections);
    ui.text(acc_info.c_str());

    const std::string fp_info = "Otisk klíče hostitele SSH: " + snap.access.host_key_fingerprint;
    ui.textFont(Font::Mono, fp_info.c_str(), Ink::Label);

    ui.spacing(8.f);
    ui.separatorText("Přístupové heslo a povolení příkazů (allow_exec)");
    ui.text(snap.access.password_set
                ? "Stav přístupového hesla: nastaveno v paměti (nikdy se neukládá na disk)."
                : "Stav přístupového hesla: dosud nenastaveno — pro zapnutí allow_exec nejprve zvolte heslo (min. 6 znaků).");

    InputTextOptions local_pw_opts;
    local_pw_opts.hint = "Nové přístupové heslo této stanice (alespoň 6 znaků)…";
    local_pw_opts.password = true;
    ui.setNextWidth(300.f * ui.scale());
    ui.inputText("local_access_password", local_access_password_input_, local_pw_opts);
    ui.sameLine(8.f);
    if (ui.button("save_local_access_password", "Nastavit přístupové heslo").clicked) {
        crypto::SecretBytes secret(crypto::ByteView(
            reinterpret_cast<const uint8_t*>(local_access_password_input_.data()),
            local_access_password_input_.size()));
        crypto::secureZero(local_access_password_input_.data(), local_access_password_input_.size());
        local_access_password_input_.clear();
        (void)controller_.setLocalAccessPassword(std::move(secret));
    }

    ui.spacing(6.f);
    bool allow_exec_flag = snap.access.allow_exec;
    if (ui.toggle("allow_exec_toggle", "Povolit vzdálené příkazy z mých zařízení (allow_exec)", allow_exec_flag)
            .changed) {
        (void)controller_.setAllowExec(allow_exec_flag);
    }

    ui.spacing(10.f);
    ui.separatorText("Aktivní povolení zařízení (grants v paměti)");
    if (snap.access.grants.empty()) {
        ui.hint("Žádné zařízení momentálně nemá aktivní povolení — při příštím spojení bude vyžadováno heslo.");
    } else {
        TableOptions grant_tbl_opts;
        grant_tbl_opts.row_background = true;
        grant_tbl_opts.borders_inner_h = true;
        if (ui.beginTable("grants_table", 3, grant_tbl_opts)) {
            ui.tableColumn("Zařízení", TableColumn{0.f, 1.3f});
            ui.tableColumn("ID zařízení (hex)", TableColumn{0.f, 1.8f});
            ui.tableColumn("Akce", TableColumn{0.f, 0.9f});
            ui.tableHeader();

            for (size_t i = 0; i < snap.access.grants.size(); ++i) {
                const AccessGrantEntry& grant = snap.access.grants[i];
                ui.tableNextRow();
                ui.pushId(static_cast<int>(i));
                if (ui.tableNextColumn()) {
                    ui.tableCellText(grant.device_name.c_str());
                }
                if (ui.tableNextColumn()) {
                    const std::string short_id = grant.device_id_hex.substr(0, 24) + "…";
                    ui.textFont(Font::Mono, short_id.c_str(), Ink::Label);
                }
                if (ui.tableNextColumn()) {
                    ButtonStyle rev_style;
                    rev_style.ink = Ink::Coral;
                    if (ui.button("revoke_grant", "Odvolat", rev_style).clicked) {
                        (void)controller_.revokeAccessGrant(grant.device_id);
                    }
                }
                ui.popId();
            }
            ui.endTable();
        }
        ui.spacing(6.f);
        ButtonStyle rev_all_style;
        rev_all_style.ink = Ink::Coral;
        if (ui.button("revoke_all_grants", "Odvolat všechna povolení", rev_all_style).clicked) {
            (void)controller_.revokeAllAccessGrants();
        }
    }

    ui.endPanel();
}

void ApsshGuiApp::drawSettingsTab(ithaca::view::Ui& ui, ithaca::view::Box box, const GuiSnapshot& snap) {
    using namespace ithaca::view;

    PanelStyle panel_style;
    panel_style.border = true;
    panel_style.radius = 8.f;
    panel_style.scroll_y = true;
    if (!ui.beginPanel("settings_panel", box, panel_style)) return;

    ui.eyebrow("VZHLED A SOUKROMÍ OKNA");

    std::array<const char*, kCalmThemes.size()> theme_names{};
    for (size_t i = 0; i < kCalmThemes.size(); ++i) {
        theme_names[i] = calmThemeDisplayName(kCalmThemes[i]);
    }
    int theme_idx = std::max(0, findCalmThemeIndex(selected_theme_));
    ui.setNextWidth(320.f * ui.scale());
    if (ui.combo("settings_theme_combo", "Barevný motiv", theme_idx, theme_names.data(),
                 static_cast<int>(theme_names.size()))
            .changed) {
        selectTheme(kCalmThemes[static_cast<size_t>(std::clamp(theme_idx, 0, static_cast<int>(kCalmThemes.size()) - 1))]);
    }

    ui.spacing(6.f);
    bool protect_flag = screen_capture_protected_;
    if (ui.toggle("settings_screen_capture",
                  "Chránit okno proti snímání obrazovky a záznamu (NSWindowSharingNone / WDA_EXCLUDEFROMCAPTURE)",
                  protect_flag)
            .changed) {
        setScreenCaptureProtected(protect_flag);
    }
    ui.hint(os_screen_capture_active_
                ? "Operační systém aktivně blokuje snímání obsahu tohoto okna."
                : "Předvolba je uložena (v bezokenním režimu nebo na X11/Wayland bez podpory OS se neaktivuje).");

    ui.spacing(10.f);
    ui.separatorText("Brána, přímá cesta P2P a HTTP proxy");

    ui.text("Adresa relay brány:");
    ui.setNextWidth(340.f * ui.scale());
    ui.inputText("settings_relay", relay_input_, InputTextOptions{.hint = "relay.example.test"});

    ui.spacing(4.f);
    static constexpr const char* kDirectModes[2] = {"Automaticky (preferovat přímé P2P UDP)", "Vypnuto (vždy přes relay)"};
    ui.setNextWidth(340.f * ui.scale());
    ui.combo("settings_direct_mode", "Přímé spojení P2P", direct_mode_index_, kDirectModes, 2);

    ui.spacing(4.f);
    ui.text("HTTP CONNECT proxy (auto / none / http://host:port):");
    ui.setNextWidth(340.f * ui.scale());
    ui.inputText("settings_proxy", proxy_input_, InputTextOptions{.hint = "auto"});

    ui.spacing(4.f);
    static constexpr const char* kLanguages[2] = {"Čeština (cs)", "Angličtina (en)"};
    ui.setNextWidth(240.f * ui.scale());
    ui.combo("settings_language", "Jazyk profilu", language_index_, kLanguages, 2);

    ui.spacing(8.f);
    ButtonStyle save_btn;
    save_btn.primary = true;
    if (ui.button("settings_save_all", "Uložit nastavení", save_btn).clicked) {
        (void)controller_.saveGatewaySettings(relay_input_, device_name_input_, realm_input_, primary_pin_input_);
        (void)controller_.saveTransportSettings(
            proxy_input_.empty() ? "auto" : proxy_input_,
            direct_mode_index_ == 1 ? "off" : "auto",
            language_index_ == 1 ? "en" : "cs");
    }

    ui.spacing(8.f);
    const std::string prof_dir = "Složka profilu: " + snap.status.directory;
    ui.textFont(Font::Mono, prof_dir.c_str(), Ink::Hint);

    ui.endPanel();
}

}  // namespace ithaca::apssh::gui_app
