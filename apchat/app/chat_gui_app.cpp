// @component apchat-app
// @purpose   Implementace sjednoceneho desktopoveho C++20 GUI programu apchat (6stavovy diagnosticBanner vcetne MITM DangerLocked, First-Run R1/R2 QR pruvodce, E2EE chat, kontakty se 64-hex safety code, scratchpads, reminders, .apbackup a spusteni apchat-totp-helper).
// @depends   core, util, io, crypto, process, view, gui, ap_codec, ap_control, ap_device, ap_secure, apchat_modules, apchat_protocol_v2, apchat_store_v2, apchat_service_v2
// @thread    gui
#include "chat_gui_app.h"

#include <apchat/v2/frames.h>
#include <apchat/v2/invite.h>
#include <apchat/v2/migration.h>
#include <apchat/v2/store.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/control/messages.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/tls.h>
#include <ithaca/io/native_vfs.h>
#include <ithaca/io/private_file.h>
#include <ithaca/process/process.h>
#include <ithaca/util/config_dir.h>
#include <ithaca/util/utf8_path.h>
#include <ithaca/view/qr_code.h>
#include <ithaca/view/widgets_ext.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>

namespace apchat::app {

namespace {

using Json = nlohmann::json;

constexpr int kExitFailed  = 1;
constexpr int kExitProfile = 4;

uint64_t currentUnixMs() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto ms  = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    return ms > 0 ? static_cast<uint64_t>(ms) : 0ull;
}

void wipeString(std::string& s) noexcept {
    if (!s.empty()) {
        ithaca::crypto::secureZero(s.data(), s.size());
        s.clear();
    }
}

std::string hexOf(std::span<const uint8_t> bytes) {
    return ithaca::ap::codec::toHexLower(bytes);
}

int findThemeIdx(ithaca::gui::ThemeId id) noexcept {
    for (int i = 0; i < 8; ++i) {
        if (kApchatCalmThemes[i].id == id) return i;
    }
    return 0;
}

std::string defaultApchatProfileDir() {
    const char* env_dir = std::getenv(ithaca::util::kConfigDirEnv);  // NOLINT(concurrency-mt-unsafe)
    std::string base    = (env_dir != nullptr && env_dir[0] != '\0')
                              ? std::string(env_dir)
                              : ithaca::util::defaultConfigDirCandidates(ithaca::util::ConfigDirScope::Local).primary;
    if (base.empty()) return "apchat-profile";
    return ithaca::util::u8str(ithaca::util::u8path(base) / "apchat");
}

ithaca::Result<ithaca::crypto::SecretBytes> loadOrCreateLocalMasterKey(const std::string& profile_dir) {
    const auto dir_path = ithaca::util::u8path(profile_dir);
    std::error_code ec;
    std::filesystem::create_directories(dir_path, ec);

    const auto key_path   = dir_path / "apchat_v2.master_key";
    const std::string u8p = ithaca::util::u8str(key_path);
    if (std::filesystem::is_regular_file(key_path, ec)) {
        auto raw = ithaca::io::readAll(ithaca::io::nativeVfs(), u8p, 256);
        if (!raw.ok()) return raw.error();
        auto& bytes = raw.value();
        if (bytes.size() != 32) {
            if (!bytes.empty()) ithaca::crypto::secureZero(bytes.data(), bytes.size());
            return ithaca::makeError(ithaca::ErrorCode::Format, "apchat_v2.master_key has invalid length");
        }
        ithaca::crypto::SecretBytes out(bytes);
        ithaca::crypto::secureZero(bytes.data(), bytes.size());
        return out;
    }

    std::array<uint8_t, 32> fresh{};
    if (const ithaca::Status st = ithaca::crypto::randomBytes(fresh); !st.ok()) {
        return st;
    }
    ithaca::crypto::SecretBytes out(fresh);
    ithaca::crypto::secureZero(fresh.data(), fresh.size());
    if (const ithaca::Status st = ithaca::io::writePrivateFile(u8p, out.view()); !st.ok()) {
        return st;
    }
    return out;
}

std::string extractMessagePreviewText(const apchat::v2::MessageFrameV2& frame) {
    auto dec = ithaca::ap::codec::decodeCbor(frame.payload_cbor);
    if (dec.ok() && dec.value().isMap()) {
        if (const auto* t = dec.value().find("text"); t != nullptr && t->isText()) {
            return std::string(t->asText());
        }
        if (const auto* c = dec.value().find("caption"); c != nullptr && c->isText() && !c->asText().empty()) {
            return "[Příloha] " + std::string(c->asText());
        }
        if (const auto* f = dec.value().find("filename"); f != nullptr && f->isText()) {
            return "[Soubor] " + std::string(f->asText());
        }
    }
    return "[" + frame.kind + "]";
}

}  // namespace

ithaca::Result<PreparedChatGuiRuntime> prepareChatGuiRuntime(const ChatGuiConfig& config) {
    PreparedChatGuiRuntime out;
    out.profile_dir = config.profile_dir.empty() ? defaultApchatProfileDir() : config.profile_dir;
    out.store_dir   = config.store_dir.empty()
                          ? ithaca::util::u8str(ithaca::util::u8path(out.profile_dir) / "v2.store")
                          : config.store_dir;

    std::error_code ec;
    std::filesystem::create_directories(ithaca::util::u8path(out.profile_dir), ec);
    std::filesystem::create_directories(ithaca::util::u8path(out.store_dir), ec);

    auto mk = loadOrCreateLocalMasterKey(out.profile_dir);
    if (!mk.ok()) return mk.error();

    auto dk = apchat::v2::loadOrCreateProfileSoftwareDeviceKeys(out.profile_dir);
    if (!dk.ok()) return dk.error();

    apchat::v2::ChatServiceV2Config svc_cfg;
    svc_cfg.store_dir          = out.store_dir;
    svc_cfg.master_key         = std::move(mk.value());
    svc_cfg.shared_device_keys = std::move(dk.value());
    svc_cfg.primary_relay      = config.primary_relay;

    auto svc = apchat::v2::ChatServiceV2::open(std::move(svc_cfg));
    if (!svc.ok()) return svc.error();
    out.service = svc.take();

    apchat::v2::IthacaTransportConfig tcfg;
    tcfg.profile_dir    = out.profile_dir;
    tcfg.default_realm  = std::string(apchat::v2::kApchatDefaultRealm);
    tcfg.create_profile = true;
    tcfg.log_to_profile = true;
    tcfg.primary_relay  = config.primary_relay;

    const char* test_root = std::getenv("APSSH_TEST_ROOT_FILE");  // NOLINT(concurrency-mt-unsafe)
    if (test_root != nullptr && test_root[0] != '\0') {
        std::ifstream ifs(ithaca::util::u8path(test_root), std::ios::binary);
        const std::vector<uint8_t> pem((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        auto trust = ithaca::crypto::TlsTrust::testRoot(pem);
        if (!trust.ok()) return trust.error();
        tcfg.transport.trust = trust.take();
    }

    auto tr = apchat::v2::IthacaTransportAdapter::open(*out.service, std::move(tcfg));
    if (!tr.ok()) {
        (void)out.service->close();
        return tr.error();
    }
    out.transport = tr.take();

    auto& dev = out.transport->device();
    const auto dev_st = dev.status();
    if (dev_st.settings.role != ithaca::ap::control::DeviceRole::Client &&
        dev_st.registration == ithaca::ap::profile::RegistrationState::Unregistered) {
        (void)dev.setSetting("role", "client");
    }
    if (!config.primary_relay.empty()) {
        (void)dev.setSetting("relay", config.primary_relay);
    }
    if (!config.device_name.empty()) {
        (void)dev.setSetting("name", config.device_name);
    }
    if (!config.language.empty()) {
        (void)dev.setSetting("language", config.language);
    }

    (void)out.service->start();
    if (!config.no_connect && !dev.status().settings.relay.empty()) {
        (void)out.transport->connect();
    }

    return out;
}

// ---- ChatGuiApp ----------------------------------------------------------------------------------

ChatGuiApp::ChatGuiApp(ithaca::gui::AppServices& services,
                       ChatGuiConfig             config,
                       PreparedChatGuiRuntime    runtime)
    : services_(services),
      config_(std::move(config)),
      service_(std::move(runtime.service)),
      transport_(std::move(runtime.transport)),
      theme_index_(findThemeIdx(config_.initial_theme)) {
    config_.profile_dir = std::move(runtime.profile_dir);
    config_.store_dir   = std::move(runtime.store_dir);

    (void)services_.setScreenCaptureProtected(true);
    screen_capture_protected_ = true;

    if (auto app_st = service_->loadAppSettings(); app_st.ok()) {
        invisible_mode_ = app_st.value().is_invisible;
    }

    if (auto sc = apchat::v2::selfConversationIdV2(service_->selfUserFp()); sc.ok()) {
        self_notes_conv_id_ = sc.value();
        selected_conv_id_   = sc.value();
    }
    active_pad_id_.fill(0x01);

    backup_path_input_ = ithaca::util::u8str(ithaca::util::u8path(config_.profile_dir) / "zaloha.apbackup");

    if (transport_ && transport_->hasDevice()) {
        const auto st      = transport_->device().status();
        relay_input_       = st.settings.relay.empty() ? "relay.example.test:443" : st.settings.relay;
        device_name_input_ = st.settings.name;
        if (st.registration == ithaca::ap::profile::RegistrationState::Registered) {
            main_tab_    = 1;  // Rovnou do E2EE chatu, kdyz uz ma profil ucet.
            wizard_step_ = 2;
        } else {
            main_tab_ = 0;     // Pruvodce prvnim spustenim R1/R2.
        }
    } else {
        relay_input_       = config_.primary_relay.empty() ? "relay.example.test:443" : config_.primary_relay;
        device_name_input_ = "Desktop";
    }
    account_email_input_ = "uzivatel@example.test";

    // Deterministicky QR payload pro R2 parovani tohoto zarizeni.
    pairing_qr_payload_ = Json{
        {"protocol", "apchat-pair-r2"},
        {"version", 2},
        {"device_id", hexOf(service_->deviceId())},
        {"relay", relay_input_},
    }.dump();

    // Zajistime, aby vychozi konverzace Poznamky byla viditelna hned od startu.
    apchat::v2::ConversationRecord notes_rec;
    notes_rec.conv_id = self_notes_conv_id_;
    notes_rec.kind    = apchat::v2::ConversationKindV2::Self;
    notes_rec.title   = "Já (Poznámky E2EE)";
    (void)service_->conversations();

    refreshSnapshots();
    refreshActiveConversationHistory();
}

ChatGuiApp::~ChatGuiApp() {
    onShutdown();
}

void ChatGuiApp::wipeSensitiveFields() noexcept {
    wipeString(totp_code_input_);
    wipeString(backup_passphrase_input_);
    wipeString(peer_invite_code_input_);
    wipeString(peer_invite_box_a_hex_input_);
    wipeString(peer_box_b_hex_input_);
}

void ChatGuiApp::onShutdown() {
    wipeSensitiveFields();
    totp_proc_stopping_.store(true, std::memory_order_release);
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lk(totp_proc_mutex_);
        threads.swap(totp_launcher_threads_);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    if (transport_) {
        transport_->disconnect();
    }
    if (service_ && !service_->isClosed()) {
        (void)service_->close();
    }
}

ithaca::ap::device::GatewayState ChatGuiApp::effectiveGatewayState() const noexcept {
    if (gateway_override_for_test_.has_value()) {
        return *gateway_override_for_test_;
    }
    if (transport_ && transport_->hasDevice()) {
        return transport_->device().status().gateway_state;
    }
    return ithaca::ap::device::GatewayState::Unconfigured;
}

ithaca::Status ChatGuiApp::sendMessageToSelfNotesForTest(std::string_view text) {
    auto res = service_->sendText(self_notes_conv_id_, text);
    if (!res.ok()) return res.error();
    selected_conv_id_ = self_notes_conv_id_;
    refreshSnapshots();
    refreshActiveConversationHistory();
    return ithaca::okStatus();
}

ithaca::Status ChatGuiApp::createInviteForTest(std::string_view display_name) {
    auto created = service_->createInvite(display_name);
    if (!created.ok()) return created.error();
    created_invite_code_      = created.value().code;
    created_invite_handle_    = created.value().handle;
    created_invite_box_a_hex_ = hexOf(created.value().box_a);
    // QR payload nese 41zn. Crockford Base32 kod a handle (pod limitem QR v20 858 B).
    created_invite_qr_payload_ = "apchat://invite/2?code=" + created_invite_code_ +
                                 "&handle=" + hexOf(created.value().handle);
    return ithaca::okStatus();
}

ithaca::Status ChatGuiApp::launchTotpHelperWindow() {
    std::string helper_bin = config_.totp_helper_executable;
    if (helper_bin.empty()) {
#if defined(_WIN32)
        helper_bin = "apchat-totp-helper.exe";
#else
        helper_bin = "apchat-totp-helper";
#endif
    }

    // Spusteni podprocesu apchat-totp-helper VZDY na pracovnim vlakne (GUI vlakno nikdy neceka na podproces!).
    std::lock_guard<std::mutex> lk(totp_proc_mutex_);
    totp_helper_running_.store(true, std::memory_order_release);
    totp_launcher_threads_.emplace_back([this, bin = std::move(helper_bin)]() {
        ithaca::process::ProcessSpec pspec;
        pspec.args = {bin};
        ithaca::process::Process proc;
        if (proc.start(pspec).ok()) {
            while (!totp_proc_stopping_.load(std::memory_order_acquire)) {
                if (!proc.pump(nullptr, 100)) break;
            }
            if (proc.running()) {
                proc.terminate();
                (void)proc.pump(nullptr, 250);
            }
        }
        totp_helper_running_.store(false, std::memory_order_release);
    });

    status_line_     = "Spouštím samostatný izolovaný proces apchat-totp-helper…";
    status_is_error_ = false;
    return ithaca::okStatus();
}

void ChatGuiApp::pumpDeviceEventsNonBlocking() {
    if (!transport_ || !transport_->hasDevice()) return;
    auto& dev = transport_->device();
    for (const auto& ev : dev.waitEvents(0)) {
        if (const auto* reg_started = std::get_if<ithaca::ap::device::RegistrationStarted>(&ev)) {
            registration_code_shown_ = reg_started->registration_code;
            wizard_step_             = 1;
        } else if (std::holds_alternative<ithaca::ap::device::RegistrationEmailConfirmed>(ev)) {
            wizard_step_ = 1;
        } else if (std::holds_alternative<ithaca::ap::device::RegistrationCompleted>(ev)) {
            wizard_step_     = 2;
            status_line_     = "Účet byl úspěšně zaregistrován.";
            status_is_error_ = false;
        } else if (std::holds_alternative<ithaca::ap::device::DeviceAddStarted>(ev)) {
            wizard_step_ = 1;
        } else if (std::holds_alternative<ithaca::ap::device::PairingCodeReady>(ev)) {
            wizard_step_ = 2;
        } else if (std::holds_alternative<ithaca::ap::device::DeviceAddCompleted>(ev)) {
            wizard_step_     = 2;
            status_line_     = "Zařízení bylo úspěšně připojeno k účtu.";
            status_is_error_ = false;
        } else if (const auto* req = std::get_if<ithaca::ap::device::DeviceAddRequested>(&ev)) {
            PendingPairApproval item;
            item.pairing_id             = req->pairing_id;
            item.device_name            = req->device_name;
            item.pairing_code_formatted = ithaca::ap::secure::fingerprintDisplay(req->pairing_code);
            pending_approvals_.push_back(std::move(item));
        } else if (const auto* incoming = std::get_if<ithaca::ap::device::IncomingSession>(&ev)) {
            if (incoming->application != apchat::v2::kApchatApplicationName) {
                (void)dev.rejectIncoming(incoming->session_id);
            }
        }
    }
}

void ChatGuiApp::refreshSnapshots() {
    if (!service_ || service_->isClosed() || !service_->isStoreOpen()) return;

    if (auto convs = service_->conversations(); convs.ok()) {
        conversations_ = std::move(convs.value());
    }
    bool has_notes = false;
    for (const auto& c : conversations_) {
        if (c.conv_id == self_notes_conv_id_) {
            has_notes = true;
            break;
        }
    }
    if (!has_notes) {
        apchat::v2::ConversationRecord notes;
        notes.conv_id = self_notes_conv_id_;
        notes.kind    = apchat::v2::ConversationKindV2::Self;
        notes.title   = "Já (Poznámky E2EE)";
        conversations_.insert(conversations_.begin(), std::move(notes));
    }

    if (auto cts = service_->listContacts(); cts.ok()) {
        contacts_ = std::move(cts.value());
    }
    if (auto pads = service_->listScratchpads(selected_conv_id_); pads.ok()) {
        scratchpads_ = std::move(pads.value());
    }
    reminders_ = service_->listReminders(selected_conv_id_);
}

void ChatGuiApp::refreshActiveConversationHistory() {
    if (!service_ || service_->isClosed() || !service_->isStoreOpen()) return;
    auto page = service_->historyPage(selected_conv_id_, 100);
    if (!page.ok()) return;

    std::vector<UiMessageRow> rows;
    rows.reserve(page.value().messages.size());
    // historyPage vraci zpravy od nejnovejsi; v UI je seradime chronologicky shora dolu.
    for (auto it = page.value().messages.rbegin(); it != page.value().messages.rend(); ++it) {
        UiMessageRow row;
        row.seq        = it->frame.seq;
        row.sent_at_ms = it->frame.sent_at_ms;
        row.own        = (it->frame.origin_device_id == service_->deviceId());
        row.kind       = it->frame.kind;
        row.text       = extractMessagePreviewText(it->frame);
        rows.push_back(std::move(row));
    }
    active_messages_ = std::move(rows);
}

void ChatGuiApp::onFrameBegin(const ithaca::view::FrameInfo& /*frame*/) {
    if (!service_ || service_->isClosed()) return;

    pumpDeviceEventsNonBlocking();

    const auto evs = service_->drainEvents();
    const uint64_t now_ms = currentUnixMs();
    if (!evs.empty() || now_ms - last_poll_ms_ >= 1000ull) {
        (void)service_->tickReminders(now_ms);
        refreshSnapshots();
        refreshActiveConversationHistory();
        last_poll_ms_ = now_ms;
    }
}

void ChatGuiApp::drawTopHeaderAndGatewayBanner(ithaca::view::Ui& ui) {
    ui.brand("APChat");
    ui.sameLine(14.f);
    ui.alignTextToFrame();
    ui.textInk(ithaca::view::Ink::Label, "Koncově šifrovaný komunikátor (E2EE v2)");

    ui.sameLine(24.f);
    ithaca::view::ButtonStyle totp_btn;
    totp_btn.primary = false;
    if (ui.button("open_totp_helper_top", "Otevřít TOTP trezor", totp_btn).clicked) {
        (void)launchTotpHelperWindow();
    }
    if (totp_helper_running_.load(std::memory_order_acquire)) {
        ui.sameLine(8.f);
        ui.lamp("TOTP proces aktivní", 1.f, ithaca::view::Ink::Sage);
    }

    ui.spacing(4.f);

    // 6stavovy diagnosticky pruh brany (vcetne nezaviratelneho DangerLocked pri pin_mismatch_mitm!).
    const auto gw = effectiveGatewayState();
    ithaca::view::DiagnosticKind kind = ithaca::view::DiagnosticKind::Info;
    ithaca::view::DiagnosticBannerOptions bopts;
    const char* msg = "";

    switch (gw) {
        case ithaca::ap::device::GatewayState::Unconfigured:
            kind        = ithaca::view::DiagnosticKind::Info;
            bopts.title = "Brána není nastavena";
            msg         = "Nastavte adresu relay serveru v průvodci prvním spuštěním nebo v Nastavení.";
            break;
        case ithaca::ap::device::GatewayState::Connecting:
            kind        = ithaca::view::DiagnosticKind::Info;
            bopts.title = "Navazování šifrovaného spojení s relay";
            msg         = "Probíhá ověřený handshake TLS + Noise s připnutým klíčem služby…";
            break;
        case ithaca::ap::device::GatewayState::ConnectedPrimary:
            kind        = ithaca::view::DiagnosticKind::Success;
            bopts.title = "Připojeno k primárnímu relay";
            msg         = "Šifrované spojení E2EE je aktivní a kryptografický klíč relay souhlasí.";
            break;
        case ithaca::ap::device::GatewayState::ConnectedSecondary:
            kind        = ithaca::view::DiagnosticKind::Warning;
            bopts.title = "Připojeno k záložnímu (sekundárnímu) relay";
            msg         = "Primární relay není dostupný; komunikace probíhá přes ověřený záložní server.";
            break;
        case ithaca::ap::device::GatewayState::OfflineRetrying:
            kind        = ithaca::view::DiagnosticKind::Warning;
            bopts.title = "Offline — čekání na obnovu sítě";
            msg         = "Odchozí zprávy jsou uloženy v šifrované frontě QoS a odešlou se po připojení.";
            break;
        case ithaca::ap::device::GatewayState::PinMismatchMitm:
            kind               = ithaca::view::DiagnosticKind::DangerLocked;
            bopts.title        = "BEZPEČNOSTNÍ ZÁMEK: Neshoda klíče relay (detekován možný útok MITM)!";
            bopts.action_label = "Odpojit ihned";
            bopts.closable     = true;  // DangerLocked tento priznak VZDY odmitne a nikdy nevykresli zaviraci krizek!
            msg                = "Server se prokázal cizím klíčem, který neodpovídá připnutému otisku. Spojení je zablokováno!";
            break;
    }

    const auto banner_res = ithaca::view::diagnosticBanner(ui, "gateway_banner", kind, msg, bopts);
    if (banner_res.action_clicked && transport_) {
        transport_->disconnect();
    }
    ui.spacing(6.f);
}

void ChatGuiApp::drawFirstRunTab(ithaca::view::Ui& ui) {
    static constexpr const char* kModes[2] = {
        "R1: Založit nový účet",
        "R2: Připojit zařízení (QR párování)",
    };
    if (ui.segmented("wizard_mode", kModes, 2, wizard_mode_).changed) {
        wizard_step_ = 0;
    }
    ui.spacing(8.f);

    if (wizard_mode_ == 0) {
        static constexpr const char* kStepsR1[3] = {
            "Relay a e-mail",
            "Potvrzení a 2FA kód",
            "Účet připraven",
        };
        (void)ithaca::view::stepHeader(ui, "first_run_steps", kStepsR1, 3, wizard_step_);
        ui.spacing(10.f);

        ithaca::view::InputTextOptions relay_opts;
        relay_opts.hint = "relay.example.test:443";
        ui.setNextWidth(360.f);
        (void)ui.inputText("r1_relay", relay_input_, relay_opts);

        ithaca::view::InputTextOptions name_opts;
        name_opts.hint = "Název tohoto počítače";
        ui.setNextWidth(360.f);
        (void)ui.inputText("r1_device_name", device_name_input_, name_opts);

        ithaca::view::InputTextOptions email_opts;
        email_opts.hint = "uzivatel@example.test";
        ui.setNextWidth(360.f);
        (void)ui.inputText("r1_email", account_email_input_, email_opts);

        ithaca::view::ButtonStyle primary_btn;
        primary_btn.primary = true;
        if (ui.button("r1_start_btn", "Spustit registraci R1", primary_btn).clicked) {
            if (transport_ && transport_->hasDevice()) {
                auto& dev = transport_->device();
                (void)dev.setSetting("relay", relay_input_);
                if (!device_name_input_.empty()) (void)dev.setSetting("name", device_name_input_);
                (void)transport_->connect();
                const ithaca::Status st = dev.registerAccount(account_email_input_);
                if (st.ok()) {
                    wizard_step_     = 1;
                    status_line_     = "Žádost o registraci odeslána — potvrďte e-mail a zadejte 6místný TOTP kód.";
                    status_is_error_ = false;
                } else {
                    status_line_     = "Spuštění registrace selhalo (zkontrolujte spojení s relay).";
                    status_is_error_ = true;
                }
            }
        }

        ui.spacing(10.f);
        ui.separatorText("Krok 2: Ověření 6místným TOTP kódem");
        if (!registration_code_shown_.empty()) {
            const std::string reg_msg = "Kontrolní kód e-mailu: " + registration_code_shown_;
            ui.textInk(ithaca::view::Ink::Aqua, reg_msg.c_str());
        }
        ithaca::view::InputTextOptions code_opts;
        code_opts.password = true;
        code_opts.hint     = "6místný kód z TOTP trezoru";
        ui.setNextWidth(240.f);
        (void)ui.inputText("r1_totp_code", totp_code_input_, code_opts);
        ui.sameLine();
        if (ui.button("r1_confirm_code", "Dokončit registraci", primary_btn).clicked) {
            if (transport_ && transport_->hasDevice()) {
                const ithaca::Status st = transport_->device().completeRegistration(totp_code_input_);
                wipeString(totp_code_input_);
                if (st.ok()) {
                    wizard_step_     = 2;
                    status_line_     = "Kód odeslán k ověření na relay.";
                    status_is_error_ = false;
                } else {
                    status_line_     = "Potvrzení TOTP kódu selhalo.";
                    status_is_error_ = true;
                }
            } else {
                wipeString(totp_code_input_);
            }
        }
        ui.sameLine();
        if (ui.button("r1_open_totp", "Otevřít TOTP trezor").clicked) {
            (void)launchTotpHelperWindow();
        }
    } else {
        static constexpr const char* kStepsR2[3] = {
            "QR párování zařízení",
            "Ověření 2FA kódu",
            "Schválení otisku",
        };
        (void)ithaca::view::stepHeader(ui, "first_run_steps", kStepsR2, 3, wizard_step_);
        ui.spacing(10.f);

        ui.textWrapped("Naskenujte párovací QR kód ze stávajícího zařízení účtu nebo odešlete žádost o připojení tohoto počítače:");
        ui.spacing(6.f);
        (void)ithaca::view::qrCodeWidget(ui, "pairing_qr_canvas", pairing_qr_payload_, 190.f);
        ui.spacing(6.f);

        ithaca::view::InputTextOptions relay_opts;
        relay_opts.hint = "relay.example.test:443";
        ui.setNextWidth(360.f);
        (void)ui.inputText("r2_relay", relay_input_, relay_opts);

        ithaca::view::InputTextOptions email_opts;
        email_opts.hint = "uzivatel@example.test";
        ui.setNextWidth(360.f);
        (void)ui.inputText("r2_email", account_email_input_, email_opts);

        ithaca::view::ButtonStyle primary_btn;
        primary_btn.primary = true;
        if (ui.button("r2_request_btn", "Požádat o připojení zařízení R2", primary_btn).clicked) {
            if (transport_ && transport_->hasDevice()) {
                auto& dev = transport_->device();
                (void)dev.setSetting("relay", relay_input_);
                (void)transport_->connect();
                if (dev.requestDeviceAdd(account_email_input_).ok()) {
                    wizard_step_     = 1;
                    status_line_     = "Žádost o přidání zařízení odeslána — zadejte 6místný TOTP kód.";
                    status_is_error_ = false;
                } else {
                    status_line_     = "Žádost o připojení zařízení selhala.";
                    status_is_error_ = true;
                }
            }
        }

        ui.spacing(8.f);
        ithaca::view::InputTextOptions code_opts;
        code_opts.password = true;
        code_opts.hint     = "6místný TOTP kód";
        ui.setNextWidth(220.f);
        (void)ui.inputText("r2_totp_code", totp_code_input_, code_opts);
        ui.sameLine();
        if (ui.button("r2_confirm_code", "Potvrdit 2FA kód").clicked) {
            if (transport_ && transport_->hasDevice()) {
                const ithaca::Status st = transport_->device().confirmDeviceAdd(totp_code_input_);
                wipeString(totp_code_input_);
                if (st.ok()) wizard_step_ = 2;
            } else {
                wipeString(totp_code_input_);
            }
        }

        if (transport_ && transport_->hasDevice()) {
            const auto st = transport_->device().status();
            if (st.pairing_code.has_value()) {
                ui.spacing(8.f);
                const std::string pcode = ithaca::ap::secure::fingerprintDisplay(*st.pairing_code);
                ui.eyebrow("PÁROVACÍ KÓD (MUSÍ SOUHLASIT NA OBOU ZAŘÍZENÍCH)");
                ui.textFont(ithaca::view::Font::Mono, pcode.c_str(), ithaca::view::Ink::Aqua);
                if (ui.button("r2_confirm_pairing", "Kód souhlasí — potvrdit párování", primary_btn).clicked) {
                    (void)transport_->device().confirmPairingCode();
                }
            }
        }
    }

    if (!pending_approvals_.empty()) {
        ui.spacing(12.f);
        ui.separatorText("Příchozí žádosti o připojení nového zařízení");
        for (size_t i = 0; i < pending_approvals_.size(); ++i) {
            ui.pushId(static_cast<int>(i));
            const auto& req = pending_approvals_[i];
            const std::string label = "Zařízení: " + req.device_name;
            ui.text(label.c_str());
            ui.textFont(ithaca::view::Font::Mono, req.pairing_code_formatted.c_str(), ithaca::view::Ink::Aqua);
            if (ui.button("approve_pair", "Schválit zařízení").clicked && transport_) {
                (void)transport_->device().approveDeviceAdd(req.pairing_id);
                pending_approvals_.erase(pending_approvals_.begin() + static_cast<std::ptrdiff_t>(i));
                ui.popId();
                break;
            }
            ui.sameLine();
            ithaca::view::ButtonStyle rej_style;
            rej_style.ink = ithaca::view::Ink::Coral;
            if (ui.button("reject_pair", "Zamítnout", rej_style).clicked && transport_) {
                (void)transport_->device().rejectDeviceAdd(req.pairing_id);
                pending_approvals_.erase(pending_approvals_.begin() + static_cast<std::ptrdiff_t>(i));
                ui.popId();
                break;
            }
            ui.popId();
        }
    }
}

void ChatGuiApp::drawChatTab(ithaca::view::Ui& ui) {
    const ithaca::view::Vec avail = ui.available();
    const ithaca::view::Vec origin = ui.cursorPos();
    const float left_w  = std::clamp(avail.x * 0.28f, 210.f, 320.f);
    const float gap     = 12.f;
    const float right_w = std::max(220.f, avail.x - left_w - gap);
    const float body_h  = std::max(180.f, avail.y - 8.f);

    ithaca::view::PanelStyle pane_style;
    pane_style.border   = true;
    pane_style.padding  = 10.f;
    pane_style.scroll_y = true;

    // Levy panel: seznam konverzaci
    if (ui.beginPanel("conv_list_panel", {origin.x, origin.y, left_w, body_h}, pane_style)) {
        ui.eyebrow("KONVERZACE");
        for (size_t i = 0; i < conversations_.size(); ++i) {
            const auto& conv = conversations_[i];
            ui.pushId(static_cast<int>(i));
            std::string title = conv.title;
            if (title.empty()) {
                title = (conv.conv_id == self_notes_conv_id_)
                            ? "Já (Poznámky E2EE)"
                            : hexOf(conv.conv_id).substr(0, 16);
            }
            std::string badge = conv.unread_count > 0 ? std::to_string(conv.unread_count) : std::string();
            ithaca::view::ItemRow row;
            row.title    = title.c_str();
            row.badge    = badge.empty() ? nullptr : badge.c_str();
            row.selected = (conv.conv_id == selected_conv_id_);
            if (ui.itemRow("conv_item", row).clicked) {
                selected_conv_id_ = conv.conv_id;
                (void)service_->markRead(selected_conv_id_);
                refreshSnapshots();
                refreshActiveConversationHistory();
            }
            ui.popId();
        }
        ui.endPanel();
    }

    // Pravy panel: E2EE zpravy a odeslani
    ithaca::view::PanelStyle chat_style;
    chat_style.border  = true;
    chat_style.padding = 10.f;
    if (ui.beginPanel("chat_view_panel", {origin.x + left_w + gap, origin.y, right_w, body_h}, chat_style)) {
        ui.eyebrow("KONCOVĚ ŠIFROVANÁ HISTORIE (AES-256-GCM VFS + ECDSA P-256)");
        const float msg_h = std::max(100.f, body_h - 86.f);
        if (ui.beginScroll("messages_scroll", {ui.cursorPos().x, ui.cursorPos().y, right_w - 24.f, msg_h})) {
            if (active_messages_.empty()) {
                ui.hint("Zatím žádné zprávy. Napište první koncově šifrovanou zprávu níže.");
            }
            for (const auto& m : active_messages_) {
                const std::string prefix = m.own ? "Já [#" + std::to_string(m.seq) + "]: "
                                                 : "Protějšek [#" + std::to_string(m.seq) + "]: ";
                ui.textInk(m.own ? ithaca::view::Ink::Aqua : ithaca::view::Ink::Sage, prefix.c_str());
                ui.sameLine();
                ui.textWrapped(m.text.c_str());
            }
            ui.endScroll();
        }

        ui.spacing(4.f);
        ithaca::view::InputTextOptions msg_opts;
        msg_opts.hint            = "Napište šifrovanou zprávu…";
        msg_opts.commit_on_enter = true;
        ui.setNextWidth(std::max(120.f, right_w - 170.f));
        const auto inp = ui.inputText("chat_message_input", chat_input_, msg_opts);
        ui.sameLine();
        ithaca::view::ButtonStyle send_btn;
        send_btn.primary = true;
        if ((ui.button("send_message_btn", "Odeslat", send_btn).clicked || inp.edited) && !chat_input_.empty()) {
            const auto sent = service_->sendText(selected_conv_id_, chat_input_);
            if (sent.ok()) {
                chat_input_.clear();
                refreshSnapshots();
                refreshActiveConversationHistory();
                status_line_     = "Zpráva podepsána a uložena do šifrovaného úložiště.";
                status_is_error_ = false;
            } else {
                status_line_     = "Odeslání zprávy selhalo.";
                status_is_error_ = true;
            }
        }
        ui.endPanel();
    }
    ui.setCursorPos({origin.x, origin.y + body_h});
}

void ChatGuiApp::drawContactsTab(ithaca::view::Ui& ui) {
    ui.eyebrow("POZVÁNKY KONTAKTŮ (41ZNAKOVÝ CROCKFORD BASE32 + AEAD BOX_A/BOX_B)");

    ithaca::view::InputTextOptions name_opts;
    name_opts.hint = "Vaše jméno v pozvánce";
    ui.setNextWidth(260.f);
    (void)ui.inputText("my_invite_name", my_invite_name_, name_opts);
    ui.sameLine();
    ithaca::view::ButtonStyle primary_btn;
    primary_btn.primary = true;
    if (ui.button("create_invite_btn", "Vytvořit QR pozvánku", primary_btn).clicked) {
        if (createInviteForTest(my_invite_name_).ok()) {
            status_line_     = "Pozvánka vytvořena — sdílejte QR kód nebo 41znakový kód s kontaktem.";
            status_is_error_ = false;
        } else {
            status_line_     = "Vytvoření pozvánky selhalo.";
            status_is_error_ = true;
        }
    }

    if (!created_invite_code_.empty()) {
        ui.spacing(6.f);
        ui.textFont(ithaca::view::Font::Mono, created_invite_code_.c_str(), ithaca::view::Ink::Aqua);
        ui.sameLine();
        if (ui.smallButton("copy_invite_code", "Kopírovat kód").clicked) {
            services_.setSensitiveClipboardText(created_invite_code_, 30000);
        }
        (void)ithaca::view::qrCodeWidget(ui, "invite_qr_canvas", created_invite_qr_payload_, 190.f);

        ithaca::view::InputTextOptions boxb_opts;
        boxb_opts.hint = "Odpověď protějšku (box_b v hex) pro dokončení pozvánky";
        ui.setNextWidth(380.f);
        (void)ui.inputText("peer_box_b_hex", peer_box_b_hex_input_, boxb_opts);
        ui.sameLine();
        if (ui.button("complete_invite_btn", "Dokončit pozvánku").clicked && created_invite_handle_.has_value()) {
            auto box_b = ithaca::ap::codec::fromHex(peer_box_b_hex_input_);
            wipeString(peer_box_b_hex_input_);
            if (box_b.ok()) {
                auto done = service_->completeInvite(*created_invite_handle_, box_b.value());
                if (done.ok()) {
                    last_verified_safety_hex_       = hexOf(done.value().safety_code);
                    last_verified_safety_formatted_ = done.value().safety_code_formatted;
                    refreshSnapshots();
                    status_line_     = "Kontakt ověřen a uložen: " + done.value().contact.display_name;
                    status_is_error_ = false;
                }
            }
        }
    }

    ui.spacing(10.f);
    ui.separatorText("Přijmout pozvánku od kontaktu");
    ithaca::view::InputTextOptions code_opts;
    code_opts.hint = "41znakový kód pozvánky (XXXX-XXXX-...)";
    ui.setNextWidth(340.f);
    (void)ui.inputText("accept_invite_code", peer_invite_code_input_, code_opts);

    ithaca::view::InputTextOptions boxa_opts;
    boxa_opts.hint = "Šifrovaný balíček box_a (hex)";
    ui.setNextWidth(340.f);
    (void)ui.inputText("accept_invite_box_a", peer_invite_box_a_hex_input_, boxa_opts);
    ui.sameLine();
    if (ui.button("accept_invite_btn", "Ověřit a přijmout pozvánku").clicked) {
        auto box_a = ithaca::ap::codec::fromHex(peer_invite_box_a_hex_input_);
        if (box_a.ok()) {
            auto acc = service_->acceptInvite(peer_invite_code_input_, box_a.value(), my_invite_name_);
            wipeString(peer_invite_code_input_);
            wipeString(peer_invite_box_a_hex_input_);
            if (acc.ok()) {
                last_verified_safety_hex_       = hexOf(acc.value().safety_code);
                last_verified_safety_formatted_ = acc.value().safety_code_formatted;
                services_.setClipboardText(hexOf(acc.value().box_b));
                refreshSnapshots();
                status_line_     = "Pozvánka přijata (odpověď box_b zkopírována do schránky).";
                status_is_error_ = false;
            } else {
                status_line_     = "Ověření pozvánky selhalo (zkontrolujte kód a box_a).";
                status_is_error_ = true;
            }
        }
    }

    if (!last_verified_safety_hex_.empty()) {
        ui.spacing(6.f);
        ui.eyebrow("BEZPEČNOSTNÍ KÓD KONTAKTU (PLNÝCH 64 HEX / FORMÁTOVANÝ SAFETY CODE)");
        ui.textFont(ithaca::view::Font::Mono, last_verified_safety_hex_.c_str(), ithaca::view::Ink::Sage);
        ui.textFont(ithaca::view::Font::Mono, last_verified_safety_formatted_.c_str(), ithaca::view::Ink::Aqua);
    }

    ui.spacing(12.f);
    ui.separatorText("Adresář ověřených kontaktů a bezpečnostní kódy (64-hex)");
    const std::string my_fp_hex = "Váš otisk účtu (64-hex): " + hexOf(service_->selfUserFp());
    ui.textFont(ithaca::view::Font::Mono, my_fp_hex.c_str(), ithaca::view::Ink::Label);
    ui.spacing(6.f);

    if (contacts_.empty()) {
        ui.hint("Zatím nemáte žádné uložené kontakty.");
        return;
    }

    for (size_t i = 0; i < contacts_.size(); ++i) {
        const auto& c = contacts_[i];
        ui.pushId(static_cast<int>(i));
        const auto sc          = apchat::v2::safetyCode(service_->selfUserFp(), c.user_fp);
        const std::string sc64 = hexOf(sc);
        const std::string sc_f = apchat::v2::formatSafetyCode(sc);

        ui.textFont(ithaca::view::FontSpec(ithaca::view::Font::Body, 1.f, ithaca::view::FontWeight::Bold),
                    c.display_name.c_str(), ithaca::view::Ink::Text);
        ui.sameLine(12.f);
        if (ui.smallButton("open_contact_chat", "Otevřít chat").clicked) {
            if (auto cid = apchat::v2::contactConversationIdV2(service_->selfUserFp(), c.user_fp); cid.ok()) {
                selected_conv_id_ = cid.value();
                main_tab_         = 1;
                refreshActiveConversationHistory();
            }
        }
        ui.sameLine(8.f);
        if (ui.smallButton("copy_safety_64", "Kopírovat 64-hex safety code").clicked) {
            services_.setClipboardText(sc64);
        }

        const std::string line64  = "Safety code (64-hex): " + sc64;
        const std::string linefmt = "Formátovaný kód:      " + sc_f;
        ui.textFont(ithaca::view::Font::Mono, line64.c_str(), ithaca::view::Ink::Label);
        ui.textFont(ithaca::view::Font::Mono, linefmt.c_str(), ithaca::view::Ink::Aqua);
        ui.hairline();
        ui.popId();
    }
}

void ChatGuiApp::drawScratchpadsTab(ithaca::view::Ui& ui) {
    ui.eyebrow("SDÍLENÉ ZÁPISNÍKY (SCRATCHPAD.1 — 3 NEZÁVISLÉ LWW LAMPORT ČÍTAČE)");

    if (!scratchpads_.empty()) {
        for (size_t i = 0; i < scratchpads_.size(); ++i) {
            const auto& p = scratchpads_[i];
            ui.pushId(static_cast<int>(i));
            const std::string label = p.title + " (revize #" + std::to_string(p.version.counter) + ")";
            if (ui.selectable("pad_sel", label.c_str(), p.pad_id == active_pad_id_).clicked) {
                active_pad_id_   = p.pad_id;
                pad_title_input_ = p.title;
                pad_body_input_  = p.text;
            }
            ui.popId();
        }
        ui.spacing(6.f);
    }

    ithaca::view::InputTextOptions title_opts;
    title_opts.hint = "Název zápisníku";
    ui.setNextWidth(360.f);
    (void)ui.inputText("pad_title", pad_title_input_, title_opts);

    const ithaca::view::Vec avail = ui.available();
    const ithaca::view::Box editor_box{ui.cursorPos().x, ui.cursorPos().y,
                                       std::max(240.f, avail.x - 24.f), 180.f};
    ithaca::view::InputTextOptions body_opts;
    body_opts.hint = "Obsah sdíleného šifrovaného zápisníku…";
    (void)ui.inputTextMultiline("pad_body", pad_body_input_, editor_box, body_opts);

    ithaca::view::ButtonStyle save_btn;
    save_btn.primary = true;
    if (ui.button("save_scratchpad_btn", "Uložit a synchronizovat zápisník", save_btn).clicked) {
        auto saved = service_->commitScratchpadWord(selected_conv_id_, active_pad_id_,
                                                    pad_title_input_, pad_body_input_);
        if (saved.ok()) {
            refreshSnapshots();
            status_line_     = "Zápisník uložen (Lamport verze #" + std::to_string(saved.value().version.counter) + ").";
            status_is_error_ = false;
        } else {
            status_line_     = "Uložení zápisníku selhalo.";
            status_is_error_ = true;
        }
    }
}

void ChatGuiApp::drawRemindersTab(ithaca::view::Ui& ui) {
    ui.eyebrow("SDÍLENÉ PŘIPOMÍNKY (REMINDER.1)");

    ithaca::view::InputTextOptions rem_opts;
    rem_opts.hint = "Text nové připomínky…";
    ui.setNextWidth(360.f);
    (void)ui.inputText("reminder_text", reminder_text_input_, rem_opts);
    ui.setNextWidth(200.f);
    (void)ui.sliderInt("reminder_mins", "Za kolik minut", reminder_minutes_ahead_, 1, 1440, "%d min");

    ithaca::view::ButtonStyle add_btn;
    add_btn.primary = true;
    if (ui.button("create_reminder_btn", "Navrhnout připomínku", add_btn).clicked && !reminder_text_input_.empty()) {
        const uint64_t now_ms  = currentUnixMs();
        const uint64_t fire_ms = now_ms + static_cast<uint64_t>(reminder_minutes_ahead_) * 60000ull;
        auto offered = service_->offerReminder(selected_conv_id_, fire_ms, reminder_text_input_,
                                               0, std::nullopt, now_ms);
        if (offered.ok()) {
            reminder_text_input_.clear();
            refreshSnapshots();
            status_line_     = "Připomínka byla uložena.";
            status_is_error_ = false;
        }
    }

    ui.spacing(10.f);
    if (reminders_.empty()) {
        ui.hint("V této konverzaci nejsou žádné připomínky.");
        return;
    }

    for (size_t i = 0; i < reminders_.size(); ++i) {
        const auto& r = reminders_[i];
        ui.pushId(static_cast<int>(i));
        const std::string line = r.text + " [" + apchat::v2::reminderStateName(r.state) + "]";
        ui.text(line.c_str());
        ui.sameLine(12.f);
        if (r.state == apchat::v2::ReminderState::Pending) {
            if (ui.smallButton("rem_accept", "Přijmout").clicked) {
                (void)service_->applyReminderOp(selected_conv_id_, r.reminder_id,
                                                apchat::v2::ReminderOp::Accept, currentUnixMs());
                refreshSnapshots();
            }
        } else if (r.state == apchat::v2::ReminderState::Ringing || r.state == apchat::v2::ReminderState::Accepted) {
            if (ui.smallButton("rem_snooze", "Odložit +10 min").clicked) {
                (void)service_->snoozeReminder(r.reminder_id, currentUnixMs(), 600000ull, selected_conv_id_);
                refreshSnapshots();
            }
            ui.sameLine();
            if (ui.smallButton("rem_ack", "Potvrdit splnění").clicked) {
                (void)service_->applyReminderOp(selected_conv_id_, r.reminder_id,
                                                apchat::v2::ReminderOp::Ack, currentUnixMs());
                refreshSnapshots();
            }
        }
        ui.hairline();
        ui.popId();
    }
}

void ChatGuiApp::drawSettingsTab(ithaca::view::Ui& ui) {
    ui.eyebrow("VZHLED, SOUKROMÍ A OCHRANA OBRAZOVKY");

    const char* theme_labels[8] = {
        kApchatCalmThemes[0].label, kApchatCalmThemes[1].label,
        kApchatCalmThemes[2].label, kApchatCalmThemes[3].label,
        kApchatCalmThemes[4].label, kApchatCalmThemes[5].label,
        kApchatCalmThemes[6].label, kApchatCalmThemes[7].label,
    };
    ui.setNextWidth(240.f);
    if (ui.combo("settings_calm_theme", "Klidný barevný motiv", theme_index_, theme_labels, 8).changed) {
        const ithaca::gui::ThemeId chosen = kApchatCalmThemes[theme_index_].id;
        services_.defer([chosen]() { ithaca::gui::setTheme(chosen); });
    }

    if (ui.toggle("settings_screen_guard", "Ochrana proti snímání obrazovky a záznamu", screen_capture_protected_).changed) {
        (void)services_.setScreenCaptureProtected(screen_capture_protected_);
    }

    if (ui.toggle("settings_invisible", "Neviditelný režim přítomnosti", invisible_mode_).changed) {
        (void)service_->setMyPresence(invisible_mode_ ? apchat::v2::PresenceStateV2::Unavailable
                                                      : apchat::v2::PresenceStateV2::Available,
                                      "");
        if (auto st = service_->loadAppSettings(); st.ok()) {
            auto updated         = st.value();
            updated.is_invisible = invisible_mode_;
            (void)service_->saveAppSettings(updated);
        }
        if (transport_ && transport_->hasDevice()) {
            (void)transport_->device().setInvisible(invisible_mode_);
        }
    }

    ui.spacing(10.f);
    ui.separatorText("Izolovaný 2FA TOTP trezor (samostatný proces)");
    ui.textWrapped("TOTP seedy nejsou nikdy přítomny v paměti chatového procesu. Kliknutím níže spustíte "
                   "samostatný program apchat-totp-helper bez síťových a databázových knihoven.");
    ithaca::view::ButtonStyle totp_style;
    totp_style.primary = true;
    if (ui.button("settings_open_totp_btn", "Otevřít TOTP trezor", totp_style).clicked) {
        (void)launchTotpHelperWindow();
    }

    ui.spacing(12.f);
    ui.separatorText("Šifrovaná záloha účtu a historie (.apbackup — Argon2id 64 MiB)");
    ithaca::view::InputTextOptions path_opts;
    path_opts.hint = "Cesta k souboru .apbackup";
    ui.setNextWidth(440.f);
    (void)ui.inputText("apbackup_path", backup_path_input_, path_opts);

    ithaca::view::InputTextOptions pass_opts;
    pass_opts.password = true;
    pass_opts.hint     = "Heslová fráze zálohy (.apbackup)";
    ui.setNextWidth(340.f);
    (void)ui.inputText("apbackup_pass", backup_passphrase_input_, pass_opts);

    if (ui.button("export_apbackup_btn", "Exportovat .apbackup").clicked) {
        const std::string pass_copy = backup_passphrase_input_;
        wipeString(backup_passphrase_input_);
        const ithaca::Status st = service_->withStoresForMigration(
            [&](apchat::v2::ChatStoreV2& store, apchat::v2::BlobStoreV2& blobs) -> ithaca::Status {
                apchat::v2::MigrationAccountData acc;
                acc.user_fp       = service_->selfUserFp();
                acc.primary_relay = relay_input_;
                if (auto as = service_->loadAppSettings(); as.ok()) acc.app_settings = as.value();
                apchat::v2::BackupExportOptions opts;
                opts.include_blobs = true;
                if (config_.fast_backup_for_tests) {
                    opts.kdf_mem_kib     = 16384;
                    opts.kdf_iterations  = 1;
                    opts.kdf_parallelism = 1;
                }
                return apchat::v2::exportApBackup(store, &blobs, acc, pass_copy, backup_path_input_, opts);
            },
            false);
        status_line_ = st.ok() ? "Záloha .apbackup byla zašifrována pomocí Argon2id a uložena."
                               : "Export .apbackup selhal (zadejte neprázdnou heslovou frázi a platnou cestu).";
        status_is_error_ = !st.ok();
    }
    ui.sameLine();
    if (ui.button("import_apbackup_btn", "Importovat .apbackup").clicked) {
        std::string pass_copy = backup_passphrase_input_;
        wipeString(backup_passphrase_input_);
        const ithaca::Status st = service_->withStoresForMigration(
            [&](apchat::v2::ChatStoreV2& store, apchat::v2::BlobStoreV2& blobs) -> ithaca::Status {
                auto imp = apchat::v2::importApBackup(backup_path_input_, pass_copy, store, &blobs);
                if (!imp.ok()) return imp.error();
                return ithaca::okStatus();
            },
            true);
        wipeString(pass_copy);
        if (st.ok()) {
            refreshSnapshots();
            refreshActiveConversationHistory();
            status_line_     = "Záloha .apbackup byla ověřena ve stagingu a úspěšně obnovena.";
            status_is_error_ = false;
        } else {
            status_line_     = "Import .apbackup selhal — živá databáze zůstala nedotčena.";
            status_is_error_ = true;
        }
    }

    ui.spacing(12.f);
    ui.separatorText("Nouzové vymazání tohoto zařízení (Wipe)");
    if (!confirm_wipe_armed_) {
        ithaca::view::ButtonStyle arm_btn;
        arm_btn.ink = ithaca::view::Ink::Coral;
        if (ui.button("arm_wipe_btn", "Kryptograficky smazat toto zařízení…", arm_btn).clicked) {
            confirm_wipe_armed_ = true;
        }
    } else {
        ui.textInk(ithaca::view::Ink::Error,
                   "Opravdu nenávratně skartovat lokální databázi, přílohy, fronty QoS i profil zařízení?");
        ithaca::view::ButtonStyle danger_btn;
        danger_btn.ink = ithaca::view::Ink::Coral;
        if (ui.button("confirm_wipe_btn", "Ano, provést okamžitý Wipe", danger_btn).clicked) {
            wipeSensitiveFields();
            (void)service_->wipeDevice();
            transport_.reset();
            confirm_wipe_armed_ = false;
            services_.requestQuit();
        }
        ui.sameLine();
        if (ui.button("cancel_wipe_btn", "Zrušit").clicked) {
            confirm_wipe_armed_ = false;
        }
    }
}

void ChatGuiApp::draw(ithaca::view::Ui& ui) {
    const ithaca::view::Box full = ui.area();
    ithaca::view::PanelStyle root_style;
    root_style.background = true;
    root_style.padding    = 14.f;

    if (ui.beginPanel("apchat_root", full, root_style)) {
        drawTopHeaderAndGatewayBanner(ui);

        static constexpr const char* kMainTabs[6] = {
            "První spuštění (R1/R2)",
            "Konverzace a chat",
            "Kontakty a pozvánky",
            "Zápisníky",
            "Připomínky",
            "Nastavení",
        };
        if (ui.tabBar("main_tabs", kMainTabs, 6, main_tab_).changed) {
            refreshSnapshots();
            if (main_tab_ == 1) refreshActiveConversationHistory();
        }
        ui.spacing(8.f);

        const ithaca::view::Vec avail = ui.available();
        const ithaca::view::Box content_box{
            ui.cursorPos().x,
            ui.cursorPos().y,
            std::max(200.f, avail.x),
            std::max(140.f, avail.y - 32.f),
        };

        if (main_tab_ == 1) {
            drawChatTab(ui);
        } else if (ui.beginScroll("tab_scroll", content_box)) {
            switch (main_tab_) {
                case 0: drawFirstRunTab(ui); break;
                case 2: drawContactsTab(ui); break;
                case 3: drawScratchpadsTab(ui); break;
                case 4: drawRemindersTab(ui); break;
                case 5: drawSettingsTab(ui); break;
                default: drawFirstRunTab(ui); break;
            }
            ui.endScroll();
        }

        if (!status_line_.empty()) {
            ui.statusBar(status_line_.c_str(),
                         status_is_error_ ? ithaca::view::StatusKind::Error : ithaca::view::StatusKind::Ok);
        } else {
            const std::string prof_msg = "Profil: " + config_.profile_dir;
            ui.statusBar(prof_msg.c_str(), ithaca::view::StatusKind::Info);
        }
        ui.endPanel();
    }
}

int runChatGuiWindow(const ChatGuiConfig& config, int gui_argc, char** gui_argv) {
    auto prepared = prepareChatGuiRuntime(config);
    if (!prepared.ok()) {
        if (prepared.error().code == ithaca::ErrorCode::Busy) {
            std::fprintf(stderr, "error: the profile is open in another process (is apchat already running on the same folder?)\n");
            return kExitProfile;
        }
        std::fprintf(stderr, "error: %s\n", ithaca::errorText(prepared.error()).c_str());
        return kExitFailed;
    }

    auto shared_runtime = std::make_shared<std::optional<PreparedChatGuiRuntime>>(std::move(prepared.value()));

    ithaca::gui::AppSpec spec;
    spec.app_id     = "apchat";
    spec.title      = "APChat — Koncově šifrovaný chat";
    spec.width      = 1240;
    spec.height     = 820;
    spec.min_width  = 860;
    spec.min_height = 560;
    spec.theme      = config.initial_theme;

    return ithaca::gui::runApp(
        spec,
        [config, shared_runtime](ithaca::gui::AppServices& services) -> std::unique_ptr<ithaca::view::IApp> {
            if (!shared_runtime->has_value()) return nullptr;
            PreparedChatGuiRuntime rt = std::move(**shared_runtime);
            shared_runtime->reset();
            return std::make_unique<ChatGuiApp>(services, config, std::move(rt));
        },
        gui_argc, gui_argv);
}

}  // namespace apchat::app
