// @component apchat-tests
// @purpose   Bezokenni C++20 UI testy (ithaca::gui::AppHost, spec.headless = true) pro ChatGuiApp (6stavovy diagnosticBanner vcetne nezaviratelneho MITM DangerLocked, R1/R2 QR pruvodce, E2EE chat, QR pozvanky) i izolovany TotpHelperApp (PIN, zive kody, schranka, Multi-QR widget a bez-tajemstvi --ipc-stdio).
// @depends   core, gui, view, ap_device, apchat-app, apchat-totp-helper
// @thread    test
#include "chat_gui_app.h"
#include "totp_helper_app.h"

#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>
#include <ithaca/view/input.h>

#include <doctest.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;
using Json = nlohmann::json;

namespace {

std::atomic<uint64_t> g_gui_tmp_seq{1};

struct TempGuiDir {
    fs::path path;
    explicit TempGuiDir(const char* tag) {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const uint64_t id = g_gui_tmp_seq.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() /
               (std::string("apchat_gui_test_") + tag + "_" + std::to_string(now) + "_" + std::to_string(id));
        fs::create_directories(path);
    }
    ~TempGuiDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void clickBoxCenter(ithaca::gui::AppHost& host, const ithaca::view::Box& box) {
    host.injectMouseMove({box.cx(), box.cy()});
    REQUIRE(host.frame());
    host.injectMouseButton(ithaca::view::MouseLeft, true);
    REQUIRE(host.frame());
    host.injectMouseButton(ithaca::view::MouseLeft, false);
    REQUIRE(host.frame());
}

}  // namespace

TEST_CASE("apchat_gui: ChatGuiApp bezokenne odkrokovani (6 stavu brany vcetne MITM DangerLocked, R1/R2 QR, chat, pozvanky, zapisniky, pripominky a nastaveni)") {
    TempGuiDir tmp("chat");

    apchat::app::ChatGuiConfig cfg;
    cfg.profile_dir           = (tmp.path / "profile").string();
    cfg.store_dir             = (tmp.path / "store").string();
    cfg.primary_relay         = "relay.example.test:443";
    cfg.device_name           = "TestDesktop";
    cfg.no_connect            = true;
    cfg.fast_backup_for_tests = true;
    cfg.initial_theme         = ithaca::gui::ThemeId::TerracottaDark;

    auto runtime_res = apchat::app::prepareChatGuiRuntime(cfg);
    REQUIRE(runtime_res.ok());

    auto shared_rt = std::make_shared<std::optional<apchat::app::PreparedChatGuiRuntime>>(
        std::move(runtime_res.value()));
    apchat::app::ChatGuiApp* app_ptr = nullptr;

    ithaca::gui::AppSpec spec;
    spec.app_id          = "apchat-test";
    spec.title           = "APChat Headless Test";
    spec.width           = 1240;
    spec.height          = 820;
    spec.headless        = true;
    spec.remember_window = false;
    spec.config_dir      = (tmp.path / "gui_cfg").string();
    spec.theme           = ithaca::gui::ThemeId::TerracottaDark;

    auto host_res = ithaca::gui::AppHost::open(
        spec,
        [&](ithaca::gui::AppServices& services) -> std::unique_ptr<ithaca::view::IApp> {
            auto app = std::make_unique<apchat::app::ChatGuiApp>(services, cfg, std::move(**shared_rt));
            shared_rt->reset();
            app_ptr = app.get();
            return app;
        });
    REQUIRE(host_res.ok());
    auto host = std::move(host_res.value());
    REQUIRE(app_ptr != nullptr);

    // 1. Vykresleni vsech 6 stavu GatewayState + overeni nezaviratelneho DangerLocked pri PinMismatchMitm!
    const ithaca::ap::device::GatewayState states[6] = {
        ithaca::ap::device::GatewayState::Unconfigured,
        ithaca::ap::device::GatewayState::Connecting,
        ithaca::ap::device::GatewayState::ConnectedPrimary,
        ithaca::ap::device::GatewayState::ConnectedSecondary,
        ithaca::ap::device::GatewayState::OfflineRetrying,
        ithaca::ap::device::GatewayState::PinMismatchMitm,
    };
    for (const auto st : states) {
        app_ptr->setGatewayStateOverrideForTest(st);
        REQUIRE(host->frame());
        CHECK(host->lastBox("gateway_banner/bg").has_value());
    }
    // Posledni stav je PinMismatchMitm -> DangerLocked banner MUSI mit akcni tlacitko, ale NIKDY zaviraci krizek!
    CHECK(app_ptr->effectiveGatewayState() == ithaca::ap::device::GatewayState::PinMismatchMitm);
    CHECK(host->lastBox("gateway_banner/action").has_value());
    CHECK_FALSE(host->lastBox("gateway_banner/close").has_value());

    // 2. Pruvodce prvnim spustenim R1 (stepHeader) a R2 (QR parovani pres qrCodeWidget).
    app_ptr->setActiveMainTabForTest(0);
    app_ptr->setWizardModeForTest(0);
    REQUIRE(host->frame());
    CHECK(host->lastBox("first_run_steps").has_value());
    CHECK(host->lastBox("r1_start_btn").has_value());

    app_ptr->setWizardModeForTest(1);
    REQUIRE(host->frame());
    const auto pair_qr_box = host->lastBox("pairing_qr_canvas");
    REQUIRE(pair_qr_box.has_value());
    CHECK(pair_qr_box->w >= 180.f);
    CHECK(pair_qr_box->h >= 180.f);

    // 3. E2EE Chat zalozka: odeslani zpravy a vykresleni v historii.
    REQUIRE(app_ptr->sendMessageToSelfNotesForTest("První šifrovaná zpráva v headless testu").ok());
    app_ptr->setActiveMainTabForTest(1);
    REQUIRE(host->frame());
    CHECK(app_ptr->renderedMessageCount() == 1);
    CHECK(host->lastBox("conv_list_panel").has_value());
    CHECK(host->lastBox("chat_view_panel").has_value());
    CHECK(host->lastBox("send_message_btn").has_value());

    // 4. Kontakty a QR pozvanky: vytvoreni pozvanky vykresli invite_qr_canvas pres qrCodeWidget.
    REQUIRE(app_ptr->createInviteForTest("Alice").ok());
    CHECK(!app_ptr->createdInviteCode().empty());
    app_ptr->setActiveMainTabForTest(2);
    REQUIRE(host->frame());
    const auto inv_qr_box = host->lastBox("invite_qr_canvas");
    REQUIRE(inv_qr_box.has_value());
    CHECK(inv_qr_box->w >= 180.f);

    // 5. Zapisniky, Pripominky a Nastaveni (vcetne tlacitka Otevrit TOTP trezor).
    app_ptr->setActiveMainTabForTest(3);
    REQUIRE(host->frame());
    CHECK(host->lastBox("save_scratchpad_btn").has_value());

    app_ptr->setActiveMainTabForTest(4);
    REQUIRE(host->frame());
    CHECK(host->lastBox("create_reminder_btn").has_value());

    app_ptr->setActiveMainTabForTest(5);
    REQUIRE(host->frame());
    CHECK(host->lastBox("settings_open_totp_btn").has_value());
    CHECK(host->lastBox("export_apbackup_btn").has_value());

    const auto stats = host->close();
    CHECK(stats.textures == 0);
    CHECK(stats.targets == 0);
}

TEST_CASE("apchat_gui: TotpHelperApp bezokenne odkrokovani (PIN, zive kody, chranena schranka, Multi-QR qrCodeWidget) a bez-tajemstvi --ipc-stdio") {
    TempGuiDir tmp("totp");
    const std::string vault_file = (tmp.path / "test.totp.vault").string();

    apchat::totp_helper::TotpHelperConfig cfg;
    cfg.vault_path                             = vault_file;
    cfg.vault_options.allow_fast_kdf_for_tests = true;
    cfg.vault_options.pin_kdf_iterations       = 1000;
    cfg.initial_theme                          = ithaca::gui::ThemeId::TerracottaDark;

    apchat::totp_helper::TotpHelperApp* app_ptr = nullptr;

    ithaca::gui::AppSpec spec;
    spec.app_id          = "apchat-totp-helper-test";
    spec.title           = "TOTP Helper Headless Test";
    spec.width           = 920;
    spec.height          = 640;
    spec.headless        = true;
    spec.remember_window = false;
    spec.config_dir      = (tmp.path / "gui_cfg").string();
    spec.theme           = ithaca::gui::ThemeId::TerracottaDark;

    auto host_res = ithaca::gui::AppHost::open(
        spec,
        [&](ithaca::gui::AppServices& services) -> std::unique_ptr<ithaca::view::IApp> {
            auto app = std::make_unique<apchat::totp_helper::TotpHelperApp>(services, cfg);
            app_ptr  = app.get();
            return app;
        });
    REQUIRE(host_res.ok());
    auto host = std::move(host_res.value());
    REQUIRE(app_ptr != nullptr);

    // 1. Pocatecni stav: trezor neexistuje a je uzamcen -> formular vytvoreni PINu.
    REQUIRE(host->frame());
    CHECK_FALSE(app_ptr->isVaultUnlocked());
    CHECK(host->lastBox("create_vault_btn").has_value());

    // 2. Vytvoreni trezoru PINem a pridani testovaciho otpauth:// uctu (example.test).
    REQUIRE(app_ptr->createVaultWithPinForTest("123456").ok());
    CHECK(app_ptr->isVaultUnlocked());
    CHECK(app_ptr->vaultFileExists());

    REQUIRE(app_ptr->addOtpAuthUriForTest(
                "otpauth://totp/RelayTest:alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=RelayTest")
                .ok());
    REQUIRE(host->frame());
    CHECK(app_ptr->liveCodeCount() == 1);
    const std::string live_code = app_ptr->firstLiveCode();
    REQUIRE(live_code.size() == 6);

    // Kliknuti na tlacitko Kopirovat (30 s) vlozi 6mistny kod do schranky hostitele.
    const auto copy_box = host->lastBox("copy_code");
    REQUIRE(copy_box.has_value());
    clickBoxCenter(*host, *copy_box);
    CHECK(host->services().clipboardText() == live_code);

    // 3. Multi-QR export vykresli QR kod pres ithaca::view::qrCodeWidget.
    REQUIRE(app_ptr->startMultiQrExportForTest("654321").ok());
    CHECK(app_ptr->multiQrFrameCount() >= 1);
    REQUIRE(host->frame());
    const auto qr_box = host->lastBox("multi_qr_canvas");
    REQUIRE(qr_box.has_value());
    CHECK(qr_box->w >= 200.f);
    CHECK(qr_box->h >= 200.f);

    // 4. Ostatni zalozky a uzamceni klikem na tlacitko Zamknout trezor.
    app_ptr->setActiveTabForTest(1);
    REQUIRE(host->frame());
    CHECK(host->lastBox("add_uri_btn").has_value());

    app_ptr->setActiveTabForTest(2);
    REQUIRE(host->frame());
    CHECK(host->lastBox("export_aptotp_btn").has_value());

    const auto lock_box = host->lastBox("lock_vault");
    REQUIRE(lock_box.has_value());
    clickBoxCenter(*host, *lock_box);
    CHECK_FALSE(app_ptr->isVaultUnlocked());

    const auto stats = host->close();
    CHECK(stats.textures == 0);
    CHECK(stats.targets == 0);

    // 5. Overeni bez-tajemstvi --ipc-stdio protokolu (handleTotpIpcLine).
    apchat::totp::TotpVault ipc_vault(vault_file, cfg.vault_options);
    REQUIRE(ipc_vault.unlockWithPinNow("123456").ok());

    const Json st_j = Json::parse(apchat::totp_helper::handleTotpIpcLine(ipc_vault, vault_file, R"({"cmd":"status","id":7})"));
    CHECK(st_j["ok"].get<bool>() == true);
    CHECK(st_j["id"].get<int>() == 7);
    CHECK(st_j["exists"].get<bool>() == true);
    CHECK(st_j["unlocked"].get<bool>() == true);
    CHECK(st_j["entry_count"].get<size_t>() == 1);
    CHECK_FALSE(st_j.contains("secret"));
    CHECK_FALSE(st_j.contains("codes"));

    // Vypocteme aktualni 6mistny kod a overime verify_code pres IPC.
    auto entries = ipc_vault.listEntries();
    REQUIRE(entries.ok());
    REQUIRE(entries.value().size() == 1);
    const uint64_t now_sec = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    auto current_code = ipc_vault.generateCode(entries.value()[0].id, now_sec);
    REQUIRE(current_code.ok());

    const std::string ver_req = Json{
        {"cmd", "verify_code"},
        {"code", current_code.value()},
        {"entry_id", ""},
    }.dump();
    const Json ver_ok = Json::parse(apchat::totp_helper::handleTotpIpcLine(ipc_vault, vault_file, ver_req));
    CHECK(ver_ok["ok"].get<bool>() == true);
    CHECK(ver_ok["matched"].get<bool>() == true);

    // Zakazane prikazy a zakazana pole (PIN, otpauth://, now_sec, list_codes) MUSI byt odmitnuty!
    const Json bad_pin = Json::parse(
        apchat::totp_helper::handleTotpIpcLine(ipc_vault, vault_file, R"({"cmd":"unlock","pin":"123456"})"));
    CHECK(bad_pin["ok"].get<bool>() == false);

    const Json bad_uri = Json::parse(
        apchat::totp_helper::handleTotpIpcLine(ipc_vault, vault_file, R"({"cmd":"add_uri","uri":"otpauth://totp/X:a@example.test?secret=JBSWY3DPEHPK3PXP"})"));
    CHECK(bad_uri["ok"].get<bool>() == false);

    const Json bad_now = Json::parse(
        apchat::totp_helper::handleTotpIpcLine(ipc_vault, vault_file, R"({"cmd":"verify_code","code":"000000","now_sec":12345})"));
    CHECK(bad_now["ok"].get<bool>() == false);

    const Json bad_list = Json::parse(
        apchat::totp_helper::handleTotpIpcLine(ipc_vault, vault_file, R"({"cmd":"list_codes"})"));
    CHECK(bad_list["ok"].get<bool>() == false);

    // Zamknuti pres IPC.
    const Json lock_j = Json::parse(apchat::totp_helper::handleTotpIpcLine(ipc_vault, vault_file, R"({"cmd":"lock"})"));
    CHECK(lock_j["ok"].get<bool>() == true);
    CHECK(lock_j["unlocked"].get<bool>() == false);
    CHECK_FALSE(ipc_vault.isUnlocked());
}
