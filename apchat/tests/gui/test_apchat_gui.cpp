// @component apchat-tests
// @purpose   Bezokenni C++20 UI testy (ithaca::gui::AppHost, spec.headless = true) pro ChatGuiApp (Varianta 2 UX, 6 stavu brany vcetne MITM DangerLocked, 4-krokovy First-Run pruvodce, 2-radkovy composer, QR kamera pozvanek, Pisu sam sobe, CS/EN) i izolovany TotpHelperApp (PlatformVaultKeyPort/test, kamera QR otpauth:// + Multi-QR 1..N, 90s auto-lock, FileLock H-13, uzke --ipc-stdio).
// @depends   core, io, gui, view, ap_device, apchat-app, apchat-totp-helper
// @thread    test
#include "chat_gui_app.h"
#include "totp_helper_app.h"

#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>
#include <ithaca/io/image.h>
#include <ithaca/view/input.h>
#include <ithaca/view/qr_code.h>

#include <doctest.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;
using Json = nlohmann::json;

namespace {

std::atomic<uint64_t> g_gui_tmp_seq{1};

struct TempGuiDir {
    fs::path path;
    explicit TempGuiDir(const char* tag) {
        const auto now    = std::chrono::steady_clock::now().time_since_epoch().count();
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

[[maybe_unused]] void clickBoxCenter(ithaca::gui::AppHost& host, const ithaca::view::Box& box) {
    host.injectMouseMove({box.cx(), box.cy()});
    REQUIRE(host.frame());
    host.injectMouseButton(ithaca::view::MouseLeft, true);
    REQUIRE(host.frame());
    host.injectMouseButton(ithaca::view::MouseLeft, false);
    REQUIRE(host.frame());
}

ithaca::io::Image rasterizeQrRgba(std::string_view payload, int img_size = 360) {
    auto qr_res = ithaca::view::encodeQrCode(payload, ithaca::view::QrEcc::Medium);
    REQUIRE(qr_res.ok());
    const auto& qr = qr_res.value();
    ithaca::io::Image img = ithaca::io::makeImage(img_size, img_size, ithaca::io::PixelFormat::Rgba8);
    const double quiet = 4.0;
    const double total = static_cast<double>(qr.size) + 2.0 * quiet;
    for (int y = 0; y < img_size; ++y) {
        for (int x = 0; x < img_size; ++x) {
            const int mx = static_cast<int>(std::floor((static_cast<double>(x) / img_size) * total - quiet));
            const int my = static_cast<int>(std::floor((static_cast<double>(y) / img_size) * total - quiet));
            const bool dark = (mx >= 0 && mx < qr.size && my >= 0 && my < qr.size) && qr.module(mx, my);
            const uint8_t lum = dark ? 20u : 238u;
            const size_t idx = static_cast<size_t>((y * img_size + x) * 4);
            img.pixels[idx + 0] = lum;
            img.pixels[idx + 1] = lum;
            img.pixels[idx + 2] = lum;
            img.pixels[idx + 3] = 255u;
        }
    }
    return img;
}

}  // namespace

TEST_CASE("apchat_gui: ChatGuiApp Varianta 2 (First-Run 4-krokovy gate bez zalozky Pruvodce, MITM DangerLocked, 2-radkovy composer, QR kamera pozvanek, Pisu sam sobe, Nastaveni reset a CS/EN)") {
    TempGuiDir tmp("chat");

    apchat::app::ChatGuiConfig cfg;
    cfg.profile_dir         = (tmp.path / "profile").string();
    cfg.store_dir           = (tmp.path / "store").string();
    cfg.primary_relay       = "relay.example.test:443";
    cfg.device_name         = "TestDesktop";
    cfg.no_connect          = true;
    cfg.fast_kdf_in_tests   = true;
    cfg.allow_software_keys = true;
    cfg.initial_theme       = ithaca::gui::ThemeId::TerracottaDark;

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

    // 1. Vsech 6 stavu GatewayState + nezaviratelny DangerLocked pri PinMismatchMitm!
    const ithaca::ap::device::GatewayState states[6] = {
        ithaca::ap::device::GatewayState::Unconfigured,
        ithaca::ap::device::GatewayState::Connecting,
        ithaca::ap::device::GatewayState::ConnectedPrimary,
        ithaca::ap::device::GatewayState::ConnectedSecondary,
        ithaca::ap::device::GatewayState::OfflineRetrying,
        ithaca::ap::device::GatewayState::PinMismatchMitm,
    };
    for (const auto st : states) {
        app_ptr->overrideGatewayState(st);
        REQUIRE(host->frame());
        CHECK(host->lastBox("gateway_banner/bg").has_value());
    }
    CHECK(app_ptr->effectiveGatewayState() == ithaca::ap::device::GatewayState::PinMismatchMitm);
    CHECK(host->lastBox("gateway_banner/action").has_value());
    CHECK_FALSE(host->lastBox("gateway_banner/close").has_value());
    app_ptr->overrideGatewayState(ithaca::ap::device::GatewayState::ConnectedPrimary);

    // 2. First-Run 4-krokovy gate (M-46): neregistrovane zarizeni je primo v pruvodci (kroky 1..4).
    CHECK_FALSE(app_ptr->isDeviceConfigured());
    CHECK(app_ptr->isWizardOpen());
    app_ptr->selectWizardStep(0);
    REQUIRE(host->frame());
    CHECK(host->lastBox("first_run_steps").has_value());
    CHECK(host->lastBox("wizard_verify_connect_btn").has_value());

    app_ptr->selectWizardStep(1);
    app_ptr->selectWizardAccountMode(0);
    REQUIRE(host->frame());
    CHECK(host->lastBox("wizard_open_totp_btn").has_value());

    app_ptr->setTotpVaultStatusSnapshot(true, true);
    app_ptr->setWizardAccountVerified(true);
    app_ptr->selectWizardStep(2);
    REQUIRE(host->frame());
    CHECK(host->lastBox("wiz_autofill_totp_btn").has_value());

    app_ptr->selectWizardStep(3);
    REQUIRE(host->frame());
    CHECK(host->lastBox("wizard_finish_btn").has_value());

    // 3. Prepnnuti do nastaveneho rezimu: zadna zalozka Pruvodce, 4 sekce (Chaty, Kontakty, Zapisniky, Nastaveni).
    app_ptr->setDeviceConfiguredState(true);
    app_ptr->selectMainTab(0);
    REQUIRE(app_ptr->sendTextToSelfNotes("První šifrovaná zpráva v headless testu").ok());
    REQUIRE(host->frame());
    CHECK(app_ptr->renderedMessageCount() == 1);
    CHECK(host->lastBox("conv_list_panel").has_value());
    CHECK(host->lastBox("chat_view_panel").has_value());
    CHECK(host->lastBox("send_message_btn").has_value());

    // 2-radkovy composer: prazdne odeslani posle pouze Read Receipt (0 novych bublin!), dvojity Enter odesle zpravu.
    const size_t before_msgs = app_ptr->renderedMessageCount();
    app_ptr->setComposerText("");
    app_ptr->submitComposerAction();
    CHECK(app_ptr->renderedMessageCount() == before_msgs);
    app_ptr->setComposerText("Druhá zpráva přes dvojitý Enter\n\n");
    REQUIRE(host->frame());
    CHECK(app_ptr->renderedMessageCount() == before_msgs + 1);

    // 4. Kontakty + kanonicka QR pozvanka apchat://invite/v2/<41-zn.> + synteticky sken z kamery!
    REQUIRE(app_ptr->generateInvite("Alice").ok());
    CHECK(!app_ptr->createdInviteCode().empty());
    CHECK(app_ptr->createdInviteUri().rfind("apchat://invite/v2/", 0) == 0);
    app_ptr->selectMainTab(1);
    REQUIRE(host->frame());
    const auto inv_qr_box = host->lastBox("invite_qr_canvas");
    REQUIRE(inv_qr_box.has_value());
    CHECK(inv_qr_box->w >= 180.f);

    app_ptr->openSyntheticContactCamera();
    const auto cam_img = rasterizeQrRgba(app_ptr->createdInviteUri());
    CHECK(app_ptr->feedContactCameraRgbaFrame(cam_img).ok());

    // 5. Pisu sam sobe / Sdilene zapisniky.
    app_ptr->selectMainTab(2);
    REQUIRE(host->frame());
    CHECK(host->lastBox("save_scratchpad_btn").has_value());

    // 6. Nastaveni + overeni resetu do root kategorie pri odchodu/navratu + anglicka lokalizace (L-28).
    app_ptr->selectMainTab(3);
    app_ptr->selectSettingsCategory(4);
    REQUIRE(host->frame());
    CHECK(host->lastBox("export_apbackup_btn").has_value());

    app_ptr->selectMainTab(0);
    app_ptr->selectMainTab(3);
    CHECK(app_ptr->settingsCategory() == 0);
    app_ptr->setLanguage("en");
    REQUIRE(host->frame());
    CHECK(app_ptr->language() == "en");
    CHECK(host->lastBox("settings_open_totp_btn").has_value());

    app_ptr->waitBackgroundTasks();
    const auto stats = host->close();
    CHECK(stats.textures == 0);
    CHECK(stats.targets == 0);
}

TEST_CASE("apchat_gui: TotpHelperApp (PIN + test VaultOptions, zive skenovani otpauth:// i Multi-QR z kamery, 90s auto-lock, FileLock H-13 a uzke --ipc-stdio)") {
    TempGuiDir tmp("totp");
    const std::string vault_file = (tmp.path / "test.totp.vault").string();

    // H-13: Single-instance FileLock na slozce trezoru zabrani soubeznym instancim.
    {
        auto lock1 = apchat::totp_helper::acquireTotpInstanceLock(vault_file);
        REQUIRE(lock1.ok());
        auto lock2 = apchat::totp_helper::acquireTotpInstanceLock(vault_file);
        CHECK_FALSE(lock2.ok());
    }

    apchat::totp_helper::TotpHelperConfig cfg;
    cfg.vault_path                             = vault_file;
    cfg.vault_options.allow_fast_kdf_for_tests = true;
    cfg.vault_options.allow_pin_only_for_tests = true;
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

    // 1. Pocatecni stav: trezor neexistuje -> tlacitko zalozeni.
    REQUIRE(host->frame());
    CHECK_FALSE(app_ptr->isVaultUnlocked());
    CHECK(host->lastBox("create_vault_btn").has_value());

    // 2. Vytvoreni trezoru PINem a zive naskenovani otpauth:// QR kodu pres kameru!
    REQUIRE(app_ptr->createVaultWithPin("123456").ok());
    CHECK(app_ptr->isVaultUnlocked());
    CHECK(app_ptr->vaultFileExists());

    app_ptr->openSyntheticCamera(1);
    CHECK(app_ptr->isCameraOpen());
    const auto otp_qr_img = rasterizeQrRgba(
        "otpauth://totp/RelayTest:alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=RelayTest");
    REQUIRE(app_ptr->feedCameraRgbaFrame(otp_qr_img).ok());
    CHECK_FALSE(app_ptr->isCameraOpen());  // Po nacteni 1 otpauth:// QR se kamera okamzite zavre!

    REQUIRE(host->frame());
    CHECK(app_ptr->liveCodeCount() == 1);
    const std::string live_code = app_ptr->firstLiveCode();
    REQUIRE(live_code.size() == 6);

    // 3. Multi-QR export a 90s auto-lock (M-45).
    REQUIRE(app_ptr->startMultiQrExport("654321").ok());
    CHECK(app_ptr->multiQrFrameCount() >= 1);
    REQUIRE(host->frame());
    const auto qr_box = host->lastBox("multi_qr_canvas");
    REQUIRE(qr_box.has_value());
    CHECK(qr_box->w >= 180.f);

    app_ptr->simulateInactivityMs(95000);
    REQUIRE(host->frame());
    CHECK_FALSE(app_ptr->isVaultUnlocked());

    REQUIRE(app_ptr->unlockVaultWithPin("123456").ok());
    CHECK(app_ptr->isVaultUnlocked());
    app_ptr->simulateWindowMinimized();
    CHECK_FALSE(app_ptr->isVaultUnlocked());

    const auto stats = host->close();
    CHECK(stats.textures == 0);
    CHECK(stats.targets == 0);

    // 4. Overeni bez-tajemstvi --ipc-stdio protokolu (autofill_code vrati pouze 6mistny kod, NULA seedu!).
    apchat::totp::TotpVault ipc_vault(vault_file, cfg.vault_options);
    REQUIRE(ipc_vault.unlockWithPinNow("123456").ok());

    const Json st_j = Json::parse(apchat::totp_helper::handleTotpIpcLine(
        ipc_vault, vault_file, R"({"cmd":"status","id":7})"));
    CHECK(st_j["ok"].get<bool>() == true);
    CHECK(st_j["initialized"].get<bool>() == true);
    CHECK(st_j["unlocked"].get<bool>() == true);
    CHECK_FALSE(st_j.contains("secret"));

    const Json af_j = Json::parse(apchat::totp_helper::handleTotpIpcLine(
        ipc_vault, vault_file, R"({"cmd":"autofill_code","host":"RelayTest","account":"alice@example.test","id":8})"));
    CHECK(af_j["ok"].get<bool>() == true);
    CHECK(af_j["code"].get<std::string>().size() == 6);
    CHECK_FALSE(af_j.contains("secret"));
}
