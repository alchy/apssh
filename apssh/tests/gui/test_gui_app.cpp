// @component apssh_gui-tests
// @purpose   Bezokenni C++ UI testy apssh_gui nad ithaca::gui::AppHost (spec.headless = true): zalozky, motivy a ochrana obrazovky, 6stavovy diagnosticky pruh vcetne nezaviratelneho MITM DangerLocked, R1/R2 pruvodce se stepHeader a QR kodem, platno mapy cest, terminal exec s nulovanim input_password a sprava AccessService.
// @depends   apssh_gui, apssh_access, apssh_ssh, gui, view, ap_device
// @thread    gui
#include <doctest.h>

#include <ithaca/ap/device/device.h>
#include <ithaca/apssh/gui/gui_app.h>
#include <ithaca/gui/app.h>
#include <ithaca/gui/theme.h>
#include <ithaca/view/ui.h>

#if defined(APSSH_WITH_SSH)
#  include <ithaca/apssh/access/remote_access.h>
#  include <ithaca/apssh/ssh/byte_stream.h>
#  include <ithaca/apssh/ssh/ssh_client.h>
#endif

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace ithaca;
using namespace ithaca::apssh;
using namespace ithaca::apssh::gui_app;

namespace {

struct TempGuiDir {
    std::filesystem::path path;

    explicit TempGuiDir(const char* tag) {
        static std::atomic<uint64_t> seq{1};
        const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() /
               (std::string("apssh_gui_test_") + tag + "_" + std::to_string(ticks) + "_" +
                std::to_string(seq.fetch_add(1)));
        std::error_code ec;
        std::filesystem::create_directories(path, ec);
    }

    ~TempGuiDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

struct GuiHarness {
    TempGuiDir                          dir;
    std::unique_ptr<ap::device::Device> device;
    std::unique_ptr<GuiController>      controller;
    std::unique_ptr<gui::AppHost>       host;
    ApsshGuiApp*                        app = nullptr;

    explicit GuiHarness(const char* tag) : dir(tag) {
        ap::device::Device::Options dev_opts;
        dev_opts.directory = (dir.path / "profile").generic_string();
        dev_opts.default_realm = "apssh";
        auto dev_res = ap::device::Device::open(std::move(dev_opts));
        REQUIRE_MESSAGE(dev_res.ok(), errorText(dev_res.error()));
        device = dev_res.take();

        GuiController::Options ctrl_opts;
        ctrl_opts.auto_connect = false;
        auto ctrl_res = GuiController::open(*device, std::move(ctrl_opts));
        REQUIRE_MESSAGE(ctrl_res.ok(), errorText(ctrl_res.error()));
        controller = ctrl_res.take();

        gui::AppSpec spec = defaultGuiAppSpec((dir.path / "gui_cfg").generic_string());
        spec.headless = true;
        spec.remember_window = false;

        GuiController* raw_ctrl = controller.get();
        auto host_res = gui::AppHost::open(spec, [this, raw_ctrl](gui::AppServices& services) {
            auto created = std::make_unique<ApsshGuiApp>(services, *raw_ctrl);
            app = created.get();
            return created;
        });
        REQUIRE_MESSAGE(host_res.ok(), errorText(host_res.error()));
        host = host_res.take();
        REQUIRE(app != nullptr);
    }

    ~GuiHarness() {
        if (host != nullptr) {
            (void)host->close();
            host.reset();
        }
        if (controller != nullptr) {
            controller->shutdown();
            controller.reset();
        }
        device.reset();
    }

    void pumpFrames(int count = 2) {
        for (int i = 0; i < count; ++i) {
            REQUIRE(host->frame());
        }
    }

    void clickAt(view::Vec pt) {
        host->injectMouseMove(pt);
        REQUIRE(host->frame());
        host->injectMouseButton(view::MouseLeft, true);
        REQUIRE(host->frame());
        host->injectMouseButton(view::MouseLeft, false);
        REQUIRE(host->frame());
        REQUIRE(host->frame());
    }

    void clickWidget(const std::string& id) {
        const std::optional<view::Box> box = host->lastBox(id);
        REQUIRE_MESSAGE(box.has_value(), ("Widget nebyl nalezen: " + id).c_str());
        clickAt(box->center());
    }
};

}  // namespace

TEST_CASE("gui_app: vychozi motiv NocturnoDark, prepinani vsech 8 klidnych motivu, ochrana obrazovky a zalozky") {
    const gui::AppSpec default_spec = defaultGuiAppSpec();
    CHECK(default_spec.theme == gui::ThemeId::NocturnoDark);
#if defined(APSSH_ENABLE_TEST_HOOKS)
    CHECK(default_spec.allow_test_capture_hooks);
#else
    CHECK_FALSE(default_spec.allow_test_capture_hooks);
#endif

    GuiHarness h("themes_tabs");
    h.pumpFrames(2);
    CHECK(gui::currentTheme() == gui::ThemeId::NocturnoDark);
    CHECK(h.app->selectedTheme() == gui::ThemeId::NocturnoDark);
    CHECK(h.app->activeTab() == GuiTab::Wizard);

    // Rychly prepinac motivu v hlavicce prepne NocturnoDark -> NocturnoLight.
    h.clickWidget("quick_theme_toggle");
    CHECK(gui::currentTheme() == gui::ThemeId::NocturnoLight);
    CHECK_FALSE(gui::isDarkTheme());

    // Vsech 8 klidnych tmavych a svetlych motivu se bez chyby aplikuje a vykresli.
    for (gui::ThemeId theme : kCalmThemes) {
        h.app->selectTheme(theme);
        h.pumpFrames(2);
        CHECK(gui::currentTheme() == theme);
    }
    h.app->selectTheme(gui::ThemeId::NocturnoDark);
    h.pumpFrames(2);

    // Prepinac ochrany proti snimani obrazovky (v headless rezimu OS vrati false, stav predvolby plati).
    CHECK_FALSE(h.app->screenCaptureProtected());
    h.clickWidget("quick_capture_shield");
    CHECK(h.app->screenCaptureProtected());

    // Prepinani vsech 6 zalozek kliknutim v liste main_tabs.
    const GuiTab expected_tabs[6] = {
        GuiTab::Wizard,
        GuiTab::Devices,
        GuiTab::RouteMap,
        GuiTab::Terminal,
        GuiTab::AccessService,
        GuiTab::Settings,
    };
    for (int idx = 0; idx < 6; ++idx) {
        h.clickWidget("main_tabs/" + std::to_string(idx));
        CHECK(h.app->activeTab() == expected_tabs[idx]);
    }
}

TEST_CASE("gui_app: 6stavovy diagnosticky pruh vcetne nezaviratelneho DangerLocked pri PinMismatchMitm") {
    GuiHarness h("diagnostic_banner");
    h.pumpFrames(2);

    // 1. ConnectedPrimary je zaviratelny (ma tlacitko close).
    h.controller->setGatewayStateOverride(ap::device::GatewayState::ConnectedPrimary);
    h.pumpFrames(2);
    CHECK(h.host->lastBox("gateway_banner/bg").has_value());
    REQUIRE(h.host->lastBox("gateway_banner/close").has_value());
    h.clickWidget("gateway_banner/close");
    CHECK_FALSE(h.host->lastBox("gateway_banner/bg").has_value());

    // 2. Ostatni stavy se vykresli bez chyby.
    for (ap::device::GatewayState st : {
             ap::device::GatewayState::Unconfigured,
             ap::device::GatewayState::Connecting,
             ap::device::GatewayState::ConnectedSecondary,
             ap::device::GatewayState::OfflineRetrying,
         }) {
        h.controller->setGatewayStateOverride(st);
        h.pumpFrames(2);
        CHECK(h.host->lastBox("gateway_banner/bg").has_value());
    }

    // 3. PinMismatchMitm MUSI vykreslit DangerLocked a NIKDY nesmi mit zaviraci tlacitko!
    h.controller->setGatewayStateOverride(ap::device::GatewayState::PinMismatchMitm);
    h.pumpFrames(2);
    const std::optional<view::Box> mitm_bg = h.host->lastBox("gateway_banner/bg");
    REQUIRE(mitm_bg.has_value());
    CHECK(mitm_bg->w > 200.f);
    CHECK(mitm_bg->h > 24.f);
    CHECK_FALSE(h.host->lastBox("gateway_banner/close").has_value());
    REQUIRE(h.host->lastBox("gateway_banner/action").has_value());

    // Kliknuti na akcni tlacitko MITM banneru presmeruje na Nastaveni, ale banner zustava viditelny!
    h.clickWidget("gateway_banner/action");
    CHECK(h.app->activeTab() == GuiTab::Settings);
    CHECK(h.host->lastBox("gateway_banner/bg").has_value());
    CHECK_FALSE(h.host->lastBox("gateway_banner/close").has_value());
}

TEST_CASE("gui_app: First-Run R1/R2 pruvodce se stepHeader a QR kodem qrCodeWidget") {
    GuiHarness h("wizard_r1_r2");
    h.app->setActiveTab(GuiTab::Wizard);
    h.pumpFrames(2);

    // Ukazatel kroku stepHeader i QR kod qrCodeWidget jsou vykreslene s platnymi rozmery.
    const std::optional<view::Box> steps_box = h.host->lastBox("wizard_steps");
    const std::optional<view::Box> qr_box = h.host->lastBox("wizard_qr");
    REQUIRE(steps_box.has_value());
    REQUIRE(qr_box.has_value());
    CHECK(steps_box->w > 300.f);
    CHECK(qr_box->w >= 96.f);
    CHECK(qr_box->h >= 96.f);

    // Krok 1: ulozeni vychozi adresy relay.example.test posune pruvodce na krok 2 (index 1).
    CHECK(h.app->wizardStep() == 0);
    REQUIRE(h.host->lastBox("wizard_relay").has_value());
    CHECK(h.controller->saveGatewaySettings("relay.example.test", "Pracovni-Mac", "apssh").ok());
    h.app->setWizardStep(1);
    h.pumpFrames(2);
    CHECK(h.device->status().settings.relay == "relay.example.test");
    CHECK(h.device->status().settings.name == "Pracovni-Mac");

    // Prepnuti R1 <-> R2 a pruchod vsech kroku pruvodce 0..3 s vykreslenym QR kodem.
    h.app->setWizardMode(WizardMode::PairDeviceR2);
    for (int step = 0; step < 4; ++step) {
        h.app->setWizardStep(step);
        h.pumpFrames(2);
        CHECK(h.host->lastBox("wizard_steps").has_value());
        CHECK(h.host->lastBox("wizard_qr").has_value());
    }

    // V kroku 4 tlacitko wizard_go_devices prepne na zalozku Zarizeni.
    h.clickWidget("wizard_go_devices");
    CHECK(h.app->activeTab() == GuiTab::Devices);
}

TEST_CASE("gui_app: prehled zarizeni, platno mapy cest (P2P + relay + RTT ms) a nulovani hesla v terminalu") {
    GuiHarness h("routes_and_terminal");

    ap::device::DeviceRecord local_dev;
    local_dev.device_id = h.device->status().device_id;
    local_dev.name = "MacBook-Pro";
    local_dev.this_device = true;
    local_dev.online = true;

    ap::device::DeviceRecord p2p_dev;
    p2p_dev.device_id.fill(0x22);
    p2p_dev.name = "Server-Praha";
    p2p_dev.this_device = false;
    p2p_dev.online = true;

    ap::device::DeviceRecord relay_dev;
    relay_dev.device_id.fill(0x33);
    relay_dev.name = "Stanice-Brno";
    relay_dev.this_device = false;
    relay_dev.online = true;

    RoutePeerSnapshot rt_local;
    rt_local.device_id = local_dev.device_id;
    rt_local.name = local_dev.name;
    rt_local.this_device = true;
    rt_local.online = true;

    RoutePeerSnapshot rt_p2p;
    rt_p2p.device_id = p2p_dev.device_id;
    rt_p2p.name = p2p_dev.name;
    rt_p2p.online = true;
    rt_p2p.path = "direct";
    rt_p2p.endpoint = "198.51.100.25:41820";
    rt_p2p.rtt_ms = 5;

    RoutePeerSnapshot rt_relay;
    rt_relay.device_id = relay_dev.device_id;
    rt_relay.name = relay_dev.name;
    rt_relay.online = true;
    rt_relay.path = "relay";
    rt_relay.rtt_ms = 24;
    net::RouteHop hop1;
    hop1.ttl = 1;
    hop1.rtt_ms = 2;
    rt_relay.relay_hops.push_back(hop1);

    h.controller->setSimulatedPeers({local_dev, p2p_dev, relay_dev}, {rt_local, rt_p2p, rt_relay});

    // 1. Platno mapy cest vykresli lokalni uzel, relay, P2P i relay spojnice s RTT ms.
    h.app->setActiveTab(GuiTab::RouteMap);
    h.pumpFrames(2);
    const std::optional<view::Box> canvas_box = h.host->lastBox("route_canvas");
    REQUIRE(canvas_box.has_value());
    CHECK(canvas_box->w > 400.f);
    CHECK(canvas_box->h > 200.f);
    REQUIRE(h.host->lastBox("route_refresh").has_value());

    // 2. Prehled zarizeni vykresli tabulku a tlacitko Terminal prepne na zalozku Terminal.
    h.app->setActiveTab(GuiTab::Devices);
    h.pumpFrames(2);
    h.clickWidget("1/open_term");
    CHECK(h.app->activeTab() == GuiTab::Terminal);

    // 3. Terminal: pole input_password se po odeslani prikazu okamzite vynuluje (presun do SecretBytes).
    h.pumpFrames(2);
    REQUIRE(h.host->lastBox("exec_command").has_value());
    REQUIRE(h.host->lastBox("input_password").has_value());
    REQUIRE(h.host->lastBox("exec_run").has_value());
    REQUIRE(h.host->lastBox("terminal_output_panel").has_value());

    h.app->setExecCommandInput("hostname");
    h.app->setExecPasswordInput("velmi-tajne-heslo-987");
    CHECK_FALSE(h.app->execPasswordInputForTest().empty());

    h.clickWidget("exec_run");
    CHECK(h.app->execPasswordInputForTest().empty());
    CHECK_FALSE(h.controller->snapshot().terminal.lines.empty());
}

#if defined(APSSH_WITH_SSH)
TEST_CASE("gui_app: sprava prichozi AccessService - nastaveni hesla, allow_exec a okamzite odvolani grantu v UI") {
    GuiHarness h("access_service_ui");
    h.app->setActiveTab(GuiTab::AccessService);
    h.pumpFrames(2);

    // Vychozi stav: allow_exec je vypnuto a heslo neni nastavene.
    GuiSnapshot snap = h.controller->snapshot();
    REQUIRE(snap.access.available);
    CHECK_FALSE(snap.access.allow_exec);
    CHECK_FALSE(snap.access.password_set);

    // Bez nastaveneho hesla nelze zapnout allow_exec.
    CHECK_FALSE(h.controller->setAllowExec(true).ok());

    // Nastavime pristupove heslo (6+ znaku) a zapneme allow_exec prepinacem primo v UI.
    const std::string local_pw = "pristup-heslo-123";
    crypto::SecretBytes pw_secret(
        crypto::ByteView(reinterpret_cast<const uint8_t*>(local_pw.data()), local_pw.size()));
    REQUIRE(h.controller->setLocalAccessPassword(std::move(pw_secret)));
    h.pumpFrames(2);
    CHECK(h.controller->snapshot().access.password_set);

    h.clickWidget("allow_exec_toggle");
    CHECK(h.controller->snapshot().access.allow_exec);

    // Vytvorime skutecne povoleni (grant) pripojenim SSH klienta pres in-memory stream do AccessService.
    access::AccessService* svc = h.controller->accessService();
    REQUIRE(svc != nullptr);

    ap::secure::DeviceId caller_id{};
    caller_id.fill(0x7E);
    ssh::MemoryStreamPair stream_pair = ssh::memoryStreamPair(1u << 17);
    REQUIRE(svc->serveStream(std::move(stream_pair.second), caller_id).ok());

    ssh::ClientConfig client_cfg;
    client_cfg.peer_device_id = h.device->status().device_id;
    client_cfg.session_id.fill(0x31);
    client_cfg.timeout_ms = 10000;
    client_cfg.password = [local_pw](const ssh::PasswordRequest&) -> std::optional<crypto::SecretBytes> {
        return crypto::SecretBytes(
            crypto::ByteView(reinterpret_cast<const uint8_t*>(local_pw.data()), local_pw.size()));
    };
    auto ssh_client = ssh::ClientConnection::open(*stream_pair.first, std::move(client_cfg));
    REQUIRE_MESSAGE(ssh_client.ok(), errorText(ssh_client.error()));
    ssh_client.value()->close();

    // V UI se nyni zobrazuje grant v tabulce grants_table s tlacitkem Odvolat.
    h.pumpFrames(3);
    REQUIRE(h.controller->snapshot().access.grants.size() == 1);
    REQUIRE(h.host->lastBox("0/revoke_grant").has_value());

    // Klikneme na Odvolat primo v tabulce UI -> grant je okamzite zrusen!
    h.clickWidget("0/revoke_grant");
    CHECK(h.controller->snapshot().access.grants.empty());
}
#endif
