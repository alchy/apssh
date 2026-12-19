// @component apssh_local_ui-tests
// @purpose   Test rozhrani `apssh gui` bez relay: ochrana pozadavku (token, Host, Origin, Sec-Fetch-Site, metody, typ obsahu), hlavicky bezpecnosti, vlozena stranka, snimek a kontrola vstupu akci sluzby.
// @depends   apssh_local_ui
//
// Cely prubeh dvou programu `apssh gui` proti relay (registrace, pridani, zkouska spojeni, prikaz
// s testovacim overovacem) zkousi python/tests/test_gui.py. Obecnou cast weboveho rozhrani
// (LocalUi bez sluzby aplikace) zkousi knihovna (tests/ap/local_ui/test_local_ui.cpp).
#include <doctest.h>

#include "io/io_test_dir.h"

#include <ithaca/ap/device/device.h>
#include <ithaca/apssh/local_ui/apssh_page.h>
#include <ithaca/apssh/local_ui/local_service.h>
#include <ithaca/ap/local_ui/local_ui.h>

#include <memory>
#include <string>
#include <string_view>
#include <utility>

using namespace ithaca;
using namespace ithaca::apssh;
using namespace ithaca::apssh::local_ui;

namespace {

constexpr const char* kToken = "test-token-0123456789abcdef";

struct Fixture {
    test_support::TempDir           dir{"apssh-local-ui"};
    std::unique_ptr<ap::device::Device> device;
    std::unique_ptr<LocalService>   service;
    std::unique_ptr<LocalUi>        ui;
    std::string                     host;

    Fixture() {
        ap::device::Device::Options options;
        options.directory = dir.str();
        Result<std::unique_ptr<ap::device::Device>> opened = ap::device::Device::open(std::move(options));
        REQUIRE_MESSAGE(opened.ok(), errorText(opened.error()));
        device = opened.take();
        Result<std::unique_ptr<LocalService>> created = LocalService::open(*device, {});
        REQUIRE_MESSAGE(created.ok(), errorText(created.error()));
        service = created.take();
        LocalUi::Options ui_options;
        ui_options.token = kToken;
        ui_options.assets = apsshPage().data();
        ui_options.asset_count = apsshPage().size();
        Result<std::unique_ptr<LocalUi>> started = LocalUi::start(*service, ui_options);
        REQUIRE_MESSAGE(started.ok(), errorText(started.error()));
        ui = started.take();
        service->start(false);
        host = "127.0.0.1:" + std::to_string(ui->port());
    }
    ~Fixture() {
        ui->stop();
        service->close();
    }

    HttpRequest request(std::string method, std::string path, std::string body = {}, bool token = true) const {
        HttpRequest out;
        out.method = std::move(method);
        out.path = std::move(path);
        out.target = out.path;
        out.body = std::move(body);
        out.headers.emplace_back("host", host);
        if (token) out.headers.emplace_back("authorization", std::string("Bearer ") + kToken);
        if (out.method == "POST") out.headers.emplace_back("content-type", "application/json");
        return out;
    }

    HttpResponse send(const HttpRequest& request) { return ui->handle(request); }
};

void setHeader(HttpRequest& request, const std::string& name, const std::string& value) {
    for (auto& [key, current] : request.headers) {
        if (key == name) {
            current = value;
            return;
        }
    }
    request.headers.emplace_back(name, value);
}

bool hasError(const HttpResponse& response, std::string_view code) {
    return response.body.find("\"error\":\"" + std::string(code) + "\"") != std::string::npos;
}

}  // namespace

TEST_CASE("local_ui: stranka je vlozena v programu a ma hlavicky bezpecnosti") {
    Fixture fixture;
    for (const char* path : {"/", "/app.css", "/app.js"}) {
        CAPTURE(path);
        REQUIRE(findAsset(path) != nullptr);
        CHECK(findAsset(path)->size > 100);
        const HttpResponse page = fixture.send(fixture.request("GET", path, {}, false));   // stranka bez tokenu
        CHECK(page.status == 200);
        CHECK(page.body.size() == findAsset(path)->size);
    }
    CHECK(findAsset("/index.html") == nullptr);
    CHECK(fixture.send(fixture.request("GET", "/", {}, false)).content_type == "text/html; charset=utf-8");
    CHECK(fixture.send(fixture.request("GET", "/app.js", {}, false)).content_type == "text/javascript; charset=utf-8");
    CHECK(fixture.send(fixture.request("POST", "/")).status == 405);
    CHECK(fixture.send(fixture.request("GET", "/nothing")).status == 404);
    // Stranka nema inline skripty (CSP je zakazuje) ani vnejsi zdroje.
    const std::string html(reinterpret_cast<const char*>(findAsset("/")->data), findAsset("/")->size);
    CHECK(html.find("<script src=\"app.js\"") != std::string::npos);
    CHECK(html.find("http://") == std::string::npos);
    CHECK(html.find("https://") == std::string::npos);
    CHECK(html.find(" onclick=") == std::string::npos);
    // Poradi podle pouziti (docs/gui-flow.md): Pripojeni, Zarizeni, akce, Nastaveni; pruvodce a hlaseni bez dalsich zdroju.
    const std::string script(reinterpret_cast<const char*>(findAsset("/app.js")->data), findAsset("/app.js")->size);
    std::size_t at = script.find("const views = [");
    REQUIRE(at != std::string::npos);
    for (const char* id : {"\"service\"", "\"devices\"", "\"files\"", "\"tunnels\"", "\"sessions\"", "\"incoming\"", "\"map\"", "\"settings\""}) {
        CAPTURE(id);
        const std::size_t next = script.find(std::string("id: ") + id, at);
        REQUIRE(next != std::string::npos);
        at = next;
    }
    for (const char* needle : {"id=\"wizard\"", "id=\"wiz_create\"", "id=\"wiz_reset\"", "id=\"setup_done\"", "id=\"account_reason\"", "apssh shell &lt;device&gt;"}) {
        CAPTURE(needle);
        CHECK(html.find(needle) != std::string::npos);
    }
    CHECK(script.find("account.recreate_warning") != std::string::npos);
    CHECK(script.find("function fix_lost_account()") != std::string::npos);
}

TEST_CASE("local_ui: Host, Origin, Sec-Fetch-Site, token, metody a typ obsahu") {
    Fixture fixture;
    CHECK(fixture.send(fixture.request("GET", "/api/state")).status == 200);

    HttpRequest request = fixture.request("GET", "/api/state");
    setHeader(request, "host", "localhost:" + std::to_string(fixture.ui->port()));
    CHECK(fixture.send(request).status == 200);
    setHeader(request, "host", "LOCALHOST:" + std::to_string(fixture.ui->port()));
    CHECK(fixture.send(request).status == 200);
    setHeader(request, "host", "[::1]:" + std::to_string(fixture.ui->port()));
    CHECK(fixture.send(request).status == 200);
    for (const std::string& host : {std::string("relay.example.org"), std::string("127.0.0.1"), std::string("127.0.0.1:1"),
                                    "evil.example.org:" + std::to_string(fixture.ui->port())}) {
        CAPTURE(host);
        setHeader(request, "host", host);
        const HttpResponse refused = fixture.send(request);
        CHECK(refused.status == 421);
        CHECK(hasError(refused, "host_not_allowed"));
    }
    HttpRequest no_host = fixture.request("GET", "/");
    no_host.headers.erase(no_host.headers.begin());
    CHECK(fixture.send(no_host).status == 421);

    request = fixture.request("GET", "/api/state");
    setHeader(request, "origin", "http://" + fixture.host);
    CHECK(fixture.send(request).status == 200);
    setHeader(request, "origin", "http://evil.example.org");
    CHECK(fixture.send(request).status == 403);
    CHECK(hasError(fixture.send(request), "origin_not_allowed"));
    setHeader(request, "origin", "null");
    CHECK(fixture.send(request).status == 403);

    request = fixture.request("POST", "/api/connect", "{}");
    setHeader(request, "sec-fetch-site", "same-origin");
    CHECK(fixture.send(request).status != 403);
    setHeader(request, "sec-fetch-site", "cross-site");
    CHECK(hasError(fixture.send(request), "cross_site"));
    setHeader(request, "sec-fetch-site", "same-site");
    CHECK(fixture.send(request).status == 403);
    // Prechod na stranku odjinud (spoustec file://) ano; podzdroj, ramec a /api/ odjinud ne.
    request = fixture.request("GET", "/", {}, false);
    setHeader(request, "sec-fetch-site", "cross-site");
    setHeader(request, "sec-fetch-mode", "navigate");
    setHeader(request, "sec-fetch-dest", "document");
    CHECK(fixture.send(request).status == 200);
    setHeader(request, "sec-fetch-dest", "iframe");
    CHECK(hasError(fixture.send(request), "cross_site"));
    request = fixture.request("GET", "/app.js", {}, false);
    setHeader(request, "sec-fetch-site", "cross-site");
    setHeader(request, "sec-fetch-mode", "navigate");
    setHeader(request, "sec-fetch-dest", "document");
    CHECK(hasError(fixture.send(request), "cross_site"));
    request = fixture.request("GET", "/api/state");
    setHeader(request, "sec-fetch-site", "cross-site");
    setHeader(request, "sec-fetch-mode", "navigate");
    setHeader(request, "sec-fetch-dest", "document");
    CHECK(hasError(fixture.send(request), "cross_site"));

    CHECK(hasError(fixture.send(fixture.request("GET", "/api/state", {}, false)), "token_mismatch"));
    request = fixture.request("GET", "/api/state");
    setHeader(request, "authorization", "Bearer wrong-token-0123456789abcd");
    CHECK(fixture.send(request).status == 401);
    request = fixture.request("GET", "/api/state", {}, false);
    request.query = std::string("token=") + kToken;   // token v adrese neplati
    CHECK(fixture.send(request).status == 401);
    CHECK(fixture.send(fixture.request("POST", "/api/connect", "{}", false)).status == 401);

    CHECK(fixture.send(fixture.request("PUT", "/api/connect")).status == 405);
    CHECK(fixture.send(fixture.request("DELETE", "/api/state")).status == 405);
    CHECK(fixture.send(fixture.request("OPTIONS", "/api/connect")).status == 405);
    CHECK(fixture.send(fixture.request("GET", "/api/connect")).status == 405);
    CHECK(fixture.send(fixture.request("GET", "/api/Bad_Name")).status == 404);

    request = fixture.request("POST", "/api/connect", "{}");
    setHeader(request, "content-type", "text/plain");
    CHECK(hasError(fixture.send(request), "json_required"));
    setHeader(request, "content-type", "application/json; charset=utf-8");
    CHECK(fixture.send(request).status != 415);
    CHECK(fixture.send(fixture.request("POST", "/api/nothing", "{}")).status == 404);
    CHECK(hasError(fixture.send(fixture.request("POST", "/api/settings", "[1")), "not_json"));
    CHECK(hasError(fixture.send(fixture.request("POST", "/api/settings", "[1]")), "not_object"));
}

TEST_CASE("local_ui: snimek a kontrola vstupu akci bez relay") {
    Fixture fixture;
    const std::string state = fixture.service->snapshot();
    for (const char* key : {"\"status\":", "\"devices\":", "\"access\":", "\"failure\":null", "\"outcome\":null", "\"tests\":{}", "\"log\":"}) {
        CAPTURE(key);
        CHECK(state.find(key) != std::string::npos);
    }
    CHECK(state.find("\"language\":\"en\"") != std::string::npos);
    CHECK(state.find(std::string("\"available\":") + (LocalService::accessAvailable() ? "true" : "false")) != std::string::npos);

    const auto act = [&](const char* name, const char* body) { return fixture.service->action(name, body); };
    CHECK(act("settings", R"({"values":{"language":"cs"}})").status == 200);
    CHECK(fixture.device->status().settings.language == "cs");
    CHECK(act("settings", R"({"values":{"language":"de"}})").body.find("invalid_language") != std::string::npos);
    CHECK(act("settings", R"({"values":{"color":"x"}})").body.find("unknown_setting") != std::string::npos);
    CHECK(act("settings", R"({"values":{"name":5}})").body.find("setting_not_text") != std::string::npos);
    CHECK(act("settings", R"({"values":{"name":"PC-pracovna"}})").status == 200);
    CHECK(fixture.device->status().settings.name == "PC-pracovna");
    CHECK(act("register", R"({"email":""})").status == 400);
    CHECK(act("register/code", R"({"code":"12ab"})").body.find("invalid_code") != std::string::npos);
    CHECK(act("devices/test", R"({"device_id":"zz"})").body.find("invalid_hex") != std::string::npos);
    CHECK(act("devices/rename", R"({"device_id":"00","name":""})").status == 400);
    CHECK(act("incoming/accept", R"({"session_id":"0000000000000000000000000000000a"})").status == 404);
    CHECK(act("nothing", "{}").status == 404);
    if (LocalService::accessAvailable()) {
        CHECK(act("access/allow", R"({"allow":"ano"})").body.find("invalid_allow") != std::string::npos);
        // Bez pristupoveho hesla prikazy povolit nejde; kratke, s NUL nebo > 4096 B heslo se neprijme.
        CHECK(act("access/allow", R"({"allow":true})").body.find("no_access_password") != std::string::npos);
        CHECK(act("access/password", R"({"password":"12345"})").body.find("invalid_access_password") != std::string::npos);
        CHECK_FALSE(fixture.service->setAccessPassword(std::string("abcde") + '\0' + "fgh"));
        CHECK_FALSE(fixture.service->setAccessPassword(std::string(4097, 'x')));
        CHECK(fixture.service->snapshot().find("\"password_set\":false") != std::string::npos);
        CHECK(act("access/password", R"({"password":"heslo1"})").status == 200);
        CHECK(fixture.service->snapshot().find("\"password_set\":true") != std::string::npos);
        CHECK(fixture.service->snapshot().find("heslo1") == std::string::npos);
        CHECK(act("access/allow", R"({"allow":false})").status == 200);
        CHECK(act("access/allow", R"({"allow":true})").status == 200);
        CHECK(fixture.service->snapshot().find("\"allow_exec\":true") != std::string::npos);
        CHECK(act("exec", R"({"device_id":"00","command":"x"})").status == 400);
        const std::string device_id(64, 'a');
        CHECK(act("exec", (R"({"device_id":")" + device_id + R"(","command":""})").c_str()).body.find("invalid_command") != std::string::npos);
        CHECK(act("exec", (R"({"device_id":")" + device_id + R"(","command":"x","password":5})").c_str()).body.find("invalid_password") !=
              std::string::npos);
    } else {
        CHECK(act("access/allow", R"({"allow":true})").body.find("no_ssh") != std::string::npos);
    }
}
