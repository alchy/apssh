// @component apssh_gui
// @purpose   Implementace GuiController pro nativni okno apssh gui: neblokujici cerpani udalosti Device, asynchronni sitove operace (connect, exec se SecretBytes, mereni cest) a sprava AccessService.
// @depends   core, crypto, net, ap_codec, ap_secure, ap_device, apssh_access, osauth
// @thread    any
#include <ithaca/apssh/gui/gui_app.h>

#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/device/punch.h>
#include <ithaca/ap/device/route_share.h>
#include <ithaca/ap/secure/fingerprint.h>

#if defined(APSSH_WITH_SSH)
#  include <ithaca/apssh/access/remote_access.h>
#  if defined(APSSH_ENABLE_TEST_HOOKS)
#    include <ithaca/osauth/test_password_verifier.h>
#  endif
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <list>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace ithaca::apssh::gui_app {

namespace {

constexpr size_t kMaxTerminalLines = 400;
constexpr size_t kMaxCommandBytes = 4096;
constexpr size_t kMaxCapturedOutputBytes = 256 * 1024;
constexpr int    kDefaultExecTimeoutMs = 120000;

std::string trimAscii(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
        text.remove_prefix(1);
    }
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())) != 0) {
        text.remove_suffix(1);
    }
    return std::string(text);
}

std::string hexString(std::span<const uint8_t> bytes) {
    return ap::codec::toHexLower(bytes);
}

std::string describeRelayError(const std::string& code) {
    if (code == "bad_code") return "Ověřovací kód z telefonu nesouhlasí — zkuste jej zadat znovu.";
    if (code == "expired") return "Platnost žádosti vypršela — spusťte krok znovu.";
    if (code == "peer_offline") return "Žádný schvalující počítač účtu není online.";
    if (code == "throttled" || code == "rate_limited") return "Příliš mnoho pokusů — vyčkejte prosím chvíli.";
    if (code == "already_resolved") return "Žádost již vyřídilo jiné zařízení účtu.";
    if (code == "stale_list") return "Seznam zařízení se mezitím změnil — opakujte akci.";
    return "Brána odmítla operaci (" + code + ").";
}

std::string describeExecError(const Error& error) {
    const std::string& detail = error.message;
    if (detail == "policy_denied") {
        return "Cílové zařízení nepovoluje vzdálené příkazy (allow_exec je vypnuto).";
    }
    if (detail == "password_required") {
        return "Cílové zařízení vyžaduje přístupové heslo — zadejte jej do pole Heslo.";
    }
    if (detail == "bad_password") {
        return "Přístupové heslo nesouhlasí (po 3 chybných pokusech následuje 15min blokace).";
    }
    if (detail == "verifier_unavailable") {
        return "Cílové zařízení nemá nastavený ověřovač přístupového hesla.";
    }
    if (detail == "host_key_mismatch") {
        return "Klíč hostitele SSH neodpovídá ověřené relaci — spojení bylo z bezpečnostních důvodů ukončeno.";
    }
    if (detail == "account_locked") {
        return "Účet operačního systému na cílovém zařízení je uzamčen.";
    }
    if (detail == "password_expired") {
        return "Platnost hesla nebo účtu na cílovém zařízení vypršela.";
    }
    if (detail == "account_restricted") {
        return "Systémová politika cíle nepovoluje přihlášení tohoto účtu.";
    }
    if (detail.rfind("blocked:", 0) == 0) {
        return "Příliš mnoho chybných hesel — cíl dočasně zablokoval toto zařízení (" + detail.substr(8) + " s).";
    }
    if (error.code == ErrorCode::NotFound) {
        return "Cílové zařízení je offline nebo není v seznamu zařízení účtu.";
    }
    if (error.code == ErrorCode::Timeout) {
        return "Vypršel časový limit spojení nebo běhu příkazu.";
    }
    return "Chyba vzdáleného příkazu: " + errorText(error);
}

void appendSplitLines(std::vector<TerminalOutputLine>& out, TerminalOutputLine::Stream stream,
                      const std::vector<uint8_t>& bytes, bool truncated) {
    const size_t limit = std::min(bytes.size(), kMaxCapturedOutputBytes);
    size_t start = 0;
    while (start < limit) {
        size_t end = start;
        while (end < limit && bytes[end] != '\n') ++end;
        size_t len = end - start;
        if (len > 0 && bytes[start + len - 1] == '\r') --len;
        out.push_back(TerminalOutputLine{
            stream,
            std::string(reinterpret_cast<const char*>(bytes.data() + start), len),
        });
        if (out.size() > kMaxTerminalLines) {
            out.erase(out.begin());
        }
        start = end + 1;
    }
    if (truncated || bytes.size() > limit) {
        out.push_back(TerminalOutputLine{
            TerminalOutputLine::Stream::Info,
            "[výstup byl zkrácen na povolený limit]",
        });
    }
}

}  // namespace

const char* calmThemeDisplayName(ithaca::gui::ThemeId theme) noexcept {
    switch (theme) {
        case ithaca::gui::ThemeId::NocturnoDark:    return "Nocturno — tmavý (výchozí)";
        case ithaca::gui::ThemeId::NocturnoLight:   return "Nocturno — světlý";
        case ithaca::gui::ThemeId::TerracottaDark:  return "Terracotta — tmavý";
        case ithaca::gui::ThemeId::TerracottaLight: return "Terracotta — světlý";
        case ithaca::gui::ThemeId::NiceDayDark:     return "Nice Day — tmavý";
        case ithaca::gui::ThemeId::NiceDayLight:    return "Nice Day — světlý";
        case ithaca::gui::ThemeId::SlateDark:       return "Slate — tmavý";
        case ithaca::gui::ThemeId::SlateLight:      return "Slate — světlý";
        default:                                    return ithaca::gui::themeLabel(theme);
    }
}

struct GuiController::Impl {
    struct Worker {
        std::thread       thread;
        std::atomic<bool> done{false};
    };

    ap::device::Device&                     device;
    Options                                 options;
    std::unique_ptr<ap::device::RouteShare> routes;
    bool                                    routes_started = false;

#if defined(APSSH_WITH_SSH)
    std::unique_ptr<access::AccessService>  access;
    std::shared_ptr<access::AccessPassword> access_password;
#endif

    mutable std::mutex                      mutex;
    bool                                    stopping = false;
    bool                                    connecting_async = false;
    std::list<std::unique_ptr<Worker>>      workers;

    std::string                             registration_code;
    std::string                             last_notice;
    std::string                             last_error;
    TerminalSnapshot                        terminal;

    std::optional<ap::device::GatewayState> gateway_override;
    std::vector<ap::device::DeviceRecord>   simulated_peers;
    std::vector<RoutePeerSnapshot>          simulated_routes;

    Impl(ap::device::Device& dev, Options opts) : device(dev), options(std::move(opts)) {}

    void reapFinishedWorkersLocked(std::list<std::unique_ptr<Worker>>& out_finished) {
        for (auto it = workers.begin(); it != workers.end();) {
            if ((*it)->done.load()) {
                out_finished.push_back(std::move(*it));
                it = workers.erase(it);
            } else {
                ++it;
            }
        }
    }

    void spawnWorker(std::function<void()> task) {
        std::list<std::unique_ptr<Worker>> finished;
        {
            const std::lock_guard<std::mutex> lock(mutex);
            if (stopping) return;
            reapFinishedWorkersLocked(finished);
            auto worker = std::make_unique<Worker>();
            Worker* raw = worker.get();
            raw->thread = std::thread([raw, fn = std::move(task)]() mutable {
                fn();
                raw->done.store(true);
            });
            workers.push_back(std::move(worker));
        }
        for (auto& done : finished) {
            if (done->thread.joinable()) done->thread.join();
        }
    }

    void ensureRoutesStarted() {
        const std::lock_guard<std::mutex> lock(mutex);
        if (!routes_started && routes != nullptr && !stopping) {
            routes->start();
            routes_started = true;
        }
    }

    void handleEvent(const ap::device::Event& event) {
        if (const auto* incoming = std::get_if<ap::device::IncomingSession>(&event)) {
            if (incoming->application == ap::device::kRouteApplication) {
                if (routes != nullptr) routes->serve(incoming->session_id);
                return;
            }
            if (incoming->application == ap::device::kPunchApplication) {
                if (routes != nullptr) {
                    routes->serve(incoming->session_id,
                                  [this](ap::device::Session& session, const std::function<bool()>& stop_fn) {
                                      ap::device::answerPunch(device, session, stop_fn);
                                  });
                }
                return;
            }
#if defined(APSSH_WITH_SSH)
            if (incoming->application == access::kApplication) {
                if (access != nullptr) {
                    Result<std::unique_ptr<ap::device::Session>> accepted = device.acceptIncoming(incoming->session_id);
                    if (accepted.ok()) {
                        const Status served = access->serve(accepted.take());
                        if (!served.ok()) {
                            const std::lock_guard<std::mutex> lock(mutex);
                            last_error = "Příchozí SSH relaci se nepodařilo obsloužit: " + errorText(served);
                        }
                    }
                } else {
                    (void)device.rejectIncoming(incoming->session_id);
                }
                return;
            }
#endif
        }

        const std::lock_guard<std::mutex> lock(mutex);
        if (const auto* started = std::get_if<ap::device::RegistrationStarted>(&event)) {
            registration_code = started->registration_code;
            last_error.clear();
            last_notice = "Ověřovací e-mail byl odeslán. Zkontrolujte kód: " + started->registration_code;
        } else if (std::holds_alternative<ap::device::RegistrationEmailConfirmed>(event)) {
            last_error.clear();
            last_notice = "E-mail potvrzen — zadejte 6místný TOTP kód z autentikátoru.";
        } else if (const auto* completed = std::get_if<ap::device::RegistrationCompleted>(&event)) {
            registration_code.clear();
            last_error.clear();
            last_notice = "Účet byl úspěšně založen (" + completed->user_id + ").";
        } else if (const auto* ended = std::get_if<ap::device::RegistrationEnded>(&event)) {
            registration_code.clear();
            last_error = "Registrace byla ukončena bez založení účtu (" + ended->reason + ").";
        } else if (std::holds_alternative<ap::device::DeviceAddStarted>(event)) {
            last_error.clear();
            last_notice = "Žádost o přidání zařízení přijata — zadejte 6místný TOTP kód.";
        } else if (std::holds_alternative<ap::device::PairingCodeReady>(event)) {
            last_error.clear();
            last_notice = "Porovnejte párovací kód (nebo QR kód) se schvalujícím zařízením.";
        } else if (const auto* added = std::get_if<ap::device::DeviceAddCompleted>(&event)) {
            last_error.clear();
            last_notice = "Zařízení bylo úspěšně připojeno k účtu (" + added->user_id + ").";
        } else if (const auto* add_ended = std::get_if<ap::device::DeviceAddEnded>(&event)) {
            last_error = "Párování zařízení skončilo bez úspěchu (" + add_ended->reason + ").";
        } else if (const auto* failed = std::get_if<ap::device::OperationFailed>(&event)) {
            last_error = describeRelayError(failed->error);
        } else if (std::holds_alternative<ap::device::AccountLost>(event)) {
            last_error = "Brána toto zařízení v účtu již neeviduje (bylo odvoláno nebo byl účet založen znovu).";
        } else if (std::holds_alternative<ap::device::Connected>(event)) {
            last_error.clear();
        }
    }
};

GuiController::GuiController(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

GuiController::~GuiController() {
    shutdown();
}

Result<std::unique_ptr<GuiController>> GuiController::open(ap::device::Device& device, Options options) {
    auto impl = std::make_unique<Impl>(device, std::move(options));
    impl->routes = std::make_unique<ap::device::RouteShare>(device, ap::device::RouteShare::Options{});

#if defined(APSSH_WITH_SSH)
    access::AccessService::Options access_opts;
    access_opts.allow_exec = false;
    if (impl->options.custom_runner != nullptr) {
        access_opts.runner = impl->options.custom_runner;
    }
    if (impl->options.custom_verifier != nullptr) {
        access_opts.verifier = impl->options.custom_verifier;
    }
#  if defined(APSSH_ENABLE_TEST_HOOKS)
    else if (!impl->options.test_access_password.empty()) {
        access_opts.verifier = std::make_shared<osauth::TestPasswordVerifier>(impl->options.test_access_password);
        access_opts.failure_delay_ms = 0;
        crypto::secureZero(impl->options.test_access_password.data(), impl->options.test_access_password.size());
        impl->options.test_access_password.clear();
    }
#  endif
    else {
        impl->access_password = std::make_shared<access::AccessPassword>();
        access_opts.verifier = impl->access_password;
    }

    Result<std::unique_ptr<access::AccessService>> opened_access =
        access::AccessService::open(device, std::move(access_opts));
    if (opened_access.ok()) {
        impl->access = opened_access.take();
    } else {
        impl->last_error = "Příchozí službu SSH se nepodařilo otevřít: " + errorText(opened_access.error());
    }
#endif

    auto controller = std::unique_ptr<GuiController>(new GuiController(std::move(impl)));
    if (controller->impl_->options.auto_connect && !device.status().settings.relay.empty()) {
        controller->startConnect();
    }
    return controller;
}

void GuiController::pump() {
    const std::vector<ap::device::Event> events = impl_->device.waitEvents(0);
    for (const ap::device::Event& event : events) {
        impl_->handleEvent(event);
    }
    std::list<std::unique_ptr<Impl::Worker>> finished;
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->reapFinishedWorkersLocked(finished);
    }
    for (auto& done : finished) {
        if (done->thread.joinable()) done->thread.join();
    }
}

void GuiController::shutdown() {
    std::list<std::unique_ptr<Impl::Worker>> active_workers;
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->stopping) return;
        impl_->stopping = true;
        active_workers.swap(impl_->workers);
    }
    for (auto& worker : active_workers) {
        if (worker->thread.joinable()) worker->thread.join();
    }
#if defined(APSSH_WITH_SSH)
    if (impl_->access != nullptr) {
        impl_->access->shutdown();
    }
#endif
    impl_->routes.reset();
}

GuiSnapshot GuiController::snapshot() const {
    GuiSnapshot out;
    out.status = impl_->device.status();
    out.devices = impl_->device.devices();
    out.pending_requests = impl_->device.pendingRequests();
    const std::vector<ap::device::DirectPathInfo> direct_paths = impl_->device.directPaths();
    const std::vector<ap::device::RouteShare::Known> known_routes =
        impl_->routes != nullptr ? impl_->routes->routes() : std::vector<ap::device::RouteShare::Known>{};

    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        out.gateway_state = impl_->gateway_override.value_or(out.status.gateway_state);
        if (impl_->connecting_async && !impl_->gateway_override.has_value() &&
            out.gateway_state == ap::device::GatewayState::Unconfigured) {
            out.gateway_state = ap::device::GatewayState::Connecting;
        }
        if (out.devices.empty() && !impl_->simulated_peers.empty()) {
            out.devices = impl_->simulated_peers;
        }
        out.registration_code = impl_->registration_code;
        out.last_notice = impl_->last_notice;
        out.last_error = impl_->last_error;
        out.terminal = impl_->terminal;
        if (!impl_->simulated_routes.empty()) {
            out.routes = impl_->simulated_routes;
        }
    }

    if (out.routes.empty()) {
        for (const ap::device::DeviceRecord& rec : out.devices) {
            RoutePeerSnapshot node;
            node.device_id = rec.device_id;
            node.name = rec.name;
            node.this_device = rec.this_device;
            node.online = rec.online;
            for (const ap::device::DirectPathInfo& dp : direct_paths) {
                if (dp.peer_device_id == rec.device_id) {
                    node.path = dp.path;
                    node.endpoint = dp.endpoint;
                    node.reason = dp.reason;
                    break;
                }
            }
            for (const ap::device::RouteShare::Known& kr : known_routes) {
                if (kr.device_id == rec.device_id) {
                    node.relay_hops = kr.report.hops;
                    node.direct_hops = kr.direct.hops;
                    if (kr.direct.path != "none") {
                        node.path = kr.direct.path;
                        node.endpoint = kr.direct.endpoint;
                        node.reason = kr.direct.reason;
                    }
                    for (auto it = kr.direct.hops.rbegin(); it != kr.direct.hops.rend(); ++it) {
                        if (it->rtt_ms > 0) {
                            node.rtt_ms = it->rtt_ms;
                            break;
                        }
                    }
                    if (node.rtt_ms == 0) {
                        for (auto it = kr.report.hops.rbegin(); it != kr.report.hops.rend(); ++it) {
                            if (it->rtt_ms > 0) {
                                node.rtt_ms = it->rtt_ms;
                                break;
                            }
                        }
                    }
                    break;
                }
            }
            out.routes.push_back(std::move(node));
        }
    }

#if defined(APSSH_WITH_SSH)
    if (impl_->access != nullptr) {
        const access::AccessService::Info info = impl_->access->info();
        out.access.available = true;
        out.access.account = info.account;
        out.access.host_key_fingerprint = info.host_key_fingerprint;
        out.access.allow_exec = info.allow_exec;
        out.access.password_set = impl_->access_password == nullptr || impl_->access_password->isSet();
        out.access.verifier = info.verifier;
        out.access.verifier_available = info.verifier_available;
        out.access.verifier_test_only = info.verifier_test_only;
        out.access.connections = info.connections;
        for (const access::AccessService::Grant& grant : impl_->access->grants()) {
            AccessGrantEntry entry;
            entry.device_id = grant.device_id;
            entry.device_id_hex = hexString(grant.device_id);
            entry.granted_at_ms = grant.granted_at_ms;
            for (const ap::device::DeviceRecord& rec : out.devices) {
                if (rec.device_id == grant.device_id) {
                    entry.device_name = rec.name;
                    break;
                }
            }
            if (entry.device_name.empty()) {
                entry.device_name = entry.device_id_hex.substr(0, 12);
            }
            out.access.grants.push_back(std::move(entry));
        }
    }
#endif

    // QR payload pro aktualni krok R1/R2 pruvodce.
    const std::string realm = out.status.settings.realm.empty() ? "apssh" : out.status.settings.realm;
    const std::string relay = out.status.settings.relay.empty() ? "relay.example.test" : out.status.settings.relay;
    if (out.status.pairing_code.has_value()) {
        out.qr_payload = "apssh://pair?realm=" + realm + "&relay=" + relay +
                         "&code=" + hexString(*out.status.pairing_code);
    } else if (!out.pending_requests.empty()) {
        out.qr_payload = "apssh://approve?realm=" + realm +
                         "&code=" + hexString(out.pending_requests.front().pairing_code);
    } else if (out.status.safety_code.has_value()) {
        out.qr_payload = "apssh://account?realm=" + realm + "&user=" + out.status.user_id +
                         "&safety=" + hexString(*out.status.safety_code);
    } else {
        out.qr_payload = "apssh://device?realm=" + realm + "&relay=" + relay +
                         "&id=" + hexString(out.status.device_id);
    }

    return out;
}

Status GuiController::saveGatewaySettings(std::string_view relay, std::string_view device_name,
                                          std::string_view realm, std::string_view primary_pin_hex) {
    const std::string clean_relay = trimAscii(relay);
    const std::string clean_name = trimAscii(device_name);
    const std::string clean_realm = trimAscii(realm);
    const std::string clean_pin = trimAscii(primary_pin_hex);

    if (clean_relay.empty()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = "Zadejte adresu brány (např. relay.example.test).";
        return makeError(ErrorCode::InvalidArgument, "relay must not be empty");
    }

    if (!clean_pin.empty()) {
        Result<std::vector<uint8_t>> pin_bytes = ap::codec::fromHex(clean_pin);
        if (!pin_bytes.ok() || pin_bytes.value().size() != 32) {
            const std::lock_guard<std::mutex> lock(impl_->mutex);
            impl_->last_error = "Zero-TOFU pin klíče brány musí mít přesně 64 hex znaků (32 bajtů).";
            return makeError(ErrorCode::InvalidArgument, "invalid primary service key pin");
        }
        crypto::X25519PublicKey pin{};
        std::copy(pin_bytes.value().begin(), pin_bytes.value().end(), pin.begin());
        const Status pin_st = impl_->device.setPrimaryServiceKeyPin(pin);
        if (!pin_st.ok()) {
            const std::lock_guard<std::mutex> lock(impl_->mutex);
            impl_->last_error = "Pin klíče brány nelze nastavit: " + errorText(pin_st);
            return pin_st;
        }
    }

    if (impl_->device.status().started) {
        impl_->device.disconnect();
    }

    Status st = impl_->device.setSetting("relay", clean_relay);
    if (st.ok() && !clean_realm.empty() && impl_->device.status().settings.realm != clean_realm) {
        st = impl_->device.setSetting("realm", clean_realm);
    }
    if (st.ok() && !clean_name.empty() && impl_->device.status().settings.name != clean_name) {
        if (impl_->device.status().registration == ap::profile::RegistrationState::Registered) {
            // Registrovane zarizeni meni jmeno az po pripojeni pres rename().
        } else {
            st = impl_->device.setSetting("name", clean_name);
        }
    }

    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Nastavení brány se nepodařilo uložit: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Nastavení brány bylo uloženo.";
    return okStatus();
}

Status GuiController::saveTransportSettings(std::string_view proxy, std::string_view direct,
                                            std::string_view language) {
    Status st = okStatus();
    if (!proxy.empty()) st = impl_->device.setSetting("proxy", trimAscii(proxy));
    if (st.ok() && !direct.empty()) {
        const bool was_started = impl_->device.status().started;
        if (was_started && impl_->device.status().settings.direct != direct) {
            impl_->device.disconnect();
        }
        st = impl_->device.setSetting("direct", trimAscii(direct));
        if (st.ok() && was_started && !impl_->device.status().started) {
            startConnect();
        }
    }
    if (st.ok() && !language.empty()) st = impl_->device.setSetting("language", trimAscii(language));

    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Nastavení přenosu se nepodařilo uložit: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Nastavení přenosu bylo uloženo.";
    return okStatus();
}

void GuiController::startConnect() {
    if (impl_->device.status().started) return;
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->connecting_async) return;
        impl_->connecting_async = true;
        impl_->last_error.clear();
    }
    Impl* raw = impl_.get();
    impl_->spawnWorker([raw] {
        const Status st = raw->device.connect();
        {
            const std::lock_guard<std::mutex> lock(raw->mutex);
            raw->connecting_async = false;
            if (!st.ok()) {
                if (st.code == ErrorCode::VerificationFailed) {
                    raw->last_error = "Ověření klíče brány selhalo — spojení bylo zablokováno (" + st.message + ").";
                } else {
                    raw->last_error = "Spojení s bránou se nepodařilo zahájit: " + errorText(st);
                }
                return;
            }
            raw->last_notice = "Spojení s bránou bylo zahájeno.";
        }
        raw->ensureRoutesStarted();
    });
}

void GuiController::disconnect() {
    impl_->device.disconnect();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_notice = "Spojení s bránou bylo ukončeno.";
}

void GuiController::reconnectNow() {
    if (!impl_->device.status().started) {
        startConnect();
        return;
    }
    impl_->device.reconnectNow();
}

Status GuiController::startRegistrationR1(std::string_view email) {
    const std::string clean = trimAscii(email);
    const Status st = impl_->device.registerAccount(clean);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Registraci účtu nelze spustit: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Žádost o založení účtu (R1) byla odeslána.";
    return okStatus();
}

Status GuiController::confirmRegistrationR1(std::string_view totp_code) {
    const Status st = impl_->device.completeRegistration(trimAscii(totp_code));
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Potvrzení registrace selhalo: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    return okStatus();
}

Status GuiController::cancelRegistrationR1() {
    const Status st = impl_->device.cancelRegistration();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) impl_->last_error = errorText(st);
    return st;
}

Status GuiController::startDeviceAddR2(std::string_view email) {
    const Status st = impl_->device.requestDeviceAdd(trimAscii(email));
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Žádost o připojení zařízení (R2) selhala: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Žádost o připojení zařízení (R2) byla odeslána.";
    return okStatus();
}

Status GuiController::confirmDeviceAddR2(std::string_view totp_code) {
    const Status st = impl_->device.confirmDeviceAdd(trimAscii(totp_code));
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Ověření TOTP kódu selhalo: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    return okStatus();
}

Status GuiController::confirmPairingR2() {
    const Status st = impl_->device.confirmPairingCode();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Potvrzení párovacího kódu selhalo: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Párovací kód potvrzen — čeká se na schválení na druhém zařízení.";
    return okStatus();
}

Status GuiController::discardDeviceAddR2() {
    const Status st = impl_->device.discardDeviceAdd();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) impl_->last_error = errorText(st);
    return st;
}

Status GuiController::approvePendingDevice(const ap::control::Id16& pairing_id) {
    const Status st = impl_->device.approveDeviceAdd(pairing_id);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Schválení zařízení selhalo: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Nové zařízení bylo schváleno do účtu.";
    return okStatus();
}

Status GuiController::rejectPendingDevice(const ap::control::Id16& pairing_id) {
    const Status st = impl_->device.rejectDeviceAdd(pairing_id);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) impl_->last_error = errorText(st);
    return st;
}

Status GuiController::resetLostAccount() {
    if (impl_->device.status().started) {
        impl_->device.disconnect();
    }
    const Status st = impl_->device.resetAccount();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Smazání účtu z profilu selhalo: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Účet byl odstraněn z profilu — můžete zařízení znovu spárovat (R2).";
    return okStatus();
}

Status GuiController::renameDevice(const ap::secure::DeviceId& device_id, std::string_view new_name) {
    const std::string clean = trimAscii(new_name);
    if (clean.empty()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = "Název zařízení nesmí být prázdný.";
        return makeError(ErrorCode::InvalidArgument, "device name must not be empty");
    }
    const Status st = impl_->device.rename(device_id, clean);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Přejmenování zařízení selhalo: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Zařízení bylo přejmenováno na „" + clean + "“.";
    return okStatus();
}

Status GuiController::revokeAccountDevice(const ap::secure::DeviceId& device_id) {
    const Status st = impl_->device.revoke(device_id);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = "Odvolání zařízení selhalo: " + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = "Zařízení bylo okamžitě odvoláno z účtu.";
    return okStatus();
}

void GuiController::triggerRouteRefresh() {
    impl_->ensureRoutesStarted();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_notice = "Aktualizace mapy cest byla spuštěna.";
}

void GuiController::startRemoteExec(const ap::secure::DeviceId& target_id, std::string command,
                                    crypto::SecretBytes password) {
    const std::string clean_cmd = trimAscii(command);
    if (clean_cmd.empty() || clean_cmd.size() > kMaxCommandBytes) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->terminal.error_message = "Zadejte platný příkaz ke spuštění (1–4096 znaků).";
        return;
    }
#if !defined(APSSH_WITH_SSH)
    (void)target_id;
    (void)password;
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->terminal.error_message = "Toto sestavení programu nemá zapnutou podporu SSH (APSSH_WITH_SSH=OFF).";
#else
    std::string target_label = hexString(target_id).substr(0, 12);
    for (const ap::device::DeviceRecord& rec : impl_->device.devices()) {
        if (rec.device_id == target_id) {
            target_label = rec.name;
            break;
        }
    }
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->terminal.running) {
            impl_->terminal.error_message = "V terminálu právě běží jiný vzdálený příkaz.";
            return;
        }
        impl_->terminal.running = true;
        impl_->terminal.target_name = target_label;
        impl_->terminal.last_command = clean_cmd;
        impl_->terminal.exit_status.reset();
        impl_->terminal.error_message.clear();
        impl_->terminal.lines.push_back(TerminalOutputLine{
            TerminalOutputLine::Stream::Info,
            "[" + target_label + "] $ " + clean_cmd,
        });
    }

    auto held_secret = std::make_shared<std::optional<crypto::SecretBytes>>();
    if (!password.empty()) {
        held_secret->emplace(std::move(password));
    }

    Impl* raw = impl_.get();
    impl_->spawnWorker([raw, target_id, clean_cmd, held_secret] {
        ssh::ExecRequest req;
        req.command = clean_cmd;
        req.timeout_ms = kDefaultExecTimeoutMs;
        req.max_output_bytes = kMaxCapturedOutputBytes * 2;

        access::ConnectOptions opts;
        opts.timeout_ms = 30000;
        opts.max_password_attempts = 1;
        if (held_secret->has_value()) {
            opts.password = [held_secret](const ssh::PasswordRequest&) -> std::optional<crypto::SecretBytes> {
                std::optional<crypto::SecretBytes> one_shot = std::move(*held_secret);
                held_secret->reset();
                return one_shot;
            };
        }

        Result<access::ExecOutcome> done = access::exec(raw->device, target_id, req, opts);
        held_secret->reset();

        const std::lock_guard<std::mutex> lock(raw->mutex);
        raw->terminal.running = false;
        if (!done.ok()) {
            raw->terminal.error_message = describeExecError(done.error());
            raw->terminal.lines.push_back(TerminalOutputLine{
                TerminalOutputLine::Stream::Stderr,
                "! " + raw->terminal.error_message,
            });
            return;
        }

        const access::ExecOutcome& outcome = done.value();
        raw->terminal.used_password = outcome.used_password;
        raw->terminal.host_key_fingerprint = outcome.host_key_fingerprint;
        if (outcome.result.exit_status >= 0) {
            raw->terminal.exit_status = outcome.result.exit_status;
        }
        appendSplitLines(raw->terminal.lines, TerminalOutputLine::Stream::Stdout,
                         outcome.result.output, outcome.result.output_truncated);
        appendSplitLines(raw->terminal.lines, TerminalOutputLine::Stream::Stderr,
                         outcome.result.error_output, false);
        raw->terminal.lines.push_back(TerminalOutputLine{
            TerminalOutputLine::Stream::Info,
            "[návratový kód: " + std::to_string(outcome.result.exit_status) +
                (outcome.used_password ? ", ověřeno heslem]" : ", ověřeno povolením]"),
        });
    });
#endif
}

void GuiController::startEndRemoteAccess(const ap::secure::DeviceId& target_id) {
#if !defined(APSSH_WITH_SSH)
    (void)target_id;
#else
    Impl* raw = impl_.get();
    impl_->spawnWorker([raw, target_id] {
        const Status st = access::endAccess(raw->device, target_id, 15000);
        const std::lock_guard<std::mutex> lock(raw->mutex);
        if (st.ok()) {
            raw->last_notice = "Povolení na cílovém zařízení bylo ukončeno.";
        } else {
            raw->last_error = "Ukončení povolení na cíli selhalo: " + errorText(st);
        }
    });
#endif
}

void GuiController::clearTerminalOutput() {
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->terminal.lines.clear();
    impl_->terminal.error_message.clear();
    impl_->terminal.exit_status.reset();
}

bool GuiController::setLocalAccessPassword(crypto::SecretBytes password) {
#if defined(APSSH_WITH_SSH)
    if (impl_->access_password == nullptr) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = "Běží pevný/testovací ověřovač hesla — přístupové heslo nelze přepsat.";
        return false;
    }
    if (!impl_->access_password->set(std::move(password))) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = "Přístupové heslo musí mít alespoň 6 znaků.";
        return false;
    }
    if (impl_->access != nullptr) {
        (void)impl_->access->revokeAll();
    }
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_error.clear();
    impl_->last_notice = "Přístupové heslo tohoto počítače bylo nastaveno (pouze v paměti).";
    return true;
#else
    (void)password;
    return false;
#endif
}

Status GuiController::setAllowExec(bool allow) {
#if defined(APSSH_WITH_SSH)
    if (impl_->access == nullptr) {
        return makeError(ErrorCode::Unsupported, "access service is not available");
    }
    if (allow && impl_->access_password != nullptr && !impl_->access_password->isSet()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = "Nejprve nastavte přístupové heslo tohoto počítače (alespoň 6 znaků).";
        return makeError(ErrorCode::InvalidArgument, "access password is not set");
    }
    impl_->access->setAllowExec(allow);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_error.clear();
    impl_->last_notice = allow ? "Příchozí vzdálené příkazy (allow_exec) byly POVOLENY."
                               : "Příchozí vzdálené příkazy byly ZAKÁZÁNY a všechna povolení odvolána.";
    return okStatus();
#else
    (void)allow;
    return makeError(ErrorCode::Unsupported, "built without SSH");
#endif
}

bool GuiController::revokeAccessGrant(const ap::secure::DeviceId& device_id) {
#if defined(APSSH_WITH_SSH)
    if (impl_->access == nullptr) return false;
    const bool revoked = impl_->access->revoke(device_id);
    if (revoked) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_notice = "Povolení zařízení bylo okamžitě odvoláno.";
    }
    return revoked;
#else
    (void)device_id;
    return false;
#endif
}

size_t GuiController::revokeAllAccessGrants() {
#if defined(APSSH_WITH_SSH)
    if (impl_->access == nullptr) return 0;
    const size_t count = impl_->access->revokeAll();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_notice = "Všechna aktivní povolení byla odvolána (" + std::to_string(count) + ").";
    return count;
#else
    return 0;
#endif
}

void GuiController::setGatewayStateOverride(std::optional<ap::device::GatewayState> override_state) {
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->gateway_override = override_state;
}

void GuiController::setSimulatedPeers(std::vector<ap::device::DeviceRecord> peers,
                                      std::vector<RoutePeerSnapshot> routes) {
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->simulated_peers = std::move(peers);
    impl_->simulated_routes = std::move(routes);
}

#if defined(APSSH_WITH_SSH)
access::AccessService* GuiController::accessService() noexcept {
    return impl_->access.get();
}
#endif

}  // namespace ithaca::apssh::gui_app
