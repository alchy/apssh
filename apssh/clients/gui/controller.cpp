// @component apssh_gui
// @purpose   Implementace GuiController pro nativni okno apssh gui: neblokujici cerpani udalosti Device, automaticke obnoveni spojeni po zmene nastaveni brany (M-25), asynchronni sitove operace (connect, exec se SecretBytes, mereni cest), sprava AccessService a CS/EN hlaseni.
// @depends   core, crypto, net, ap_codec, ap_secure, ap_transport, ap_device, apssh_access, osauth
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

std::string describeRelayError(const std::string& code, bool en) {
    if (code == "bad_code") {
        return en ? "Authenticator code did not match — please try again."
                  : "Ověřovací kód z autentikátoru nesouhlasí — zkuste jej zadat znovu.";
    }
    if (code == "expired") {
        return en ? "Request expired — please start the step again."
                  : "Platnost žádosti vypršela — spusťte krok znovu.";
    }
    if (code == "peer_offline") {
        return en ? "No approving computer of the account is currently online."
                  : "Žádný schvalující počítač účtu není online.";
    }
    if (code == "throttled" || code == "rate_limited") {
        return en ? "Too many attempts — please wait a moment."
                  : "Příliš mnoho pokusů — vyčkejte prosím chvíli.";
    }
    if (code == "already_resolved") {
        return en ? "Request was already handled by another account device."
                  : "Žádost již vyřídilo jiné zařízení účtu.";
    }
    if (code == "stale_list") {
        return en ? "Device list changed in the meantime — please retry."
                  : "Seznam zařízení se mezitím změnil — opakujte akci.";
    }
    return en ? ("Gateway rejected operation (" + code + ").")
              : ("Brána odmítla operaci (" + code + ").");
}

std::string describeExecError(const Error& error, bool en) {
    const std::string& detail = error.message;
    if (detail == "policy_denied") {
        return en ? "Target device disallows remote commands (allow_exec is disabled)."
                  : "Cílové zařízení nepovoluje vzdálené příkazy (allow_exec je vypnuto).";
    }
    if (detail == "password_required") {
        return en ? "Target device requires an access password — enter it in the Password field."
                  : "Cílové zařízení vyžaduje přístupové heslo — zadejte jej do pole Heslo.";
    }
    if (detail == "bad_password") {
        return en ? "Access password did not match (progressive lockout applies after repeated failures)."
                  : "Přístupové heslo nesouhlasí (po opakovaných chybných pokusech následuje blokace).";
    }
    if (detail == "verifier_unavailable") {
        return en ? "Target device does not have an access password verifier configured."
                  : "Cílové zařízení nemá nastavený ověřovač přístupového hesla.";
    }
    if (detail == "host_key_mismatch") {
        return en ? "SSH host key does not match the verified E2EE session — connection terminated."
                  : "Klíč hostitele SSH neodpovídá ověřené relaci — spojení bylo z bezpečnostních důvodů ukončeno.";
    }
    if (detail == "account_locked") {
        return en ? "Operating system account on target device is locked."
                  : "Účet operačního systému na cílovém zařízení je uzamčen.";
    }
    if (detail == "password_expired") {
        return en ? "Password or account on target device has expired."
                  : "Platnost hesla nebo účtu na cílovém zařízení vypršela.";
    }
    if (detail == "account_restricted") {
        return en ? "Target system policy disallows login for this account."
                  : "Systémová politika cíle nepovoluje přihlášení tohoto účtu.";
    }
    if (detail.rfind("blocked:", 0) == 0) {
        return en ? ("Too many failed passwords — target temporarily blocked this device (" + detail.substr(8) + " s).")
                  : ("Příliš mnoho chybných hesel — cíl dočasně zablokoval toto zařízení (" + detail.substr(8) + " s).");
    }
    if (error.code == ErrorCode::NotFound) {
        return en ? "Target device is offline or not in the account device list."
                  : "Cílové zařízení je offline nebo není v seznamu zařízení účtu.";
    }
    if (error.code == ErrorCode::Timeout) {
        return en ? "Connection or command execution timed out."
                  : "Vypršel časový limit spojení nebo běhu příkazu.";
    }
    return (en ? "Remote command failed: " : "Chyba vzdáleného příkazu: ") + errorText(error);
}

void appendSplitLines(std::vector<TerminalOutputLine>& out, TerminalOutputLine::Stream stream,
                      const std::vector<uint8_t>& bytes, bool truncated, bool en) {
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
            en ? "[output truncated to permitted limit]" : "[výstup byl zkrácen na povolený limit]",
        });
    }
}

}  // namespace

const char* calmThemeDisplayName(ithaca::gui::ThemeId theme, bool english) noexcept {
    switch (theme) {
        case ithaca::gui::ThemeId::NocturnoDark:
            return english ? "Nocturno — Dark (default)" : "Nocturno — tmavý (výchozí)";
        case ithaca::gui::ThemeId::NocturnoLight:
            return english ? "Nocturno — Light" : "Nocturno — světlý";
        case ithaca::gui::ThemeId::TerracottaDark:
            return english ? "Terracotta — Dark" : "Terracotta — tmavý";
        case ithaca::gui::ThemeId::TerracottaLight:
            return english ? "Terracotta — Light" : "Terracotta — světlý";
        case ithaca::gui::ThemeId::NiceDayDark:
            return english ? "Nice Day — Dark" : "Nice Day — tmavý";
        case ithaca::gui::ThemeId::NiceDayLight:
            return english ? "Nice Day — Light" : "Nice Day — světlý";
        case ithaca::gui::ThemeId::SlateDark:
            return english ? "Slate — Dark" : "Slate — tmavý";
        case ithaca::gui::ThemeId::SlateLight:
            return english ? "Slate — Light" : "Slate — světlý";
        default:
            return ithaca::gui::themeLabel(theme);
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

    std::string                             pending_registered_rename;
    std::string                             registration_code;
    std::string                             last_notice;
    std::string                             last_error;
    TerminalSnapshot                        terminal;

    std::optional<ap::device::GatewayState> gateway_override;
    std::vector<ap::device::DeviceRecord>   simulated_peers;
    std::vector<RoutePeerSnapshot>          simulated_routes;

    Impl(ap::device::Device& dev, Options opts) : device(dev), options(std::move(opts)) {}

    bool isEnglish() const {
        return device.status().settings.language == "en";
    }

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
                try {
                    fn();
                } catch (...) {
                    const std::lock_guard<std::mutex> err_lock(raw->done ? raw->done, std::mutex{} : std::mutex{});
                }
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
        const bool en = isEnglish();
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
                            last_error = (en ? "Failed to serve incoming SSH session: "
                                             : "Příchozí SSH relaci se nepodařilo obsloužit: ") +
                                         errorText(served);
                        }
                    }
                } else {
                    (void)device.rejectIncoming(incoming->session_id);
                }
                return;
            }
#endif
        }

        std::string rename_after_connect;
        {
            const std::lock_guard<std::mutex> lock(mutex);
            if (const auto* started = std::get_if<ap::device::RegistrationStarted>(&event)) {
                registration_code = started->registration_code;
                last_error.clear();
                last_notice = (en ? "Verification email sent. Check code: "
                                  : "Ověřovací e-mail byl odeslán. Zkontrolujte kód: ") +
                              started->registration_code;
            } else if (std::holds_alternative<ap::device::RegistrationEmailConfirmed>(event)) {
                last_error.clear();
                last_notice = en ? "Email confirmed — enter the 6-digit TOTP code from your authenticator."
                                 : "E-mail potvrzen — zadejte 6místný TOTP kód z externího autentikátoru.";
            } else if (const auto* completed = std::get_if<ap::device::RegistrationCompleted>(&event)) {
                registration_code.clear();
                last_error.clear();
                last_notice = (en ? "Account registered successfully (" : "Účet byl úspěšně založen (") +
                              completed->user_id + ").";
            } else if (const auto* ended = std::get_if<ap::device::RegistrationEnded>(&event)) {
                registration_code.clear();
                last_error = (en ? "Registration ended without creating account ("
                                 : "Registrace byla ukončena bez založení účtu (") +
                             ended->reason + ").";
            } else if (std::holds_alternative<ap::device::DeviceAddStarted>(event)) {
                last_error.clear();
                last_notice = en ? "Device pairing request accepted — enter the 6-digit TOTP code."
                                 : "Žádost o přidání zařízení přijata — zadejte 6místný TOTP kód.";
            } else if (std::holds_alternative<ap::device::PairingCodeReady>(event)) {
                last_error.clear();
                last_notice = en ? "Compare the 64-hex pairing fingerprint with the approving device."
                                 : "Porovnejte 64znakový párovací otisk se schvalujícím zařízením.";
            } else if (const auto* added = std::get_if<ap::device::DeviceAddCompleted>(&event)) {
                last_error.clear();
                last_notice = (en ? "Device successfully paired to account ("
                                  : "Zařízení bylo úspěšně připojeno k účtu (") +
                              added->user_id + ").";
            } else if (const auto* add_ended = std::get_if<ap::device::DeviceAddEnded>(&event)) {
                last_error = (en ? "Device pairing ended (" : "Párování zařízení skončilo bez úspěchu (") +
                             add_ended->reason + ").";
            } else if (const auto* failed = std::get_if<ap::device::OperationFailed>(&event)) {
                last_error = describeRelayError(failed->error, en);
            } else if (std::holds_alternative<ap::device::AccountLost>(event)) {
                last_error = en ? "Gateway no longer lists this device in the account (revoked or account recreated)."
                                : "Brána toto zařízení v účtu již neeviduje (bylo odvoláno nebo byl účet založen znovu).";
            } else if (std::holds_alternative<ap::device::Connected>(event)) {
                last_error.clear();
                if (!pending_registered_rename.empty()) {
                    rename_after_connect = std::move(pending_registered_rename);
                    pending_registered_rename.clear();
                }
            }
        }

        if (!rename_after_connect.empty()) {
            const auto dev_st = device.status();
            if (dev_st.registration == ap::profile::RegistrationState::Registered &&
                dev_st.settings.name != rename_after_connect) {
                (void)device.rename(dev_st.device_id, rename_after_connect);
            }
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
        impl->last_error = (impl->isEnglish() ? "Failed to open incoming SSH service: "
                                              : "Příchozí službu SSH se nepodařilo otevřít: ") +
                           errorText(opened_access.error());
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
    if (const auto sec = impl_->device.secondaryRelay(); sec.has_value()) {
        out.secondary_relay = sec->host;
    }
    if (const auto pin = impl_->device.primaryServiceKeyPin(); pin.has_value()) {
        out.manual_pin_hex = hexString(*pin);
    }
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

    return out;
}

Status GuiController::saveGatewaySettings(std::string_view relay,
                                          std::string_view device_name,
                                          std::string_view realm,
                                          std::string_view primary_pin_hex,
                                          std::string_view secondary_relay) {
    const bool en = impl_->isEnglish();
    const std::string clean_relay = trimAscii(relay);
    const std::string clean_name = trimAscii(device_name);
    const std::string clean_realm = trimAscii(realm);
    const std::string clean_pin = trimAscii(primary_pin_hex);
    const std::string clean_secondary = trimAscii(secondary_relay);

    if (clean_relay.empty()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = en ? "Enter the AP access point address (e.g. relay.example.test)."
                               : "Zadejte adresu přístupového bodu AP (např. relay.example.test).";
        return makeError(ErrorCode::InvalidArgument, "relay must not be empty");
    }

#if !defined(APSSH_ENABLE_TEST_HOOKS)
    if (!clean_realm.empty() && clean_realm != "apssh") {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = en ? "APSSH exclusively uses realm 'apssh'."
                               : "APSSH podporuje výhradně realm 'apssh'.";
        return makeError(ErrorCode::InvalidArgument, "apssh requires realm 'apssh'");
    }
#endif

    std::optional<crypto::X25519PublicKey> parsed_pin;
    if (!clean_pin.empty()) {
        Result<std::vector<uint8_t>> pin_bytes = ap::codec::fromHex(clean_pin);
        if (!pin_bytes.ok() || pin_bytes.value().size() != 32) {
            const std::lock_guard<std::mutex> lock(impl_->mutex);
            impl_->last_error = en ? "Custom X25519 gateway pin must be exactly 64 hex characters (32 bytes)."
                                   : "Vlastní X25519 pin klíče brány musí mít přesně 64 hex znaků (32 bajtů).";
            return makeError(ErrorCode::InvalidArgument, "invalid primary service key pin");
        }
        crypto::X25519PublicKey pin{};
        std::copy(pin_bytes.value().begin(), pin_bytes.value().end(), pin.begin());
        parsed_pin = pin;
    }

    const ap::device::DeviceStatus before = impl_->device.status();
    const bool was_started = before.started;

    // Pokud jiz zarizeni bezi a nemenime adresu/pin/failover, muzeme rovnou prejmenovat bez odpojeni.
    const bool relay_changed = (before.settings.relay != clean_relay);
    const bool realm_changed = (!clean_realm.empty() && before.settings.realm != clean_realm);
    const std::string prev_sec = impl_->device.secondaryRelay().has_value() ? impl_->device.secondaryRelay()->host : "";
    const std::string prev_pin = impl_->device.primaryServiceKeyPin().has_value()
                                     ? hexString(*impl_->device.primaryServiceKeyPin())
                                     : "";
    const bool pin_changed = (prev_pin != clean_pin);
    const bool sec_changed = (prev_sec != clean_secondary);

    if (was_started && (relay_changed || realm_changed || pin_changed || sec_changed)) {
        impl_->device.disconnect();
    }

    const Status pin_st = impl_->device.setPrimaryServiceKeyPin(parsed_pin);
    if (!pin_st.ok()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = (en ? "Cannot set gateway key pin: " : "Pin klíče brány nelze nastavit: ") +
                            errorText(pin_st);
        return pin_st;
    }

    std::optional<ap::transport::RelayEndpoint> sec_ep;
    if (!clean_secondary.empty()) {
        ap::transport::RelayEndpoint ep;
        ep.host = clean_secondary;
        sec_ep = std::move(ep);
    }
    const Status sec_st = impl_->device.setSecondaryRelay(std::move(sec_ep));
    if (!sec_st.ok()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = (en ? "Cannot set secondary failover gateway: "
                                : "Sekundární záložní bránu nelze nastavit: ") +
                            errorText(sec_st);
        return sec_st;
    }

    Status st = okStatus();
    if (!impl_->device.status().started) {
        st = impl_->device.setSetting("relay", clean_relay);
        if (st.ok() && !clean_realm.empty() && impl_->device.status().settings.realm != clean_realm) {
            st = impl_->device.setSetting("realm", clean_realm);
        }
    }

    if (st.ok() && !clean_name.empty() && impl_->device.status().settings.name != clean_name) {
        if (impl_->device.status().registration == ap::profile::RegistrationState::Registered) {
            if (impl_->device.status().connected) {
                st = impl_->device.rename(impl_->device.status().device_id, clean_name);
            } else {
                const std::lock_guard<std::mutex> lock(impl_->mutex);
                impl_->pending_registered_rename = clean_name;
            }
        } else if (!impl_->device.status().started) {
            st = impl_->device.setSetting("name", clean_name);
        }
    }

    if (!st.ok()) {
        if (was_started && !impl_->device.status().started) {
            startConnect();
        }
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = (en ? "Failed to save gateway settings: "
                                : "Nastavení brány se nepodařilo uložit: ") +
                            errorText(st);
        return st;
    }

    // M-25: Pokud bylo spojeni pred ulozenim aktivni, automaticky jej ihned obnovime!
    if (was_started && !impl_->device.status().started) {
        startConnect();
    }

    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_error.clear();
    impl_->last_notice = en ? "Gateway settings saved." : "Nastavení brány bylo uloženo.";
    return okStatus();
}

Status GuiController::saveTransportSettings(std::string_view proxy, std::string_view direct,
                                            std::string_view language) {
    const std::string clean_lang = trimAscii(language);
    Status st = okStatus();
    if (!clean_lang.empty()) {
        st = impl_->device.setSetting("language", clean_lang);
    }
    const bool en = impl_->isEnglish();
    if (st.ok() && !proxy.empty()) {
        st = impl_->device.setSetting("proxy", trimAscii(proxy));
    }
    if (st.ok() && !direct.empty()) {
        const std::string clean_direct = trimAscii(direct);
        const bool was_started = impl_->device.status().started;
        if (was_started && impl_->device.status().settings.direct != clean_direct) {
            impl_->device.disconnect();
        }
        st = impl_->device.setSetting("direct", clean_direct);
        if (was_started && !impl_->device.status().started) {
            startConnect();
        }
    }

    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Failed to save transport settings: "
                                : "Nastavení přenosu se nepodařilo uložit: ") +
                            errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? "Transport settings saved." : "Nastavení přenosu bylo uloženo.";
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
        const bool en = raw->isEnglish();
        {
            const std::lock_guard<std::mutex> lock(raw->mutex);
            raw->connecting_async = false;
            if (!st.ok()) {
                if (st.code == ErrorCode::VerificationFailed) {
                    raw->last_error = (en ? "Gateway key verification failed (_ap.DNS TXT / pin) — connection blocked ("
                                          : "Ověření klíče brány (_ap.DNS TXT / pin) selhalo — spojení zablokováno (") +
                                      st.message + ").";
                } else {
                    raw->last_error = (en ? "Failed to connect to gateway: "
                                          : "Spojení s bránou se nepodařilo zahájit: ") +
                                      errorText(st);
                }
                return;
            }
            raw->last_notice = en ? "Gateway key verified and encrypted control channel started."
                                  : "Klíč brány ověřen a šifrované spojení s bránou zahájeno.";
        }
        raw->ensureRoutesStarted();
    });
}

void GuiController::disconnect() {
    impl_->device.disconnect();
    const bool en = impl_->isEnglish();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_notice = en ? "Disconnected from gateway." : "Spojení s bránou bylo ukončeno.";
}

void GuiController::reconnectNow() {
    if (!impl_->device.status().started) {
        startConnect();
        return;
    }
    impl_->device.reconnectNow();
}

Status GuiController::startRegistrationR1(std::string_view email) {
    const bool en = impl_->isEnglish();
    const std::string clean = trimAscii(email);
    const Status st = impl_->device.registerAccount(clean);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Cannot start account registration: "
                                : "Registraci účtu nelze spustit: ") +
                            errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? "Account registration request sent."
                            : "Žádost o založení nového účtu byla odeslána.";
    return okStatus();
}

Status GuiController::confirmRegistrationR1(std::string_view totp_code) {
    const bool en = impl_->isEnglish();
    const Status st = impl_->device.completeRegistration(trimAscii(totp_code));
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Registration confirmation failed: "
                                : "Potvrzení registrace selhalo: ") +
                            errorText(st);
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
    const bool en = impl_->isEnglish();
    const Status st = impl_->device.requestDeviceAdd(trimAscii(email));
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Device pairing request failed: "
                                : "Žádost o připojení zařízení k účtu selhala: ") +
                            errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? "Device pairing request sent."
                            : "Žádost o připojení zařízení k účtu byla odeslána.";
    return okStatus();
}

Status GuiController::confirmDeviceAddR2(std::string_view totp_code) {
    const bool en = impl_->isEnglish();
    const Status st = impl_->device.confirmDeviceAdd(trimAscii(totp_code));
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "TOTP verification failed: "
                                : "Ověření TOTP kódu selhalo: ") +
                            errorText(st);
        return st;
    }
    impl_->last_error.clear();
    return okStatus();
}

Status GuiController::confirmPairingR2() {
    const bool en = impl_->isEnglish();
    const Status st = impl_->device.confirmPairingCode();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Pairing code confirmation failed: "
                                : "Potvrzení párovacího kódu selhalo: ") +
                            errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? "Pairing code confirmed — waiting for approval on the existing device."
                            : "Párovací kód potvrzen — čeká se na schválení na druhém zařízení.";
    return okStatus();
}

Status GuiController::discardDeviceAddR2() {
    const Status st = impl_->device.discardDeviceAdd();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) impl_->last_error = errorText(st);
    return st;
}

Status GuiController::approvePendingDevice(const ap::control::Id16& pairing_id) {
    const bool en = impl_->isEnglish();
    const Status st = impl_->device.approveDeviceAdd(pairing_id);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Device approval failed: " : "Schválení zařízení selhalo: ") + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? "New device approved into account." : "Nové zařízení bylo schváleno do účtu.";
    return okStatus();
}

Status GuiController::rejectPendingDevice(const ap::control::Id16& pairing_id) {
    const Status st = impl_->device.rejectDeviceAdd(pairing_id);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) impl_->last_error = errorText(st);
    return st;
}

Status GuiController::resetLostAccount() {
    const bool en = impl_->isEnglish();
    if (impl_->device.status().started) {
        impl_->device.disconnect();
    }
    const Status st = impl_->device.resetAccount();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Failed to clear lost account from profile: "
                                : "Smazání účtu z profilu selhalo: ") +
                            errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? "Lost account cleared from profile — you can now pair this device again."
                            : "Účet byl odstraněn z profilu — můžete zařízení znovu připojit k účtu.";
    return okStatus();
}

Status GuiController::renameDevice(const ap::secure::DeviceId& device_id, std::string_view new_name) {
    const bool en = impl_->isEnglish();
    const std::string clean = trimAscii(new_name);
    if (clean.empty()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = en ? "Device name must not be empty." : "Název zařízení nesmí být prázdný.";
        return makeError(ErrorCode::InvalidArgument, "device name must not be empty");
    }
    const Status st = impl_->device.rename(device_id, clean);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Renaming device failed: " : "Přejmenování zařízení selhalo: ") + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? ("Device renamed to '" + clean + "'.")
                            : ("Zařízení bylo přejmenováno na „" + clean + "“.");
    return okStatus();
}

Status GuiController::revokeAccountDevice(const ap::secure::DeviceId& device_id) {
    const bool en = impl_->isEnglish();
    const Status st = impl_->device.revoke(device_id);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!st.ok()) {
        impl_->last_error = (en ? "Revoking device failed: " : "Odvolání zařízení selhalo: ") + errorText(st);
        return st;
    }
    impl_->last_error.clear();
    impl_->last_notice = en ? "Device revoked immediately from account."
                            : "Zařízení bylo okamžitě odvoláno z účtu.";
    return okStatus();
}

void GuiController::triggerRouteRefresh() {
    impl_->ensureRoutesStarted();
    const bool en = impl_->isEnglish();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_notice = en ? "Route map refresh triggered." : "Aktualizace mapy cest byla spuštěna.";
}

void GuiController::startRemoteExec(const ap::secure::DeviceId& target_id, std::string command,
                                    crypto::SecretBytes password) {
    const bool en = impl_->isEnglish();
    const std::string clean_cmd = trimAscii(command);
    if (clean_cmd.empty() || clean_cmd.size() > kMaxCommandBytes) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->terminal.error_message = en ? "Enter a valid command to run (1–4096 characters)."
                                           : "Zadejte platný příkaz ke spuštění (1–4096 znaků).";
        return;
    }
#if !defined(APSSH_WITH_SSH)
    (void)target_id;
    (void)password;
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->terminal.error_message = en ? "This build disables SSH support (APSSH_WITH_SSH=OFF)."
                                       : "Toto sestavení programu nemá zapnutou podporu SSH (APSSH_WITH_SSH=OFF).";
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
            impl_->terminal.error_message = en ? "Another remote command is currently running."
                                               : "V terminálu právě běží jiný vzdálený příkaz.";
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
        const bool en_msg = raw->isEnglish();

        const std::lock_guard<std::mutex> lock(raw->mutex);
        raw->terminal.running = false;
        if (!done.ok()) {
            raw->terminal.error_message = describeExecError(done.error(), en_msg);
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
                         outcome.result.output, outcome.result.output_truncated, en_msg);
        appendSplitLines(raw->terminal.lines, TerminalOutputLine::Stream::Stderr,
                         outcome.result.error_output, false, en_msg);
        raw->terminal.lines.push_back(TerminalOutputLine{
            TerminalOutputLine::Stream::Info,
            en_msg ? ("[exit code: " + std::to_string(outcome.result.exit_status) +
                      (outcome.used_password ? ", verified by password]" : ", verified by grant]"))
                   : ("[návratový kód: " + std::to_string(outcome.result.exit_status) +
                      (outcome.used_password ? ", ověřeno heslem]" : ", ověřeno povolením]")),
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
        const bool en = raw->isEnglish();
        const std::lock_guard<std::mutex> lock(raw->mutex);
        if (st.ok()) {
            raw->last_notice = en ? "Access grant on target device ended."
                                  : "Povolení na cílovém zařízení bylo ukončeno.";
        } else {
            raw->last_error = (en ? "Failed to end grant on target: "
                                  : "Ukončení povolení na cíli selhalo: ") +
                              errorText(st);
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
    const bool en = impl_->isEnglish();
    if (impl_->access_password == nullptr) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = en ? "Fixed verifier is active — local access password cannot be overridden."
                               : "Běží pevný ověřovač hesla — přístupové heslo nelze přepsat.";
        return false;
    }
    if (!impl_->access_password->set(std::move(password))) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = en ? "Local access password must be at least 8 characters long."
                               : "Přístupové heslo musí mít alespoň 8 znaků.";
        return false;
    }
    if (impl_->access != nullptr) {
        (void)impl_->access->revokeAll();
    }
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_error.clear();
    impl_->last_notice = en ? "Local access password set in memory (never written to disk)."
                            : "Přístupové heslo tohoto počítače bylo nastaveno (pouze v paměti).";
    return true;
#else
    (void)password;
    return false;
#endif
}

Status GuiController::setAllowExec(bool allow) {
#if defined(APSSH_WITH_SSH)
    const bool en = impl_->isEnglish();
    if (impl_->access == nullptr) {
        return makeError(ErrorCode::Unsupported, "access service is not available");
    }
    if (allow && impl_->access_password != nullptr && !impl_->access_password->isSet()) {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_error = en ? "Set a local access password first (minimum 8 characters)."
                               : "Nejprve nastavte přístupové heslo tohoto počítače (alespoň 8 znaků).";
        return makeError(ErrorCode::InvalidArgument, "access password is not set");
    }
    impl_->access->setAllowExec(allow);
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_error.clear();
    impl_->last_notice = allow
                             ? (en ? "Incoming remote commands (allow_exec) ENABLED."
                                   : "Příchozí vzdálené příkazy (allow_exec) byly POVOLENY.")
                             : (en ? "Incoming remote commands DISABLED and all grants revoked."
                                   : "Příchozí vzdálené příkazy byly ZAKÁZÁNY a všechna povolení odvolána.");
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
        const bool en = impl_->isEnglish();
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->last_notice = en ? "Device access grant revoked immediately."
                                : "Povolení zařízení bylo okamžitě odvoláno.";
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
    const bool en = impl_->isEnglish();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->last_notice = (en ? "All active access grants revoked (" : "Všechna aktivní povolení byla odvolána (") +
                         std::to_string(count) + ").";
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
