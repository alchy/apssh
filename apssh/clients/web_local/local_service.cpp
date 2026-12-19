// @component apssh_local_ui
// @purpose   Implementace sluzby mistniho rozhrani: cerpadlo udalosti fasady, snimek stavu jako JSON, akce s kontrolou vstupu, zkouska spojeni (ozvena + rychlost), ozvena prijatych relaci, prikaz na jinem zarizeni.
// @depends   crypto, ap_codec, ap_secure, ap_identity, ap_control, apssh_access, osauth, ap_device, net
// @thread    any
//
// Predloha chovani je sluzba v Pythonu (aplikace apssh, app/apssh_app/service.py a web.py): stejne
// akce, stejne meze a stejny tvar snimku. Rozdil: texty pro uzivatele nejsou cesky, kazda chyba nese
// kod, parametry a anglicky text (preklada rozhrani).
#include <ithaca/apssh/local_ui/local_service.h>


#include <ithaca/ap/device/punch.h>
#include <ithaca/ap/device/route_share.h>
#include <ithaca/net/route.h>

#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/control/common.h>
#include <ithaca/ap/control/messages.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/secret_bytes.h>

#if defined(APSSH_WITH_SSH)
#  include <ithaca/apssh/access/remote_access.h>
#  include <ithaca/osauth/test_password_verifier.h>
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace ithaca::apssh::local_ui {

namespace {

using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;

constexpr size_t   kCommandMax = 4096;           // delka prikazu (znaky)
constexpr size_t   kPasswordMax = 1024;
constexpr size_t   kTrafficWindow = 60;   // sekund v grafu prenosu
constexpr int      kExecTimeoutMs = 120000;      // mez na jeden prikaz
constexpr size_t   kExecOutputMax = 256 * 1024;  // z kazdeho proudu jde do stranky nejvys tolik bajtu
constexpr size_t   kLogLines = 200;
constexpr int64_t  kTestSizeDefault = 1 << 20;
constexpr int64_t  kTestSizeMax = int64_t{64} << 20;
constexpr size_t   kSendChunk = 64 * 1024;

// Pole udalosti, ktera smi do "Poslednich udalosti" (zadne kody, tokeny ani e-mail).
constexpr std::array<const char*, 16> kLogFields = {
    "link",   "connected", "close_reason", "detail",      "registered",  "reason",      "outcome",          "by_this_device",
    "device_list_version", "operation",    "error",       "retry_after", "what",        "device_name",      "from_device_name",
    "application"};

// Chybove kody protokolu z udalosti operation_failed -> anglicky text (preklad dela rozhrani).
const char* relayErrorText(const std::string& code) {
    if (code == "bad_code") return "The authenticator code does not match - enter it again.";
    if (code == "expired") return "The request has expired - start again.";
    if (code == "peer_offline") return "No computer of the account is online. A new device must be approved by a computer that is already in the account.";
    if (code == "rate_limited") return "Too many attempts - wait a moment.";
    if (code == "already_resolved") return "Another device has already handled the request.";
    if (code == "stale_list") return "The device list has changed in the meantime - try again.";
    if (code == "not_allowed") return "The relay did not allow the operation.";
    return nullptr;
}

// Jmeno chyby knihovny -> uvod hlasky (anglicky).
const char* libraryLead(ErrorCode code) {
    switch (code) {
        case ErrorCode::Io:                 return "The connection to the relay is not open";
        case ErrorCode::InvalidArgument:    return "Not possible now";
        case ErrorCode::NotFound:           return "Not found (the device may be offline)";
        case ErrorCode::Busy:               return "Busy";
        case ErrorCode::Timeout:            return "Timed out";
        case ErrorCode::VerificationFailed: return "Verification failed";
        case ErrorCode::Unsupported:        return "Not supported";
        default:                            return errorCodeName(code);
    }
}

std::string libraryText(const Error& error) {
    std::string text = libraryLead(error.code);
    if (!error.message.empty()) text += ": " + error.message;
    return text;
}

// Problem pro rozhrani: stav HTTP, kod, anglicky text, parametry.
struct Problem {
    int         status = 409;
    std::string code;
    std::string text;
    Json        params = Json::object();
};

Problem problem(int status, std::string code, std::string text, Json params = Json::object()) {
    return Problem{status, std::move(code), std::move(text), std::move(params)};
}

Problem libraryProblem(const std::string& operation, const Error& error) {
    return problem(409, "library_error", libraryText(error),
                   Json{{"operation", operation}, {"name", errorCodeName(error.code)}, {"detail", error.message}});
}

// Text JSON s nahradou neplatneho UTF-8 (nlohmann jinak hlasi chybu vyjimkou).
std::string dumpJson(const Json& value) { return value.dump(-1, ' ', false, Json::error_handler_t::replace); }

std::string problemBody(const Problem& item) {
    Json body = {{"error", item.code}, {"text", item.text}};
    if (!item.params.empty()) body["params"] = item.params;
    return dumpJson(body);
}

std::string hexOf(std::span<const uint8_t> bytes) { return ap::codec::toHexLower(bytes); }

// Otisk jako hex a jako text ve skupinach (k zobrazeni uzivateli).
void putCode(Json& value, const char* key, const ap::secure::Fingerprint& code) {
    value[key] = hexOf(code);
    value[std::string(key) + "_display"] = ap::secure::fingerprintDisplay(code);
}

const char* linkPhaseName(ap::connection::ControlConnection::LinkPhase phase) noexcept {
    switch (phase) {
        case ap::connection::ControlConnection::LinkPhase::Connecting: return "connecting";
        case ap::connection::ControlConnection::LinkPhase::Open:       return "open";
        case ap::connection::ControlConnection::LinkPhase::Waiting:    return "waiting";
        case ap::connection::ControlConnection::LinkPhase::Stopped:    return "stopped";
    }
    return "stopped";
}

const char* closeReasonText(ap::control::CloseReason reason) noexcept {
    if (reason == ap::control::CloseReason::None) return "none";
    if (reason == ap::control::CloseReason::HandshakeFailed) return "handshake_failed";
    return ap::control::closeReasonName(reason);
}

Json deviceInfoJson(const ap::control::DeviceInfo& info) {
    return {{"device_name", info.device_name},   {"device_class", ap::identity::deviceClassName(info.device_class)},
            {"role", ap::control::deviceRoleName(info.role)}, {"os_account", info.os_account},
            {"os_version", info.os_version},     {"ap_version", info.ap_version}};
}

Json statusJson(const ap::device::DeviceStatus& status) {
    Json value = {{"directory", status.directory},
                  {"version", status.version},
                  {"device_id", hexOf(status.device_id)},
                  {"key_store", status.key_store},
                  {"settings",
                   {{"name", status.settings.name},
                    {"device_class", ap::identity::deviceClassName(status.settings.device_class)},
                    {"role", ap::control::deviceRoleName(status.settings.role)},
                    {"relay", status.settings.relay},
                    {"realm", status.settings.realm},
                    {"log.level", status.settings.log_level},
                    {"language", status.settings.language},
                    {"proxy", status.settings.proxy},
                    {"direct", status.settings.direct}}},
                  {"proxy", status.proxy},
                  {"registration", ap::profile::registrationStateName(status.registration)},
                  {"user_id", status.user_id},
                  {"device_list_version", status.device_list_version},
                  {"device_count", status.device_count},
                  {"service_pin", nullptr},
                  {"started", status.started},
                  {"link", linkPhaseName(status.link)},
                  {"connected", status.connected},
                  {"attempt", status.attempt},
                  {"close_reason", closeReasonText(status.close_reason)},
                  {"pending", ap::device::pendingOperationName(status.pending)}};
    if (status.safety_code.has_value()) putCode(value, "safety_code", *status.safety_code);
    if (status.pairing_code.has_value()) putCode(value, "pairing_code", *status.pairing_code);
    if (status.service_pin.has_value()) {
        Json pin = {{"relay", status.service_pin->relay}, {"service_key", hexOf(status.service_pin->service_key)}};
        putCode(pin, "fingerprint", status.service_pin->fingerprint);
        value["service_pin"] = std::move(pin);
    }
    return value;
}

Json deviceJson(const ap::device::DeviceRecord& record) {
    Json value = {{"device_id", hexOf(record.device_id)},
                  {"name", record.name},
                  {"device_class", ap::identity::deviceClassName(record.device_class)},
                  {"added_at", record.added_at},
                  {"this_device", record.this_device},
                  {"status_known", record.status_known},
                  {"online", record.online}};
    if (record.status_known) {
        value["device_info"] = deviceInfoJson(record.info);
        Json addresses = Json::array();
        for (const ap::control::RecentAddress& address : record.recent_addresses) {
            addresses.push_back({{"address", address.address}, {"seen_at", address.seen_at}});
        }
        value["recent_addresses"] = std::move(addresses);
    }
    return value;
}

Json requestJson(const ap::device::DeviceAddRequested& request) {
    Json value = {{"pairing_id", hexOf(request.pairing_id)},
                  {"device_name", request.device_name},
                  {"device_class", ap::identity::deviceClassName(request.device_class)},
                  {"new_device_id", hexOf(request.new_device_id)},
                  {"client_address", request.client_address},
                  {"expires_at", request.expires_at}};
    putCode(value, "pairing_code", request.pairing_code);
    if (request.replaces_device_id.has_value()) value["replaces_device_id"] = hexOf(*request.replaces_device_id);
    return value;
}

// Pole udalosti pro radek logu (jen bezpecna pole; kody a e-mail se do udalosti fasady nedostanou).
Json eventFields(const ap::device::Event& event) {
    Json value = Json::object();
    if (const auto* changed = std::get_if<ap::device::ConnectionChanged>(&event)) {
        value = {{"link", linkPhaseName(changed->link)}, {"connected", changed->connected},
                 {"close_reason", closeReasonText(changed->close_reason)}, {"detail", changed->detail}};
    } else if (const auto* connected = std::get_if<ap::device::Connected>(&event)) {
        value = {{"registered", connected->registered}};
    } else if (const auto* ended = std::get_if<ap::device::RegistrationEnded>(&event)) {
        value = {{"reason", ended->reason}};
    } else if (const auto* add_ended = std::get_if<ap::device::DeviceAddEnded>(&event)) {
        value = {{"reason", add_ended->reason}};
    } else if (const auto* requested = std::get_if<ap::device::DeviceAddRequested>(&event)) {
        value = {{"device_name", requested->device_name}};
    } else if (const auto* resolved = std::get_if<ap::device::DeviceAddResolved>(&event)) {
        value = {{"outcome", resolved->outcome}, {"by_this_device", resolved->by_this_device}};
    } else if (const auto* list = std::get_if<ap::device::DevicesChanged>(&event)) {
        value = {{"device_list_version", list->device_list_version}};
    } else if (const auto* incoming = std::get_if<ap::device::IncomingSession>(&event)) {
        value = {{"from_device_name", incoming->from_device_name}, {"application", incoming->application}};
    } else if (const auto* failed = std::get_if<ap::device::OperationFailed>(&event)) {
        value = {{"operation", failed->operation}, {"error", failed->error}, {"retry_after", failed->retry_after}};
    } else if (const auto* storage = std::get_if<ap::device::StorageFailed>(&event)) {
        value = {{"what", storage->what}, {"detail", storage->detail}};
    }
    return value;
}

double unixSeconds() {
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string clockPrefix() {
    const std::time_t now = std::time(nullptr);
    std::tm           local{};
#if defined(_WIN32)
    localtime_s(&local, &now);
#else
    localtime_r(&now, &local);
#endif
    char text[16] = {};
    std::snprintf(text, sizeof(text), "%02d:%02d:%02d ", local.tm_hour, local.tm_min, local.tm_sec);
    return text;
}

// Prepise retezec nulami tak, aby to prekladac nevypustil.
void wipe(std::string& text) noexcept {
    crypto::secureZero(text.data(), text.size());
}

// Pocet znaku (kodovych bodu) textu v UTF-8.
size_t codePoints(std::string_view text) noexcept {
    size_t count = 0;
    for (const char c : text) {
        if ((static_cast<unsigned char>(c) & 0xC0) != 0x80) ++count;
    }
    return count;
}

std::string_view trimmedText(std::string_view text) noexcept {
    const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'; };
    while (!text.empty() && space(text.front())) text.remove_prefix(1);
    while (!text.empty() && space(text.back())) text.remove_suffix(1);
    return text;
}

// Vystup prikazu pro stranku: nejvys `limit` bajtu, neplatne UTF-8 -> nahradni znak.
std::pair<std::string, bool> clipOutput(const std::vector<uint8_t>& data, size_t limit) {
    const bool        clipped = data.size() > limit;
    const size_t      size = clipped ? limit : data.size();
    const std::string raw(reinterpret_cast<const char*>(data.data()), size);
    // Prevod pres JSON s nahradou opravi neplatne sekvence stejne jako Python decode("replace").
    const std::string quoted = Json(raw).dump(-1, ' ', false, Json::error_handler_t::replace);
    const Json        parsed = Json::parse(quoted, nullptr, false);
    return {parsed.is_string() ? parsed.get<std::string>() : std::string(), clipped};
}

// Bajty z hex daneho poctu; jinak problem 400.
template <size_t N>
std::optional<std::array<uint8_t, N>> hexField(const Json& body, const char* field) {
    const auto found = body.find(field);
    if (found == body.end() || !found->is_string()) return std::nullopt;
    const std::string& text = found->get_ref<const std::string&>();
    if (text.size() != N * 2) return std::nullopt;
    Result<std::vector<uint8_t>> bytes = ap::codec::fromHex(text);
    if (!bytes.ok() || bytes.value().size() != N) return std::nullopt;
    std::array<uint8_t, N> out{};
    std::copy(bytes.value().begin(), bytes.value().end(), out.begin());
    return out;
}

Problem invalidHex(const char* field) { return problem(400, "invalid_hex", std::string("Invalid ") + field + ".", Json{{"field", field}}); }

// Duvod odmitnuti prikazu na jinem zarizeni (text chyby knihovny) -> (duvod, anglicky text, parametry).
struct ExecReason {
    std::string reason;
    std::string text;
    Json        params = Json::object();
};

ExecReason execReason(const Error& error) {
    const std::string& detail = error.message;
    if (detail == "password_required") {
        return {detail, "The target wants its access password (the one set in apssh there). Enter it and run again."};
    }
    if (detail == "bad_password") {
        return {detail, "The password does not match. After the third wrong password the target blocks this device for 15 minutes."};
    }
    if (detail == "policy_denied") {
        return {detail, "Running commands is off on the target. Set the access password in apssh there, or turn commands on in Service."};
    }
    if (detail == "verifier_unavailable") {
        return {detail, "The target cannot check the password (no access password is set there)."};
    }
    if (detail == "host_key_mismatch") {
        return {detail, "The SSH host key of the target does not match the key from the verified session - connection closed."};
    }
    if (detail == "account_locked") {
        return {detail, "The operating system of the target says its account is locked - the password was not accepted."};
    }
    if (detail == "password_expired") {
        return {detail, "The password or the account on the target has expired - change it at the target first."};
    }
    if (detail == "account_restricted") {
        return {detail, "The account on the target may not sign in this way (system policy of the target)."};
    }
    if (detail.rfind("blocked:", 0) == 0) {
        long long seconds = 0;
        bool      valid = detail.size() > 8;
        for (size_t index = 8; index < detail.size() && valid; ++index) {
            const char c = detail[index];
            if (c < '0' || c > '9' || seconds > 100000000) valid = false;
            else seconds = seconds * 10 + (c - '0');
        }
        const long long minutes = valid ? std::max<long long>(1, (seconds + 59) / 60) : 15;
        return {"blocked",
                "Too many wrong passwords - the target blocks this device for about " + std::to_string(minutes) +
                    " more min. While blocked it does not check the password at all.",
                Json{{"minutes", minutes}}};
    }
    if (error.code == ErrorCode::NotFound) return {"offline", "The target device is offline or not in the device list of the account."};
    if (error.code == ErrorCode::Timeout) return {"timeout", "Timed out (connecting to the target, or the command took too long)."};
    return {"library_error", libraryText(error), Json{{"name", errorCodeName(error.code)}, {"detail", error.message}}};
}

}  // namespace

// ---- Impl ----------------------------------------------------------------------------------------------

struct LocalService::Impl {
    struct Worker {
        std::thread       thread;
        std::atomic<bool> done{false};
    };

    ap::device::Device& device;
    Options         options;
    bool            access_available = false;
    std::string     access_error;
#if defined(APSSH_WITH_SSH)
    std::unique_ptr<access::AccessService> access;
    // Vlastni pristupove heslo apssh; nullptr = hesla overuje testovaci overovac (jen testy).
    std::shared_ptr<access::AccessPassword> access_password;
#endif

    std::mutex            change_mutex;   // on_change
    std::function<void()> on_change;
    std::atomic<bool>     stopping{false};
    std::atomic<bool>     started{false};
    std::atomic<bool>     closed{false};
    std::thread           pump;

    mutable std::mutex mutex;   // vse pod nim
    std::deque<std::string>                                        log;
    std::string                                                    registration_code;
    std::optional<Json>                                            failure;
    std::optional<Json>                                            outcome;
    std::map<std::string, Clock::time_point>                       incoming_seen;
    std::map<std::string, Json>                                    tests;
    std::map<std::string, std::shared_ptr<ap::device::Session>>        sessions;
    std::map<std::string, Json>                                    remote;
    // Prenos po zarizenich pro graf: soucty a prirustky za poslednich kTrafficWindow sekund (prijato, odeslano).
    struct Traffic {
        uint64_t                                      received = 0;
        uint64_t                                      sent = 0;
        std::deque<std::pair<uint64_t, uint64_t>>     recent;
    };
    std::map<std::string, Traffic>                                 traffic;
    Clock::time_point                                              traffic_sampled{};
    std::list<std::unique_ptr<Worker>>                             workers;
    std::unique_ptr<ap::device::RouteShare>                            routes;   // mereni a vymena cest pro mapu

    Impl(ap::device::Device& target, Options chosen) : device(target), options(std::move(chosen)) {}

    // --- pomocne ---

    // Odberatel se vola pod vlastnim zamkem: po setOnChange(nullptr) uz zadne volani nebezi.
    void changed() {
        const std::lock_guard<std::mutex> lock(change_mutex);
        if (on_change) on_change();
    }

    void note(const std::string& line) {
        const std::lock_guard<std::mutex> lock(mutex);
        log.push_back(clockPrefix() + line);
        while (log.size() > kLogLines) log.pop_front();
    }

    void fail(const std::string& operation, const Problem& item) {
        {
            const std::lock_guard<std::mutex> lock(mutex);
            failure = Json{{"operation", operation}, {"error", item.code}, {"text", item.text}, {"params", item.params}, {"at", unixSeconds()}};
        }
        note(operation + " failed: " + item.text);
        changed();
    }

    // Jedno volani fasady; chyba -> zapsana do `failure` a vracena jako problem 409.
    std::optional<Problem> call(const std::string& operation, const Status& status) {
        if (status.ok()) return std::nullopt;
        Problem item = libraryProblem(operation, status);
        fail(operation, item);
        return item;
    }

    void spawn(std::function<void()> body) {
        auto  worker = std::make_unique<Worker>();
        Worker* const raw = worker.get();
        std::list<std::unique_ptr<Worker>> finished;
        {
            const std::lock_guard<std::mutex> lock(mutex);
            for (auto it = workers.begin(); it != workers.end();) {
                if ((*it)->done.load()) {
                    finished.push_back(std::move(*it));
                    it = workers.erase(it);
                } else {
                    ++it;
                }
            }
            raw->thread = std::thread([raw, task = std::move(body)] {
                task();
                raw->done.store(true);
            });
            workers.push_back(std::move(worker));
        }
        for (const std::unique_ptr<Worker>& done : finished) {
            if (done->thread.joinable()) done->thread.join();
        }
    }

    void clearFlow() {
        const std::lock_guard<std::mutex> lock(mutex);
        failure.reset();
        outcome.reset();
    }

    void clearFailure() {
        const std::lock_guard<std::mutex> lock(mutex);
        failure.reset();
    }

    // --- udalosti ---

    void pumpEvents() {
        while (!stopping.load()) {
            const std::vector<ap::device::Event> events = device.waitEvents(500);
            for (const ap::device::Event& event : events) onEvent(event);
            const bool expired = expireIncoming();
            const bool moved = sampleTraffic();
            if (!events.empty() || expired || moved) changed();
        }
    }

    // Jednou za sekundu prida vzorek prenosu; true = graf se zmenil.
    bool sampleTraffic() {
        const Clock::time_point now = Clock::now();
        if (now - traffic_sampled < std::chrono::seconds(1)) return false;
        traffic_sampled = now;
        const std::vector<ap::device::PeerTraffic> totals = device.traffic();
        const std::lock_guard<std::mutex> lock(mutex);
        bool moved = false;
        for (const ap::device::PeerTraffic& total : totals) {
            Traffic&   entry = traffic[hexOf(total.peer_device_id)];
            const auto step = std::make_pair(total.bytes_received - std::min(total.bytes_received, entry.received),
                                             total.bytes_sent - std::min(total.bytes_sent, entry.sent));
            entry.received = total.bytes_received;
            entry.sent = total.bytes_sent;
            // Posun grafu je zmena, dokud v okne neco je.
            for (const auto& sample : entry.recent) moved = moved || sample.first != 0 || sample.second != 0;
            moved = moved || step.first != 0 || step.second != 0;
            entry.recent.push_back(step);
            while (entry.recent.size() > kTrafficWindow) entry.recent.pop_front();
        }
        return moved;
    }

    void onEvent(const ap::device::Event& event) {
        const std::string name = ap::device::eventName(event);
        const Json        fields = eventFields(event);
        std::string       line = name;
        for (const char* key : kLogFields) {
            const auto found = fields.find(key);
            if (found == fields.end() || found->is_null() || (found->is_string() && found->get_ref<const std::string&>().empty())) continue;
            line += " ";
            line += key;
            line += "=";
            line += found->is_string() ? found->get<std::string>() : dumpJson(*found);
        }
        const auto* route_session = std::get_if<ap::device::IncomingSession>(&event);
        if (route_session != nullptr && route_session->application == ap::device::kRouteApplication) {
            routes->serve(route_session->session_id);   // kazdych par minut: bez radku v udalostech
            return;
        }
        if (route_session != nullptr && route_session->application == ap::device::kPunchApplication) {
            routes->serve(route_session->session_id, [this](ap::device::Session& session, const std::function<bool()>& stopping) { ap::device::answerPunch(device, session, stopping); });   // zkouska prime cesty
            return;
        }
        note(line);
        if (const auto* incoming = std::get_if<ap::device::IncomingSession>(&event)) {
            if (incoming->application == kAccessApplication) {
                serveAccess(incoming->session_id);
                return;
            }
        }
        const std::lock_guard<std::mutex> lock(mutex);
        if (const auto* started_registration = std::get_if<ap::device::RegistrationStarted>(&event)) {
            registration_code = started_registration->registration_code;
            failure.reset();
        } else if (const auto* failed = std::get_if<ap::device::OperationFailed>(&event)) {
            const char* text = relayErrorText(failed->error);
            Json        params = Json::object();
            if (failed->retry_after != 0) params["retry_after"] = failed->retry_after;
            failure = Json{{"operation", failed->operation},
                           {"error", failed->error},
                           {"text", text != nullptr ? std::string(text) : "The relay refused the operation (" + failed->error + ")."},
                           {"params", params},
                           {"at", unixSeconds()}};
        } else if (std::holds_alternative<ap::device::RegistrationCompleted>(event)) {
            outcome = Json{{"kind", "registration"}, {"ok", true}, {"code", "registration_completed"}, {"params", Json::object()},
                           {"text", "The account has been created."}};
            registration_code.clear();
            failure.reset();
        } else if (const auto* ended = std::get_if<ap::device::RegistrationEnded>(&event)) {
            outcome = Json{{"kind", "registration"}, {"ok", false}, {"code", "registration_ended"}, {"params", {{"reason", ended->reason}}},
                           {"text", "Registration ended without an account (" + ended->reason + ")."}};
            registration_code.clear();
        } else if (std::holds_alternative<ap::device::DeviceAddCompleted>(event)) {
            outcome = Json{{"kind", "device_add"}, {"ok", true}, {"code", "device_add_completed"}, {"params", Json::object()},
                           {"text", "The device is in the account."}};
            failure.reset();
        } else if (const auto* add_ended = std::get_if<ap::device::DeviceAddEnded>(&event)) {
            outcome = Json{{"kind", "device_add"}, {"ok", false}, {"code", "device_add_ended"}, {"params", {{"reason", add_ended->reason}}},
                           {"text", "Adding ended without a result (" + add_ended->reason + ")."}};
        } else if (std::holds_alternative<ap::device::AccountLost>(event)) {
            outcome = Json{{"kind", "account"}, {"ok", false}, {"code", "account_lost"}, {"params", Json::object()},
                           {"text", "The relay does not know this device in the account (revoked, or the account was created again)."}};
        } else if (const auto* incoming = std::get_if<ap::device::IncomingSession>(&event)) {
            incoming_seen.emplace(hexOf(incoming->session_id), Clock::now());
        } else if (std::holds_alternative<ap::device::Connected>(event)) {
            if (failure.has_value() && failure->value("operation", "") == "connect") failure.reset();
        }
    }

    // Relace vzdaleneho pristupu: rozhoduje knihovna (povoleni prikazu, heslo, povoleni zarizeni).
    // Kdyz je spousteni vypnute, knihovna relaci prijme a volajicimu odpovi "policy_denied".
    // Bez SSH v sestaveni se relace odmitne.
    void serveAccess(const ap::control::Id16& session_id) {
#if defined(APSSH_WITH_SSH)
        if (access != nullptr) {
            Result<std::unique_ptr<ap::device::Session>> accepted = device.acceptIncoming(session_id);
            const Status served = accepted.ok() ? access->serve(accepted.take()) : Status(accepted.error());
            note(served.ok() ? "access_session_accepted" : std::string("access_session_failed ") + errorCodeName(served.code));
            return;
        }
#endif
        const Status rejected = device.rejectIncoming(session_id);
        note(rejected.ok() ? "access_session_rejected reason=unavailable"
                           : std::string("access_session_failed ") + errorCodeName(rejected.code));
    }

    // Prichozi zadosti starsi nez mez odmitne (bez odpovedi = zamitnuto).
    bool expireIncoming() {
        const Clock::time_point  now = Clock::now();
        std::vector<std::string> old;
        {
            const std::lock_guard<std::mutex> lock(mutex);
            for (auto it = incoming_seen.begin(); it != incoming_seen.end();) {
                if (now - it->second >= std::chrono::milliseconds(options.incoming_limit_ms)) {
                    old.push_back(it->first);
                    it = incoming_seen.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (const std::string& key : old) {
            Result<std::vector<uint8_t>> bytes = ap::codec::fromHex(key);
            if (!bytes.ok() || bytes.value().size() != 16) continue;
            ap::control::Id16 id{};
            std::copy(bytes.value().begin(), bytes.value().end(), id.begin());
            if (device.rejectIncoming(id).ok()) note("incoming_expired");
        }
        return !old.empty();
    }

    // --- snimek ---

    Json accessSnapshot(const std::vector<ap::device::DeviceRecord>& devices) {
        Json result = {{"available", access_available}, {"error", access_error}, {"allow_exec", false}, {"grants", Json::array()}};
#if defined(APSSH_WITH_SSH)
        if (access == nullptr) return result;
        const access::AccessService::Info info = access->info();
        result["account"] = info.account;
        result["host_key_fingerprint"] = info.host_key_fingerprint;
        result["allow_exec"] = info.allow_exec;
        result["password_set"] = access_password == nullptr || access_password->isSet();
        result["password_min"] = access::kAccessPasswordMin;
        result["verifier"] = info.verifier;
        result["verifier_available"] = info.verifier_available;
        result["verifier_test_only"] = info.verifier_test_only;
        result["connections"] = info.connections;
        Json grants = Json::array();
        for (const access::AccessService::Grant& grant : access->grants()) {
            std::string name;
            for (const ap::device::DeviceRecord& record : devices) {
                if (record.device_id == grant.device_id) name = record.name;
            }
            grants.push_back({{"device_id", hexOf(grant.device_id)}, {"name", name}, {"granted_at_ms", grant.granted_at_ms}});
        }
        result["grants"] = std::move(grants);
#else
        (void)devices;
#endif
        return result;
    }

    Json snapshot() {
        const ap::device::DeviceStatus                 status = device.status();
        const std::vector<ap::device::DeviceRecord>    devices = device.devices();
        const std::vector<ap::device::PendingRequest>  requests = device.pendingRequests();
        const std::vector<ap::device::IncomingSession> incoming = device.pendingIncoming();
        const std::vector<ap::device::SessionInfo>     open_sessions = device.sessions();
        Json                                       access_json = accessSnapshot(devices);

        Json state = Json::object();
        state["status"] = statusJson(status);
        Json device_list = Json::array();
        for (const ap::device::DeviceRecord& record : devices) device_list.push_back(deviceJson(record));
        state["devices"] = std::move(device_list);
        Json request_list = Json::array();
        for (const ap::device::PendingRequest& request : requests) request_list.push_back(requestJson(request));
        state["pending_requests"] = std::move(request_list);

        const Clock::time_point           now = Clock::now();
        const std::lock_guard<std::mutex> lock(mutex);
        // Relace vzdaleneho pristupu vyrizuje cerpadlo hned; v okamziku mezi udalosti a prijetim se neukazuji.
        Json incoming_list = Json::array();
        for (const ap::device::IncomingSession& entry : incoming) {
            if (entry.application == kAccessApplication || entry.application == ap::device::kRouteApplication || entry.application == ap::device::kPunchApplication)
                continue;
            const std::string key = hexOf(entry.session_id);
            const Clock::time_point arrived = incoming_seen.emplace(key, now).first->second;
            const long long waited_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - arrived).count();
            const long long remaining = std::max<long long>(0, (options.incoming_limit_ms - waited_ms) / 1000);
            incoming_list.push_back({{"session_id", key},
                                     {"from_device_id", hexOf(entry.from_device_id)},
                                     {"from_device_name", entry.from_device_name},
                                     {"application", entry.application},
                                     {"remaining_s", remaining},
                                     {"supported", entry.application == kTestApplication}});
        }
        state["pending_incoming"] = std::move(incoming_list);
        // Relace prikazu se neukazuji: drzi je knihovna a pocet bezicich je v access.connections.
        Json session_list = Json::array();
        for (const ap::device::SessionInfo& info : open_sessions) {
            if (info.application == kAccessApplication || info.application == ap::device::kRouteApplication || info.application == ap::device::kPunchApplication)
                continue;
            const std::string key = hexOf(info.session_id);
            session_list.push_back({{"session_id", key},
                                    {"peer_device_id", hexOf(info.peer_device_id)},
                                    {"peer_name", info.peer_name},
                                    {"application", info.application},
                                    {"incoming", info.incoming},
                                    {"path", info.path},
                                    {"path_reason", info.path_reason},
                                    {"path_detail", info.path_detail},
                                    {"opened_at_ms", info.opened_at_ms},
                                    {"bytes_sent", info.bytes_sent},
                                    {"bytes_received", info.bytes_received},
                                    {"closable", sessions.count(key) != 0}});
        }
        state["sessions"] = std::move(session_list);
        Json traffic_map = Json::object();
        for (const auto& [key, entry] : traffic) {
            Json recent = Json::array();
            for (const auto& sample : entry.recent) recent.push_back({sample.first, sample.second});
            traffic_map[key] = {{"received", entry.received}, {"sent", entry.sent}, {"recent", std::move(recent)}};
        }
        state["traffic"] = std::move(traffic_map);
        Json route_map = Json::object();
        const auto hopsJson = [&](const std::vector<net::RouteHop>& list) {
            Json out = Json::array();
            for (const net::RouteHop& hop : list) {
                out.push_back({{"ttl", hop.ttl},
                               {"ip", net::addressText(hop.address)},
                               {"name", hop.address.empty() ? std::string() : routes->name(hop.address)},
                               {"ms", hop.rtt_ms}});
            }
            return out;
        };
        for (const ap::device::RouteShare::Known& known : routes->routes()) {
            route_map[hexOf(known.device_id)] = {{"measured_at", known.report.measured_at},
                                                 {"reached", known.report.reached},
                                                 {"hops", hopsJson(known.report.hops)},
                                                 {"path", known.direct.path},
                                                 {"direct_endpoint", known.direct.endpoint},
                                                 {"direct_reason", known.direct.reason},
                                                 {"direct_detail", known.direct.detail},
                                                 {"direct_active", known.direct.active},
                                                 {"direct_updated_at", known.direct.updated_at},
                                                 {"direct_measured_at", known.direct.measured_at},
                                                 {"direct_reached", known.direct.reached},
                                                 {"direct_hops", hopsJson(known.direct.hops)}};
        }
        state["routes"] = std::move(route_map);
        state["registration_code"] = registration_code;
        state["failure"] = failure.has_value() ? *failure : Json(nullptr);
        state["outcome"] = outcome.has_value() ? *outcome : Json(nullptr);
        Json test_map = Json::object();
        for (const auto& [key, value] : tests) test_map[key] = value;
        state["tests"] = std::move(test_map);
        Json log_lines = Json::array();
        for (const std::string& line : log) log_lines.push_back(line);
        state["log"] = std::move(log_lines);
        state["test_application"] = kTestApplication;
        state["access_application"] = kAccessApplication;
        state["access"] = std::move(access_json);
        Json remote_map = Json::object();
        for (const auto& [key, value] : remote) remote_map[key] = value;
        state["remote"] = std::move(remote_map);
        state["app_version"] = options.app_version.empty() ? status.version : options.app_version;
        return state;
    }

    // --- spojeni a nastaveni ---

    std::optional<Problem> connect() {
        if (device.status().started) return std::nullopt;
        const Status started_now = device.connect();
        if (!started_now.ok()) {
            Problem item = started_now.code == ErrorCode::VerificationFailed
                               ? problem(409, "service_key_mismatch",
                                         "The relay proved itself with a different service key than the one pinned in the profile. "
                                         "The connection was not opened. (" + started_now.message + ")",
                                         Json{{"detail", started_now.message}})
                               : libraryProblem("connect", started_now);
            fail("connect", item);
            return item;
        }
        changed();
        return std::nullopt;
    }

    std::optional<Problem> disconnect() {
        device.disconnect();
        changed();
        return std::nullopt;
    }

    std::optional<Problem> applySettings(const Json& values) {
        static const std::array<const char*, 8> kAllowed = {"relay", "realm", "role", "name", "log.level", "language", "proxy", "direct"};
        std::vector<std::string> unknown;
        bool                     all_text = true;
        for (auto it = values.begin(); it != values.end(); ++it) {
            if (std::find_if(kAllowed.begin(), kAllowed.end(), [&](const char* key) { return it.key() == key; }) == kAllowed.end()) {
                unknown.push_back(it.key());
            }
            if (!it->is_string()) all_text = false;
        }
        if (!unknown.empty()) {
            std::sort(unknown.begin(), unknown.end());
            std::string keys;
            for (const std::string& key : unknown) keys += (keys.empty() ? "" : ", ") + key;
            return problem(400, "unknown_setting", "Unknown setting: " + keys + ".", Json{{"keys", keys}});
        }
        if (!all_text) return problem(400, "setting_not_text", "Setting values must be text.");
        const auto text = [&](const char* key) -> std::optional<std::string> {
            const auto found = values.find(key);
            if (found == values.end()) return std::nullopt;
            return found->get<std::string>();
        };
        if (const auto role = text("role"); role && *role != "client" && *role != "server" && *role != "both") {
            return problem(400, "invalid_role", "The role must be client, server or both.");
        }
        if (const auto level = text("log.level");
            level && *level != "debug" && *level != "info" && *level != "warning" && *level != "error" && *level != "off") {
            return problem(400, "invalid_log_level", "Unknown log level.");
        }
        if (const auto language = text("language"); language && *language != "en" && *language != "cs") {
            return problem(400, "invalid_language", "The language must be en or cs.");
        }
        const ap::device::DeviceStatus status = device.status();
        const auto current = [&](const std::string& key) -> std::string {
            if (key == "relay") return status.settings.relay;
            if (key == "realm") return status.settings.realm;
            if (key == "role") return ap::control::deviceRoleName(status.settings.role);
            if (key == "name") return status.settings.name;
            if (key == "log.level") return status.settings.log_level;
            if (key == "proxy") return status.settings.proxy;
            if (key == "direct") return status.settings.direct;
            return status.settings.language;
        };
        std::map<std::string, std::string> changes;
        for (auto it = values.begin(); it != values.end(); ++it) {
            const std::string value(trimmedText(it->get_ref<const std::string&>()));
            if (value != current(it.key())) changes[it.key()] = value;
        }
        // Navazane spojeni zmena proxy neprerusi; behem marnych pokusu se ale spojeni zacne znovu.
        const bool retry_with_proxy = changes.count("proxy") != 0 && status.started && !status.connected;
        for (const char* quiet : {"log.level", "language", "proxy", "direct"}) {   // plati bez preruseni spojeni
            const auto found = changes.find(quiet);
            if (found == changes.end()) continue;
            if (auto failed = call("settings", device.setSetting(quiet, found->second))) return failed;
            changes.erase(found);
        }
        if (const auto name = changes.find("name"); name != changes.end() && name->second.empty()) {
            return problem(400, "empty_name", "The device name must not be empty.");
        }
        // Jmeno zarizeni s uctem je v podepsanem seznamu - meni ho prejmenovani (za behu spojeni);
        // bez uctu je to obycejne nastaveni jako ostatni.
        std::optional<std::string> renamed;
        if (status.registration == ap::profile::RegistrationState::Registered) {
            if (const auto name = changes.find("name"); name != changes.end()) {
                renamed = name->second;
                changes.erase(name);
            }
        }
        if (changes.empty() && retry_with_proxy) {
            device.disconnect();
            if (auto failed = connect()) return failed;
        }
        if (!changes.empty()) {
            const bool was_started = status.started;
            if (was_started) device.disconnect();
            for (const auto& [key, value] : changes) {
                if (auto failed = call("settings", device.setSetting(key, value))) return failed;
            }
            if (was_started && !device.status().settings.relay.empty()) {
                if (auto failed = connect()) return failed;
            }
        }
        if (renamed.has_value()) {
            if (auto failed = call("rename", device.rename(status.device_id, *renamed))) return failed;
        }
        changed();
        return std::nullopt;
    }

    // --- prichozi relace ---

    std::optional<Problem> acceptIncoming(const ap::control::Id16& session_id) {
        std::optional<ap::device::IncomingSession> entry;
        for (const ap::device::IncomingSession& pending : device.pendingIncoming()) {
            if (pending.session_id == session_id) entry = pending;
        }
        if (!entry.has_value()) return problem(404, "incoming_gone", "The request is gone (it expired or the other side cancelled it).");
        if (entry->application != kTestApplication) {
            return problem(409, "application_unsupported", "Application " + entry->application + " is not available yet.",
                           Json{{"application", entry->application}});
        }
        Result<std::unique_ptr<ap::device::Session>> accepted = device.acceptIncoming(session_id);
        if (!accepted.ok()) {
            Problem item = libraryProblem("incoming_accept", accepted.error());
            fail("incoming_accept", item);
            return item;
        }
        const std::string                      key = hexOf(session_id);
        const std::shared_ptr<ap::device::Session> session(accepted.take().release());
        {
            const std::lock_guard<std::mutex> lock(mutex);
            incoming_seen.erase(key);
            sessions[key] = session;
        }
        spawn([this, key, session] { runEcho(key, session); });
        changed();
        return std::nullopt;
    }

    // Prijata relace aplikace apsshtest: vraci vse, co prijde (jako `apssh listen`).
    void runEcho(const std::string& key, const std::shared_ptr<ap::device::Session>& session) {
        uint64_t     total = 0;
        const Status open = session->waitOpen(options.incoming_limit_ms);
        if (open.ok()) {
            while (!stopping.load()) {
                const ap::device::Session::Received received = session->receive(1000);
                if (!received.data.empty()) {
                    total += received.data.size();
                    if (!session->send(received.data).ok()) break;
                }
                if (received.closed) break;
            }
            note("echo_finished bytes=" + std::to_string(total));
        } else {
            note("echo_failed " + libraryText(open));
        }
        {
            const std::lock_guard<std::mutex> lock(mutex);
            sessions.erase(key);
        }
        session->close();
        changed();
    }

    // --- zkouska spojeni (ozvena + rychlost) ---

    void testUpdate(const std::string& key, const Json& fields) {
        {
            const std::lock_guard<std::mutex> lock(mutex);
            Json& entry = tests[key];
            if (!entry.is_object()) entry = Json::object();
            for (auto it = fields.begin(); it != fields.end(); ++it) entry[it.key()] = *it;
        }
        changed();
    }

    std::vector<uint8_t> receiveExactly(ap::device::Session& session, size_t size, int timeout_ms) {
        const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
        std::vector<uint8_t>    received;
        received.reserve(size);
        while (received.size() < size && !stopping.load()) {
            if (Clock::now() >= deadline) break;
            const ap::device::Session::Received got = session.receive(500);
            received.insert(received.end(), got.data.begin(), got.data.end());
            if (got.closed) break;
        }
        return received;
    }

    void runTest(const ap::control::DeviceId& device_id, size_t size) {
        const std::string                key = hexOf(device_id);
        std::shared_ptr<ap::device::Session> session;
        std::string                      session_key;
        const auto failed = [&](const Problem& item) {
            testUpdate(key, Json{{"phase", "failed"}, {"ok", false}, {"error", item.code}, {"text", item.text}, {"params", item.params},
                                 {"finished_at", unixSeconds()}});
        };
        const auto libraryFailure = [&](const Error& error) {
            Problem item = problem(409, "library_error", libraryText(error), Json{{"name", errorCodeName(error.code)}, {"detail", error.message}});
            const std::string ending = "did not open: closed";
            if (session != nullptr && error.message.size() >= ending.size() &&
                error.message.compare(error.message.size() - ending.size(), ending.size(), ending) == 0) {
                // Fasada hlasi odmitnuti i nevyrizenou zadost jako VerificationFailed "... closed".
                item = problem(409, "not_accepted", "The other side did not accept the session (it rejected it, or did not answer within 30 s).");
            } else if (session != nullptr && (error.code == ErrorCode::Io || error.code == ErrorCode::Timeout)) {
                item = problem(409, "no_answer", libraryText(error) + " - the other side did not accept the session or did not answer within 30 s",
                               Json{{"name", errorCodeName(error.code)}, {"detail", error.message}});
            }
            failed(item);
            note(std::string("test_failed ") + errorCodeName(error.code));
        };
        const Clock::time_point started_at = Clock::now();
        Result<std::unique_ptr<ap::device::Session>> opened = device.connectTo(device_id, kTestApplication, 30000);
        if (!opened.ok()) {
            libraryFailure(opened.error());
            return;
        }
        session = std::shared_ptr<ap::device::Session>(opened.take().release());
        session_key = hexOf(session->sessionId());
        {
            const std::lock_guard<std::mutex> lock(mutex);
            sessions[session_key] = session;
        }
        const auto finish = [&] {
            {
                const std::lock_guard<std::mutex> lock(mutex);
                sessions.erase(session_key);
            }
            session->close();
            changed();
        };
        testUpdate(key, Json{{"phase", "waiting_peer"}});
        const Status open = session->waitOpen(options.incoming_limit_ms + 5000);
        if (!open.ok()) {
            libraryFailure(open);
            finish();
            return;
        }
        const double setup_s = std::chrono::duration<double>(Clock::now() - started_at).count();
        testUpdate(key, Json{{"phase", "measuring"}, {"setup_s", std::round(setup_s * 1000.0) / 1000.0}});

        // Ozvena: male bloky tam a zpet. Data zkousky nejsou tajemstvi - staci rychly generator.
        std::array<uint8_t, 8> seed_bytes{};
        (void)crypto::randomBytes(seed_bytes);
        uint64_t seed = 0;
        for (const uint8_t byte : seed_bytes) seed = (seed << 8) | byte;
        std::mt19937_64     generator(seed);
        std::vector<double> round_trips;
        for (int round = 0; round < 5; ++round) {
            std::vector<uint8_t> probe(32);
            for (uint8_t& byte : probe) byte = static_cast<uint8_t>(generator());
            const Clock::time_point sent_at = Clock::now();
            const Status            sent = session->send(probe);
            if (!sent.ok()) {
                libraryFailure(sent);
                finish();
                return;
            }
            if (receiveExactly(*session, probe.size(), 15000) != probe) {
                failed(problem(409, "echo_mismatch", "The echo did not return the same data."));
                note("test_failed data");
                finish();
                return;
            }
            round_trips.push_back(std::chrono::duration<double, std::milli>(Clock::now() - sent_at).count());
        }
        std::sort(round_trips.begin(), round_trips.end());
        const double rtt_ms = round_trips[round_trips.size() / 2];

        // Rychlost: odesilani ve vlastnim vlakne, protejsek vraci hned (zpetny tlak obema smery).
        std::vector<uint8_t> payload(size);
        for (size_t index = 0; index < size; index += 8) {
            const uint64_t value = generator();
            for (size_t part = 0; part < 8 && index + part < size; ++part) payload[index + part] = static_cast<uint8_t>(value >> (part * 8));
        }
        Status                  sender_status = okStatus();
        const Clock::time_point transfer_started = Clock::now();
        std::thread             sender([&] {
            for (size_t offset = 0; offset < payload.size() && sender_status.ok() && !stopping.load(); offset += kSendChunk) {
                const size_t chunk = std::min(kSendChunk, payload.size() - offset);
                sender_status = session->send(ap::control::ByteView(payload.data() + offset, chunk));
            }
        });
        const std::vector<uint8_t> returned = receiveExactly(*session, size, 120000);
        const double               seconds = std::chrono::duration<double>(Clock::now() - transfer_started).count();
        if (returned.size() < size) session->close();   // odblokuje odesilani
        sender.join();
        if (!sender_status.ok()) {
            libraryFailure(sender_status);
            finish();
            return;
        }
        if (returned != payload) {
            const bool differs = returned.size() == size;
            failed(problem(409, "returned_short",
                           "Returned " + std::to_string(returned.size()) + " of " + std::to_string(size) + " B" + (differs ? ", the data differ." : "."),
                           Json{{"returned", returned.size()}, {"size", size}, {"differs", differs}}));
            note("test_failed data");
            finish();
            return;
        }
        Json done = {{"phase", "done"},
                     {"ok", true},
                     {"path", session->path()},
                     {"path_reason", session->pathReason()},
                     {"path_detail", session->pathDetail()},
                     {"rtt_ms", std::round(rtt_ms * 10.0) / 10.0},
                     {"bytes", size},
                     {"seconds", std::round(seconds * 1000.0) / 1000.0},
                     {"mib_s", nullptr},
                     {"finished_at", unixSeconds()}};
        if (seconds > 0 && size != 0) done["mib_s"] = std::round(static_cast<double>(size) / (1024.0 * 1024.0) / seconds * 100.0) / 100.0;
        testUpdate(key, done);
        note("test_finished bytes=" + std::to_string(size));
        finish();
    }

    std::optional<Problem> startTest(const ap::control::DeviceId& device_id, const Json& body) {
        int64_t size = kTestSizeDefault;
        if (const auto found = body.find("size"); found != body.end()) {
            if (!found->is_number_integer()) size = -1;
            else size = found->get<int64_t>();
        }
        if (size < 0 || size > kTestSizeMax) {
            return problem(400, "invalid_test_size", "The test size must be 0 to " + std::to_string(kTestSizeMax) + " B.",
                           Json{{"max", kTestSizeMax}});
        }
        if (device.status().settings.role == ap::control::DeviceRole::Server) {
            return problem(409, "server_role", "A device with the role \"receive only\" does not connect.");
        }
        const std::string key = hexOf(device_id);
        {
            const std::lock_guard<std::mutex> lock(mutex);
            const auto found = tests.find(key);
            if (found != tests.end()) {
                const std::string phase = found->second.value("phase", "");
                if (phase == "connecting" || phase == "waiting_peer" || phase == "measuring") {
                    return problem(409, "test_running", "A test with this device is already running.");
                }
            }
            tests[key] = Json{{"phase", "connecting"}, {"size", size}, {"started_at", unixSeconds()}};
        }
        spawn([this, device_id, size] { runTest(device_id, static_cast<size_t>(size)); });
        changed();
        return std::nullopt;
    }

    // --- prikazy (cil a volajici) ---

    std::optional<Problem> needAccess() {
#if defined(APSSH_WITH_SSH)
        if (access != nullptr) return std::nullopt;
        return problem(409, "access_failed", "The command service did not open: " + (access_error.empty() ? std::string("unknown error") : access_error),
                       Json{{"detail", access_error}});
#else
        return problem(409, "no_ssh", "This library cannot run commands on another device (it is built without SSH).");
#endif
    }

    Problem noSsh() const { return problem(409, "no_ssh", "This library cannot run commands on another device (it is built without SSH)."); }

    std::optional<Problem> setAllowExec(const Json& body) {
        const auto found = body.find("allow");
        if (found == body.end() || !found->is_boolean()) return problem(400, "invalid_allow", "The field allow must be true or false.");
        if (auto missing = needAccess()) return missing;
#if defined(APSSH_WITH_SSH)
        const bool allow = found->get<bool>();
        if (allow && access_password != nullptr && !access_password->isSet()) {
            return problem(409, "no_access_password", "Set the access password of this computer first.");
        }
        access->setAllowExec(allow);
        note(std::string("access_allow_exec ") + (allow ? "on" : "off"));
#endif
        changed();
        return std::nullopt;
    }

    // Nastavi (nebo zmeni) vlastni pristupove heslo a povoli prikazy. Heslo se z tela vyjme a prepise.
    // Zmena hesla odvola povoleni: dalsi prikaz kazdeho zarizeni chce nove heslo.
    std::optional<Problem> setAccessPassword(Json& body) {
        std::optional<crypto::SecretBytes> password;
        if (const auto found = body.find("password"); found != body.end()) {
            if (found->is_string()) {
                std::string& value = found->get_ref<std::string&>();
                if (codePoints(value) <= kPasswordMax && value.find('\0') == std::string::npos) {
                    password.emplace(crypto::ByteView(reinterpret_cast<const uint8_t*>(value.data()), value.size()));
                }
                wipe(value);
            }
            body.erase(found);
        }
        if (auto missing = needAccess()) return missing;
#if defined(APSSH_WITH_SSH)
        if (access_password == nullptr) return problem(409, "test_verifier", "The service runs with the test verifier.");
        if (!password.has_value() || !access_password->set(std::move(*password))) {
            return problem(400, "invalid_access_password",
                           "The access password must have at least " + std::to_string(access::kAccessPasswordMin) + " characters.",
                           Json{{"min", access::kAccessPasswordMin}});
        }
        (void)access->revokeAll();
        access->setAllowExec(true);
        note("access_password_set");
#endif
        changed();
        return std::nullopt;
    }

    std::optional<Problem> revokeAccess(const ap::control::DeviceId& device_id) {
        if (auto missing = needAccess()) return missing;
#if defined(APSSH_WITH_SSH)
        if (!access->revoke(device_id)) return problem(404, "no_grant", "The device has no access grant.");
        note("access_revoked");
#else
        (void)device_id;
#endif
        changed();
        return std::nullopt;
    }

    void remoteUpdate(const std::string& key, const Json& fields) {
        {
            const std::lock_guard<std::mutex> lock(mutex);
            Json& entry = remote[key];
            if (!entry.is_object()) entry = Json{{"granted", nullptr}, {"running", false}};
            for (auto it = fields.begin(); it != fields.end(); ++it) entry[it.key()] = *it;
        }
        changed();
    }

    // Jeden prikaz na zarizeni uctu = nejvys jeden pokus s heslem. Heslo jde jen parametrem do
    // knihovny; nezapisuje se nikam, ani do textu vysledku.
    Result<Json> execCommand(const ap::control::DeviceId& device_id, const std::string& command, std::optional<crypto::SecretBytes> password) {
        if (!access_available) return makeError(ErrorCode::Unsupported, "no_ssh");
        (void)command;
        (void)device_id;
#if !defined(APSSH_WITH_SSH)
        password.reset();
        return makeError(ErrorCode::Unsupported, "no_ssh");
#else
        const std::string key = hexOf(device_id);
        {
            const std::lock_guard<std::mutex> lock(mutex);
            Json& entry = remote[key];
            if (!entry.is_object()) entry = Json{{"granted", nullptr}, {"running", false}};
            if (entry.value("running", false)) return makeError(ErrorCode::Busy, "exec_running");
            entry["running"] = true;
        }
        changed();
        ssh::ExecRequest request;
        request.command = command;
        request.timeout_ms = kExecTimeoutMs;
        // Vystup se sbira po proudech s mezi stranky (+1 bajt, aby bylo poznat zkraceni): knihovna by
        // jinak drzela az 16 MiB spolecne pro stdout a stderr a dlouhy stdout by vytlacil stderr.
        std::vector<uint8_t> collected[2];
        request.on_output = [&collected](std::span<const uint8_t> data, bool is_stderr) {
            std::vector<uint8_t>& target = collected[is_stderr ? 1 : 0];
            const size_t          room = kExecOutputMax + 1 - std::min(target.size(), kExecOutputMax + 1);
            target.insert(target.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(std::min(room, data.size())));
        };
        access::ConnectOptions connect_options;
        if (password.has_value()) {
            // Jedina kopie hesla; pri prvnim dotazu cile se vyda a zahodi. Jedno volani = jeden pokus.
            auto secret = std::make_shared<std::optional<crypto::SecretBytes>>(std::move(password));
            password.reset();
            connect_options.max_password_attempts = 1;
            connect_options.password = [secret](const ssh::PasswordRequest&) -> std::optional<crypto::SecretBytes> {
                std::optional<crypto::SecretBytes> out = std::move(*secret);
                secret->reset();
                return out;
            };
        }
        Result<access::ExecOutcome> done = access::exec(device, device_id, request, connect_options);
        connect_options.password = nullptr;
        Json fields = {{"running", false}};
        Json result;
        if (done.ok()) {
            const access::ExecOutcome& finished = done.value();
            fields["granted"] = true;
            const auto [stdout_text, stdout_clipped] = clipOutput(collected[0], kExecOutputMax);
            const auto [stderr_text, stderr_clipped] = clipOutput(collected[1], kExecOutputMax);
            note("exec_finished exit=" + (finished.result.exit_status >= 0 ? std::to_string(finished.result.exit_status) : std::string("None")));
            result = {{"ok", true},
                      {"exit_status", nullptr},
                      {"exit_signal", finished.result.exit_signal},
                      {"stdout", stdout_text},
                      {"stderr", stderr_text},
                      {"stdout_truncated", stdout_clipped},
                      {"stderr_truncated", stderr_clipped},
                      {"used_password", finished.used_password},
                      {"host_key_fingerprint", finished.host_key_fingerprint}};
            if (finished.result.exit_status >= 0) result["exit_status"] = finished.result.exit_status;
        } else {
            const ExecReason reason = execReason(done.error());
            if (reason.reason == "password_required" || reason.reason == "bad_password" || reason.reason == "blocked") fields["granted"] = false;
            note("exec_failed reason=" + reason.reason);
            result = {{"ok", false}, {"reason", reason.reason}, {"text", reason.text}};
            if (!reason.params.empty()) result["params"] = reason.params;
        }
        remoteUpdate(key, fields);
        return result;
#endif
    }

    std::optional<Problem> endAccess(const ap::control::DeviceId& device_id) {
        if (!access_available) return noSsh();
#if defined(APSSH_WITH_SSH)
        const Status ended = access::endAccess(device, device_id);
        if (!ended.ok()) {
            const ExecReason reason = execReason(ended);
            return problem(409, "end_access_failed", "The access grant could not be ended: " + reason.text,
                           Json{{"reason", reason.reason}, {"detail", ended.message}});
        }
        note("access_end_requested");
        remoteUpdate(hexOf(device_id), Json{{"granted", false}});
#else
        (void)device_id;
#endif
        return std::nullopt;
    }

    // --- akce ---

    LocalService::Reply reply(const std::optional<Problem>& failed) {
        if (failed.has_value()) return {failed->status, problemBody(*failed)};
        return {200, dumpJson(snapshot())};
    }

    static std::optional<std::string> textField(const Json& body, const char* key, size_t limit) {
        const auto found = body.find(key);
        if (found == body.end() || !found->is_string()) return std::nullopt;
        const std::string& value = found->get_ref<const std::string&>();
        const std::string_view trimmed = trimmedText(value);
        if (trimmed.empty() || codePoints(value) > limit) return std::nullopt;
        return std::string(trimmed);
    }

    static Problem invalidField(const char* key) {
        return problem(400, "invalid_field", std::string("Missing or invalid field ") + key + ".", Json{{"field", key}});
    }

    // Kod z autentikatoru: jen cislice (mezery se zahodi). Nikam se neuklada.
    static std::optional<std::string> codeField(const Json& body) {
        const auto found = body.find("code");
        if (found == body.end() || !found->is_string()) return std::nullopt;
        std::string code;
        for (const char c : found->get_ref<const std::string&>()) {
            if (c != ' ') code += c;
        }
        if (code.size() < 4 || code.size() > 10) return std::nullopt;
        for (const char c : code) {
            if (c < '0' || c > '9') return std::nullopt;
        }
        return code;
    }

    static Problem invalidCode() { return problem(400, "invalid_code", "The authenticator code is digits (usually 6)."); }

    LocalService::Reply action(std::string_view name, std::string_view text) {
        static const std::array<std::string_view, 25> kActions = {
            "connect",          "disconnect",       "settings",        "register",         "register/code",
            "register/cancel",  "device-add",       "device-add/code", "device-add/confirm-pairing",
            "device-add/discard", "outcome/dismiss", "requests/approve", "requests/reject", "devices/rename",
            "devices/revoke",   "devices/test",     "incoming/accept", "incoming/reject",  "sessions/close",
            "devices/end-access", "access/allow",    "access/revoke",   "account/reset",    "service-key/forget",
            "access/password"};
        if (name != "exec" && std::find(kActions.begin(), kActions.end(), name) == kActions.end()) {
            return reply(problem(404, "unknown_action", "Unknown action."));
        }
        Json body = Json::parse(text.begin(), text.end(), nullptr, false);
        if (body.is_discarded()) return reply(problem(400, "not_json", "The body is not JSON."));
        if (!body.is_object()) return reply(problem(400, "not_object", "The body must be a JSON object."));

        if (name == "exec") return execAction(body);
        if (name == "connect") return reply(connect());
        if (name == "disconnect") return reply(disconnect());
        if (name == "settings") {
            const auto values = body.find("values");
            return reply(applySettings(values != body.end() && values->is_object() ? *values : Json::object()));
        }
        if (name == "register" || name == "device-add") {
            const std::optional<std::string> email = textField(body, "email", 254);
            if (!email.has_value()) return reply(invalidField("email"));
            clearFlow();
            const bool registration = name == "register";
            if (auto failed = call(registration ? "registration" : "device_add",
                                   registration ? device.registerAccount(*email) : device.requestDeviceAdd(*email))) {
                return reply(failed);
            }
            changed();
            return reply(std::nullopt);
        }
        if (name == "register/code" || name == "device-add/code") {
            std::optional<std::string> code = codeField(body);
            if (!code.has_value()) return reply(invalidCode());
            clearFailure();
            const bool registration = name == "register/code";
            const Status sent = registration ? device.completeRegistration(*code) : device.confirmDeviceAdd(*code);
            wipe(*code);
            if (auto failed = call(registration ? "registration" : "device_add", sent)) return reply(failed);
            changed();
            return reply(std::nullopt);
        }
        if (name == "register/cancel") return simple("registration_cancel", device.cancelRegistration());
        if (name == "device-add/confirm-pairing") return simple("pairing_code", device.confirmPairingCode());
        if (name == "device-add/discard") return simple("device_add_discard", device.discardDeviceAdd());
        if (name == "outcome/dismiss") {
            clearFlow();
            changed();
            return reply(std::nullopt);
        }
        if (name == "requests/approve" || name == "requests/reject") {
            const auto id = hexField<16>(body, "pairing_id");
            if (!id.has_value()) return reply(invalidHex("pairing_id"));
            return name == "requests/approve" ? simple("approve", device.approveDeviceAdd(*id)) : simple("reject", device.rejectDeviceAdd(*id));
        }
        if (name == "incoming/accept" || name == "incoming/reject" || name == "sessions/close") {
            const auto id = hexField<16>(body, "session_id");
            if (!id.has_value()) return reply(invalidHex("session_id"));
            if (name == "incoming/accept") return reply(acceptIncoming(*id));
            if (name == "incoming/reject") {
                if (auto failed = call("incoming_reject", device.rejectIncoming(*id))) return reply(failed);
                {
                    const std::lock_guard<std::mutex> lock(mutex);
                    incoming_seen.erase(hexOf(*id));
                }
                changed();
                return reply(std::nullopt);
            }
            std::shared_ptr<ap::device::Session> session;
            {
                const std::lock_guard<std::mutex> lock(mutex);
                const auto found = sessions.find(hexOf(*id));
                if (found != sessions.end()) session = found->second;
            }
            if (session == nullptr) return reply(problem(404, "session_not_open", "The session is not open."));
            session->close();
            changed();
            return reply(std::nullopt);
        }
        if (name == "account/reset" || name == "service-key/forget") {
            if (device.status().started) device.disconnect();
            const bool reset = name == "account/reset";
            if (auto failed = call(reset ? "account_reset" : "service_key_forget", reset ? device.resetAccount() : device.forgetServiceKey())) {
                return reply(failed);
            }
            if (reset) clearFlow();
            changed();
            return reply(std::nullopt);
        }
        if (name == "access/allow") return reply(setAllowExec(body));
        if (name == "access/password") return reply(setAccessPassword(body));
        // Zbyvaji akce nad zarizenim uctu (device_id).
        const auto id = hexField<32>(body, "device_id");
        if (!id.has_value()) return reply(invalidHex("device_id"));
        if (name == "devices/rename") {
            const std::optional<std::string> new_name = textField(body, "name", 64);
            if (!new_name.has_value()) return reply(invalidField("name"));
            return simple("rename", device.rename(*id, *new_name));
        }
        if (name == "devices/revoke") return simple("revoke", device.revoke(*id));
        if (name == "devices/test") return reply(startTest(*id, body));
        if (name == "devices/end-access") return reply(endAccess(*id));
        return reply(revokeAccess(*id));   // access/revoke
    }

    LocalService::Reply simple(const std::string& operation, const Status& status) {
        if (auto failed = call(operation, status)) return reply(failed);
        changed();
        return reply(std::nullopt);
    }

    LocalService::Reply execAction(Json& body) {
        // Heslo uctu cile se z tela vyjme a prepise; prazdne = bez hesla.
        std::optional<crypto::SecretBytes> password;
        bool                               password_bad = false;
        if (const auto found = body.find("password"); found != body.end()) {
            if (found->is_string()) {
                std::string& value = found->get_ref<std::string&>();
                if (codePoints(value) > kPasswordMax || value.find('\0') != std::string::npos) password_bad = true;
                else if (!value.empty()) password.emplace(crypto::ByteView(reinterpret_cast<const uint8_t*>(value.data()), value.size()));
                wipe(value);
            } else if (!found->is_null()) {
                password_bad = true;
            }
            body.erase(found);
        }
        if (password_bad) {
            return reply(problem(400, "invalid_password", "The password must be text of up to " + std::to_string(kPasswordMax) + " characters.",
                                 Json{{"max", kPasswordMax}}));
        }
        const auto id = hexField<32>(body, "device_id");
        if (!id.has_value()) return reply(invalidHex("device_id"));
        const auto command = body.find("command");
        if (command == body.end() || !command->is_string() || trimmedText(command->get_ref<const std::string&>()).empty() ||
            codePoints(command->get_ref<const std::string&>()) > kCommandMax ||
            command->get_ref<const std::string&>().find('\0') != std::string::npos) {
            return reply(problem(400, "invalid_command", "The command is required text of up to " + std::to_string(kCommandMax) + " characters.",
                                 Json{{"max", kCommandMax}}));
        }
        if (!access_available) return reply(noSsh());
        if (device.status().settings.role == ap::control::DeviceRole::Server) {
            return reply(problem(409, "server_role", "A device with the role \"receive only\" does not connect."));
        }
        Result<Json> result = execCommand(*id, command->get<std::string>(), std::move(password));
        if (!result.ok()) {
            if (result.error().message == "exec_running") return reply(problem(409, "exec_running", "A command is already running on this device."));
            return reply(noSsh());
        }
        return {200, dumpJson(result.value())};
    }
};

// ---- LocalService --------------------------------------------------------------------------------------

LocalService::LocalService(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

LocalService::~LocalService() { close(); }

bool LocalService::setAccessPassword(std::string_view password) {
#if defined(APSSH_WITH_SSH)
    if (impl_->access == nullptr || impl_->access_password == nullptr) return false;
    if (!impl_->access_password->set(crypto::SecretBytes(crypto::ByteView(reinterpret_cast<const uint8_t*>(password.data()), password.size())))) {
        return false;
    }
    (void)impl_->access->revokeAll();
    impl_->access->setAllowExec(true);
    impl_->changed();
    return true;
#else
    (void)password;
    return false;
#endif
}

bool LocalService::accessPasswordMatches(std::string_view password) {
#if defined(APSSH_WITH_SSH)
    if (impl_->access_password == nullptr) return false;
    const crypto::SecretBytes given(crypto::ByteView(reinterpret_cast<const uint8_t*>(password.data()), password.size()));
    return impl_->access_password->verify(given).verdict == osauth::Verdict::Accepted;
#else
    (void)password;
    return false;
#endif
}

bool LocalService::accessAvailable() noexcept {
#if defined(APSSH_WITH_SSH)
    return true;
#else
    return false;
#endif
}

Result<std::unique_ptr<LocalService>> LocalService::open(ap::device::Device& device, Options options) {
    if (options.access_test_password.has_value() && options.access_test_password->size() < 8) {
        return makeError(ErrorCode::InvalidArgument, "the test password must have at least 8 bytes");
    }
    if (options.incoming_limit_ms <= 0) return makeError(ErrorCode::InvalidArgument, "incoming_limit_ms must be positive");
    auto impl = std::make_unique<Impl>(device, std::move(options));
    impl->access_available = accessAvailable();
#if defined(APSSH_WITH_SSH)
    // Vychozi je zakazano; povoleni (allow_exec) je jen v pameti a restart ho vypne.
    access::AccessService::Options access_options;
    access_options.allow_exec = false;
    if (impl->options.access_test_password.has_value()) {
        access_options.verifier = std::make_shared<osauth::TestPasswordVerifier>(*impl->options.access_test_password);
        wipe(*impl->options.access_test_password);
        impl->options.access_test_password.reset();
    } else {
        impl->access_password = std::make_shared<access::AccessPassword>();
        access_options.verifier = impl->access_password;
    }
    Result<std::unique_ptr<access::AccessService>> opened = access::AccessService::open(device, std::move(access_options));
    if (opened.ok()) impl->access = opened.take();
    else impl->access_error = libraryText(opened.error());
#endif
    ap::device::RouteShare::Options route_options;
    route_options.on_change = [raw_impl = impl.get()] { raw_impl->changed(); };
    impl->routes = std::make_unique<ap::device::RouteShare>(device, std::move(route_options));
    return std::unique_ptr<LocalService>(new LocalService(std::move(impl)));
}

void LocalService::setOnChange(std::function<void()> on_change) {
    const std::lock_guard<std::mutex> lock(impl_->change_mutex);
    impl_->on_change = std::move(on_change);
}

void LocalService::start(bool connect) {
    if (impl_->started.exchange(true)) return;
    Impl* const raw = impl_.get();
    raw->pump = std::thread([raw] { raw->pumpEvents(); });
    raw->routes->start();
    if (connect && !raw->device.status().settings.relay.empty()) {
        raw->spawn([raw] { (void)raw->connect(); });   // chyba je ve stavu (failure) a v logu
    }
}

void LocalService::close() {
    if (impl_ == nullptr || impl_->closed.exchange(true)) return;
    Impl& impl = *impl_;
    impl.stopping.store(true);
    std::vector<std::shared_ptr<ap::device::Session>> open_sessions;
    {
        const std::lock_guard<std::mutex> lock(impl.mutex);
        for (const auto& [key, session] : impl.sessions) open_sessions.push_back(session);
    }
    for (const std::shared_ptr<ap::device::Session>& session : open_sessions) session->close();
    impl.routes->stop();   // po cerpadle: to uz neprinese dalsi relaci
    std::list<std::unique_ptr<Impl::Worker>> workers;
    {
        const std::lock_guard<std::mutex> lock(impl.mutex);
        workers.swap(impl.workers);
    }
    for (const std::unique_ptr<Impl::Worker>& worker : workers) {
        if (worker->thread.joinable()) worker->thread.join();
    }
    if (impl.pump.joinable()) impl.pump.join();
#if defined(APSSH_WITH_SSH)
    if (impl.access != nullptr) {
        impl.access->shutdown();   // zavre relace prikazu a pocka na jejich vlakna; pred zarizenim
        impl.access.reset();
    }
#endif
    setOnChange(nullptr);
}

std::string LocalService::snapshot() { return dumpJson(impl_->snapshot()); }

LocalService::Reply LocalService::action(std::string_view name, std::string_view body) { return impl_->action(name, body); }

std::string LocalService::errorBody(std::string_view code, std::string_view text) { return local_ui::errorBody(code, text); }


}  // namespace ithaca::apssh::local_ui
