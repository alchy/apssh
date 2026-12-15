// @component apchat-app
// @purpose   Implementace sluzby za oknem apchat: snimek (zarizeni, lide, konverzace, zadosti o pridani), akce a prevod zprav do JSON.
// @depends   apchat, apssh_local_web, apssh_device, apssh_secure, apssh_identity, apssh_control, apssh_codec
// @thread    any
#include "chat_backend.h"

#include <apchat/chat_frames.h>
#include <ithaca/apssh/codec/text.h>
#include <ithaca/apssh/identity/device_list.h>
#include <ithaca/apssh/secure/fingerprint.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <optional>
#include <utility>
#include <variant>

namespace apchat::app {

namespace {

using Json = nlohmann::json;
namespace device = ithaca::apssh::device;
namespace local_ui = ithaca::apssh::local_ui;
using ithaca::ErrorCode;
using ithaca::Status;

std::string hexOf(std::span<const uint8_t> bytes) { return ithaca::apssh::codec::toHexLower(bytes); }

// "ab12..." (presne N bajtu) -> pole; nullopt = spatny tvar.
template <size_t N>
std::optional<std::array<uint8_t, N>> fromHex(const Json& value) {
    if (!value.is_string()) return std::nullopt;
    const ithaca::Result<std::vector<uint8_t>> bytes = ithaca::apssh::codec::fromHex(value.get<std::string>());
    if (!bytes.ok() || bytes.value().size() != N) return std::nullopt;
    std::array<uint8_t, N> out{};
    std::copy(bytes.value().begin(), bytes.value().end(), out.begin());
    return out;
}

// JSON s neplatnym UTF-8 (napr. jmeno z ciziho seznamu) nevyhodi: vadne bajty -> U+FFFD.
std::string dumped(const Json& value) { return value.dump(-1, ' ', false, Json::error_handler_t::replace); }

uint64_t steadyMs() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

local_ui::UiBackend::Reply ok(Json body = Json::object()) { return {200, dumped(body)}; }
local_ui::UiBackend::Reply refused(int status, std::string_view code, std::string_view text) { return {status, local_ui::errorBody(code, text)}; }
local_ui::UiBackend::Reply failed(const Status& status) {
    const int http = status.code == ErrorCode::InvalidArgument ? 400 : status.code == ErrorCode::NotFound ? 404 : status.code == ErrorCode::Busy ? 409 : 500;
    return {http, local_ui::errorBody(ithaca::errorCodeName(status.code), status.message)};
}

const char* linkName(ithaca::apssh::connection::ControlConnection::LinkPhase phase) {
    using Phase = ithaca::apssh::connection::ControlConnection::LinkPhase;
    switch (phase) {
        case Phase::Connecting: return "connecting";
        case Phase::Open:       return "open";
        case Phase::Waiting:    return "waiting";
        case Phase::Stopped:    return "stopped";
    }
    return "stopped";
}

Json messageJson(const StoredMessage& message, bool own) {
    return Json{{"conversation_id", hexOf(message.conversation_id)},
                {"origin_device_id", hexOf(message.origin_device_id)},
                {"stream", hexOf(message.stream)},
                {"seq", message.seq},
                {"sent_at_ms", message.sent_at_ms},
                {"text", message.text},
                {"own", own}};
}

// Telo akce jako objekt; nullopt = neni objekt JSON.
std::optional<Json> objectOf(const std::string& body) {
    Json value = Json::parse(body.empty() ? std::string("{}") : body, nullptr, false);
    if (value.is_discarded() || !value.is_object()) return std::nullopt;
    return value;
}

std::string textField(const Json& object, const char* key) {
    const auto found = object.find(key);
    return found != object.end() && found->is_string() ? found->get<std::string>() : std::string();
}

}  // namespace

ChatBackend::ChatBackend(device::Device& device, ChatService& chat) : device_(device), chat_(chat) {}

void ChatBackend::setOnChange(std::function<void()> on_change) {
    const std::lock_guard<std::mutex> lock(mutex_);
    on_change_ = std::move(on_change);
}

void ChatBackend::changed() {
    std::function<void()> notify;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        notify = on_change_;
    }
    if (notify) notify();
}

void ChatBackend::connect() {
    const std::lock_guard<std::mutex> connecting(connect_mutex_);
    const device::DeviceStatus status = device_.status();
    if (status.started || status.settings.relay.empty()) return;
    const Status started = device_.connect();
    if (!started.ok()) {
        const std::lock_guard<std::mutex> lock(mutex_);
        problem_ = started.code == ErrorCode::VerificationFailed ? std::string("relay_verification_failed") : "connect: " + started.message;
    }
    changed();
}

void ChatBackend::onDeviceEvent(const device::Event& event) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (const auto* started = std::get_if<device::RegistrationStarted>(&event)) {
            registration_code_ = started->registration_code;
            problem_.clear();
        } else if (const auto* failed = std::get_if<device::OperationFailed>(&event)) {
            problem_ = failed->operation + ": " + failed->error;   // kody relay, zadny text od lidi
        } else if (const auto* ended = std::get_if<device::RegistrationEnded>(&event)) {
            registration_code_.clear();
            problem_ = "registration: " + ended->reason;
        } else if (const auto* ended_add = std::get_if<device::DeviceAddEnded>(&event)) {
            problem_ = "device_add: " + ended_add->reason;
        } else if (std::holds_alternative<device::RegistrationCompleted>(event) || std::holds_alternative<device::DeviceAddCompleted>(event)) {
            registration_code_.clear();
            problem_.clear();
        }
    }
    // Po zalozeni uctu nebo pridani zarizeni se chat zapne sam: apchat je aplikace chatu.
    if (std::holds_alternative<device::RegistrationCompleted>(event) || std::holds_alternative<device::DeviceAddCompleted>(event)) {
        if (!chat_.settings().enabled) (void)chat_.setEnabled(true);
    }
    changed();
}

void ChatBackend::onChatEvents(const std::vector<ChatEvent>& events) {
    if (events.empty()) return;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const ChatEvent& event : events) {
            if (const auto* typing = std::get_if<TypingChanged>(&event)) {
                const std::string conversation = hexOf(typing->conversation_id);
                const std::string who = hexOf(typing->device_id);
                std::erase_if(typing_, [&](const Typing& item) { return item.conversation_id == conversation && item.device_id == who; });
                if (typing->active) typing_.push_back(Typing{conversation, who, steadyMs()});
            } else if (const auto* link = std::get_if<PeerLinkChanged>(&event)) {
                // Spojeni s protejskem skoncilo: jeho "pise" uz nikdo nezrusi.
                const std::string who = hexOf(link->device_id);
                if (!link->live) std::erase_if(typing_, [&](const Typing& item) { return item.device_id == who; });
            } else if (std::holds_alternative<MessageAdded>(event) || std::holds_alternative<MessageDelivered>(event) ||
                       std::holds_alternative<ConversationChanged>(event)) {
                ++revision_;
            } else if (const auto* failed = std::get_if<StorageFailed>(&event)) {
                problem_ = "store: " + failed->what;
            }
        }
    }
    changed();
}

std::string ChatBackend::snapshot() {
    const device::DeviceStatus status = device_.status();
    Json                       out;
    out["device"] = Json{{"name", status.settings.name},
                         {"device_id", hexOf(status.device_id)},
                         {"class", ithaca::apssh::identity::deviceClassName(status.settings.device_class)},
                         {"role", ithaca::apssh::control::deviceRoleName(status.settings.role)},
                         {"relay", status.settings.relay},
                         {"language", status.settings.language},
                         {"registration", ithaca::apssh::profile::registrationStateName(status.registration)},
                         {"user_id", status.user_id},
                         {"started", status.started},
                         {"link", linkName(status.link)},
                         {"connected", status.connected},
                         {"pending", device::pendingOperationName(status.pending)}};
    if (status.safety_code.has_value()) out["device"]["safety_code"] = ithaca::apssh::secure::fingerprintDisplay(*status.safety_code);
    if (status.pairing_code.has_value()) out["device"]["pairing_code"] = ithaca::apssh::secure::fingerprintDisplay(*status.pairing_code);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        out["registration_code"] = registration_code_;
        out["problem"] = problem_;
        out["revision"] = revision_;
        Json typing = Json::array();
        for (const Typing& item : typing_) typing.push_back(Json{{"conversation_id", item.conversation_id}, {"device_id", item.device_id}});
        out["typing"] = std::move(typing);
    }

    // Zarizeni (detail cloveka "ja"): chat = protejsek chatu podle sluzby (role client a neodmita chat),
    // ostatni jsou jine aplikace uctu.
    const std::vector<PeerInfo> peers = chat_.peers();
    Json devices = Json::array();
    for (const device::DeviceRecord& record : device_.devices()) {
        Json item{{"device_id", hexOf(record.device_id)},
                  {"name", record.name},
                  {"class", ithaca::apssh::identity::deviceClassName(record.device_class)},
                  {"this_device", record.this_device},
                  {"status_known", record.status_known},
                  {"online", record.this_device ? status.connected : record.online},
                  {"chat", record.this_device}};
        for (const PeerInfo& peer : peers) {
            if (peer.device_id != record.device_id) continue;
            item["chat"] = true;
            item["live"] = peer.live;
            item["path"] = peer.path;
            item["state"] = peer.state.has_value() ? presenceStateName(*peer.state) : "unknown";
            item["note"] = peer.note;
            item["pending"] = peer.pending;
        }
        devices.push_back(std::move(item));
    }
    out["devices"] = std::move(devices);

    Json requests = Json::array();
    for (const device::PendingRequest& request : device_.pendingRequests()) {
        requests.push_back(Json{{"pairing_id", hexOf(request.pairing_id)},
                                {"device_name", request.device_name},
                                {"class", ithaca::apssh::identity::deviceClassName(request.device_class)},
                                {"client_address", request.client_address},
                                {"replaces", request.replaces_device_id.has_value()},
                                {"pairing_code", ithaca::apssh::secure::fingerprintDisplay(request.pairing_code)}});
    }
    out["requests"] = std::move(requests);

    const ChatSettings settings = chat_.settings();
    out["chat"] = Json{{"enabled", settings.enabled},
                       {"store_open", settings.store_open},
                       {"visibility", visibilityName(settings.visibility)},
                       {"state", presenceStateName(settings.state)},
                       {"note", settings.note}};
    Json conversations = Json::array();
    for (const ConversationInfo& info : chat_.conversations()) {
        Json item{{"conversation_id", hexOf(info.conversation_id)},
                  {"kind", conversationKindName(info.kind)},
                  {"peer_user_id", info.peer_user_id},
                  {"title", info.title},
                  {"archived", info.archived},
                  {"message_count", info.message_count},
                  {"unread", info.unread}};
        if (info.last.has_value()) item["last_at_ms"] = info.last->sent_at_ms;
        conversations.push_back(std::move(item));
    }
    out["conversations"] = std::move(conversations);
    if (!status.user_id.empty()) {
        const ithaca::Result<ConversationId> notes = selfConversationId(status.user_id);
        if (notes.ok()) out["notes_id"] = hexOf(notes.value());
    }
    return dumped(out);
}

void ChatBackend::tick() {
    const uint64_t now = steadyMs();
    bool           expired = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        expired = std::erase_if(typing_, [&](const Typing& item) { return now >= item.since_ms + kTypingHoldMs; }) > 0;
    }
    if (expired) changed();
}

local_ui::UiBackend::Reply ChatBackend::action(std::string_view name, std::string_view body_view) {
    // Vyjimka (JSON, pamet) nesmi do serveru HTTP: odpoved 500 bez podrobnosti.
    try {
        return actionChecked(name, body_view);
    } catch (...) {
        return refused(500, "internal", "The action failed.");
    }
}

local_ui::UiBackend::Reply ChatBackend::actionChecked(std::string_view name, std::string_view body_view) {
    const std::string              body(body_view);
    const std::optional<Json>      parsed = objectOf(body);
    if (!parsed.has_value()) return refused(400, "bad_request", "The body is not a JSON object.");
    const Json& in = *parsed;
    const auto  done = [this](const Status& status) {
        changed();
        return status.ok() ? ok() : failed(status);
    };
    if (name == "settings") {
        // Relay a jmeno jen pred pripojenim a bez uctu (jmeno v uctu nese podepsany seznam; relay za behu
        // spojeni knihovna nezmeni). Jazyk kdykoli.
        const device::DeviceStatus status = device_.status();
        const bool locked = status.connected || status.registration != ithaca::apssh::profile::RegistrationState::Unregistered;
        for (const char* key : {"relay", "name"}) {
            if (locked && in.contains(key)) return refused(409, "settings_locked", "Relay and name can be changed only before joining an account.");
        }
        for (const char* key : {"relay", "name", "language"}) {
            const auto found = in.find(key);
            if (found == in.end()) continue;
            if (!found->is_string()) return refused(400, "bad_request", "Settings are texts.");
            const Status stored = device_.setSetting(key, found->get<std::string>());
            if (!stored.ok()) return failed(stored);
        }
        changed();
        return ok();
    }
    if (name == "connect") {
        connect();
        const device::DeviceStatus status = device_.status();
        return status.started ? ok() : refused(409, "not_connected", "The relay cannot be reached.");
    }
    if (name == "problem/clear") {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            problem_.clear();
        }
        return done(ithaca::okStatus());
    }
    if (name == "register") return done(device_.registerAccount(textField(in, "email")));
    if (name == "register/code") return done(device_.completeRegistration(textField(in, "code")));
    if (name == "register/cancel") return done(device_.cancelRegistration());
    if (name == "device-add") return done(device_.requestDeviceAdd(textField(in, "email")));
    if (name == "device-add/code") return done(device_.confirmDeviceAdd(textField(in, "code")));
    if (name == "device-add/confirm") return done(device_.confirmPairingCode());
    if (name == "device-add/cancel") return done(device_.discardDeviceAdd());
    if (name == "approve" || name == "reject") {
        const std::optional<std::array<uint8_t, 16>> id = fromHex<16>(in.value("pairing_id", Json()));
        if (!id.has_value()) return refused(400, "bad_request", "pairing_id must be 16 bytes in hex.");
        return done(name == "approve" ? device_.approveDeviceAdd(*id) : device_.rejectDeviceAdd(*id));
    }
    if (name.rfind("chat/", 0) == 0) return chatAction(name, body);
    return refused(404, "unknown_action", "Unknown action.");
}

local_ui::UiBackend::Reply ChatBackend::chatAction(std::string_view name, const std::string& body) {
    const Json in = *objectOf(body);
    const auto done = [this](const Status& status) {
        changed();
        return status.ok() ? ok() : failed(status);
    };
    if (name == "chat/enable") {
        const auto on = in.find("on");
        if (on == in.end() || !on->is_boolean()) return refused(400, "bad_request", "on must be a boolean.");
        return done(chat_.setEnabled(on->get<bool>()));
    }
    if (name == "chat/presence") {
        const std::optional<PresenceState> state = parsePresenceState(textField(in, "state"));
        if (!state.has_value()) return refused(400, "bad_request", "Unknown presence state.");
        return done(chat_.setPresence(*state, textField(in, "note")));
    }
    if (name == "chat/visibility") {
        const std::optional<Visibility> visibility = parseVisibility(textField(in, "visibility"));
        if (!visibility.has_value()) return refused(400, "bad_request", "Unknown visibility.");
        return done(chat_.setVisibility(*visibility));
    }
    const std::optional<ConversationId> id = fromHex<16>(in.value("conversation_id", Json()));
    if (!id.has_value()) return refused(400, "bad_request", "conversation_id must be 16 bytes in hex.");
    if (name == "chat/send") {
        const ithaca::Result<StoredMessage> sent = chat_.send(*id, textField(in, "text"));
        if (!sent.ok()) return failed(sent.error());
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            ++revision_;
        }
        changed();
        return ok(messageJson(sent.value(), true));
    }
    if (name == "chat/history") {
        const size_t limit = in.contains("limit") && in["limit"].is_number_unsigned() ? std::min<size_t>(in["limit"].get<size_t>(), 500) : 100;
        const ithaca::Result<std::vector<HistoryEntry>> entries = chat_.history(*id, limit, std::nullopt);
        if (!entries.ok()) return failed(entries.error());
        Json list = Json::array();
        for (const HistoryEntry& entry : entries.value()) {
            Json item = messageJson(entry.message, entry.own);
            Json delivered = Json::array();
            for (const DeviceId& device_id : entry.delivered_to) delivered.push_back(hexOf(device_id));
            item["delivered_to"] = std::move(delivered);
            item["recipients"] = entry.recipients;
            list.push_back(std::move(item));
        }
        return ok(Json{{"messages", std::move(list)}});
    }
    if (name == "chat/read") return done(chat_.markRead(*id));
    if (name == "chat/typing") {
        const auto active = in.find("active");
        return done(chat_.setTyping(*id, active != in.end() && active->is_boolean() && active->get<bool>()));
    }
    return refused(404, "unknown_action", "Unknown action.");
}

}  // namespace apchat::app
