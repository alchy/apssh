// @component apchat
// @purpose   C API apchat: sluzba apchat_* nad ap_device (rozsireni C API knihovny), prevod zprav, udalosti a ramcu mezi C++ a JSON, id konverzaci podle uctu.
// @depends   apchat, ap_c, ap_device, ap_codec
// @thread    any
//
// Text zprav jde jen do JSON vystupu volajicimu, nikdy do logu ani do textu chyby.
#include <apchat/apchat_c.h>

#include "json_reader.h"

#include <apchat/chat_frames.h>
#include <apchat/chat_service.h>
#include <ithaca/ap/ap_c_extension.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/device/device.h>

#include <array>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

using namespace ithaca;
using namespace ithaca::ap;
namespace chat = ::apchat;
namespace ext = ithaca::ap::c_extension;
using ::apchat::c_json::hexOf;
using ::apchat::c_json::Json;
using ::apchat::c_json::ObjectReader;
using ext::guardedCall;

// Objekt sluzby; vazba na zarizeni ji zavre pred ap_device_free.
struct apchat_service {
    std::shared_ptr<ext::DeviceLink>   link;
    uint64_t                           token = 0;
    std::unique_ptr<chat::ChatService> service;
};

namespace {

Error invalid(const std::string& message) { return makeError(ErrorCode::InvalidArgument, message); }

template <size_t N>
Result<std::array<uint8_t, N>> fixedArray(const uint8_t* data, size_t size, const char* what) {
    if (data == nullptr || size != N) return invalid(std::string(what) + " has a wrong length");
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), data, N);
    return out;
}

template <typename Body>
int32_t onChat(const apchat_service* handle, Body&& body) noexcept {
    return guardedCall([&]() -> Status {
        if (handle == nullptr || handle->service == nullptr) return invalid("chat is NULL");
        return body(*handle->service);
    });
}

Json messageJson(const chat::StoredMessage& message, bool own) {
    return Json{{"conversation_id", hexOf(message.conversation_id)},
                {"origin_device_id", hexOf(message.origin_device_id)},
                {"stream", hexOf(message.stream)},
                {"seq", message.seq},
                {"sent_at_ms", message.sent_at_ms},
                {"received_at_ms", message.received_at_ms},
                {"arrival", message.arrival},
                {"text", message.text},
                {"own", own}};
}

Json inviterJson(const chat::InviterView& view) {
    Json value{{"phase", chat::inviterPhaseName(view.phase)},
               {"code_text", view.code_text},
               {"expires_in", view.expires_in},
               {"suggested_name", view.suggested_name},
               {"security_code", view.security_code},
               {"key_change", view.key_change},
               {"approve_expires_in", view.approve_expires_in},
               {"can_approve", view.can_approve},
               {"peer_user_fp", view.phase == chat::InviterPhase::RequestPending || view.phase == chat::InviterPhase::Approving ? chat::fingerprintKey(view.peer_fp) : std::string()}};
    value["message"] = view.last_message.has_value() ? Json(chat::messageCode(*view.last_message)) : Json(nullptr);
    return value;
}

Json inviteeJson(const chat::InviteeView& view) {
    Json value{{"phase", chat::inviteePhaseName(view.phase)},
               {"suggested_name", view.suggested_name},
               {"security_code", view.security_code},
               {"key_change", view.key_change},
               {"expires_in", view.expires_in},
               {"peer_user_fp", view.phase == chat::InviteePhase::Idle || view.phase == chat::InviteePhase::Fetching || view.phase == chat::InviteePhase::Ended
                                    ? std::string() : chat::fingerprintKey(view.peer_fp)}};
    value["message"] = view.last_message.has_value() ? Json(chat::messageCode(*view.last_message)) : Json(nullptr);
    return value;
}

Json idList(const std::vector<chat::DeviceId>& ids) {
    Json list = Json::array();
    for (const chat::DeviceId& id : ids) list.push_back(hexOf(id));
    return list;
}

template <typename... Handlers>
struct Overloaded : Handlers... {
    using Handlers::operator()...;
};
template <typename... Handlers>
Overloaded(Handlers...) -> Overloaded<Handlers...>;

Json eventJson(const chat::ChatEvent& event) {
    Json value = std::visit(
        Overloaded{
            [](const chat::MessageAdded& added) { return messageJson(added.message, added.own); },
            [](const chat::MessageDelivered& delivered) {
                return Json{{"conversation_id", hexOf(delivered.conversation_id)},
                            {"device_id", hexOf(delivered.device_id)},
                            {"stream", hexOf(delivered.stream)},
                            {"through_seq", delivered.through_seq}};
            },
            [](const chat::PresenceChanged& changed) { return Json{{"device_id", hexOf(changed.device_id)}}; },
            [](const chat::TypingChanged& typing) {
                return Json{{"conversation_id", hexOf(typing.conversation_id)}, {"device_id", hexOf(typing.device_id)}, {"active", typing.active}};
            },
            [](const chat::PeerLinkChanged& link) { return Json{{"device_id", hexOf(link.device_id)}, {"live", link.live}, {"path", link.path}}; },
            [](const chat::ConversationChanged& changed) { return Json{{"conversation_id", hexOf(changed.conversation_id)}}; },
            [](const chat::StorageFailed& failed) { return Json{{"what", failed.what}, {"detail", failed.detail}}; },
            [](const chat::EventsDropped& dropped) { return Json{{"count", dropped.count}}; },
            [](const chat::ContactChanged& changed) { return Json{{"user_fp", changed.user_fp}}; },
            [](const chat::PairingChanged& changed) { return Json{{"inviter", changed.inviter}}; },
            [](const chat::PairingMessage& note) {
                const chat::MessageTexts& texts = chat::messageTexts(note.message);
                return Json{{"code", chat::messageCode(note.message)}, {"inviter", note.inviter}, {"en", std::string(texts.english)}, {"cs", std::string(texts.czech)}};
            },
            [](const chat::ReplacementChanged&) { return Json::object(); },
        },
        event);
    value["event"] = chat::chatEventName(event);
    return value;
}

// ---- ramce <-> JSON (kap. 7.8) ----

Json frameJson(const chat::Frame& frame) {
    Json value = std::visit(
        Overloaded{
            [](const chat::HelloFrame& hello) {
                return Json{{"protocol_versions", hello.protocol_versions}, {"device_id", hexOf(hello.device_id)}};
            },
            [](const chat::SyncFrame& sync) {
                Json have = Json::array();
                for (const chat::StreamSeq& item : sync.have) {
                    have.push_back(Json{{"origin_device_id", hexOf(item.origin_device_id)}, {"stream", hexOf(item.stream)}, {"seq", item.seq}});
                }
                return Json{{"conversation_id", hexOf(sync.conversation_id)},
                            {"kind", chat::conversationKindName(sync.kind)},
                            {"have", have},
                            {"more", sync.more}};
            },
            [](const chat::MessageFrame& message) {
                return Json{{"conversation_id", hexOf(message.conversation_id)},
                            {"origin_device_id", hexOf(message.origin_device_id)},
                            {"stream", hexOf(message.stream)},
                            {"seq", message.seq},
                            {"sent_at_ms", message.sent_at_ms},
                            {"text", message.text}};
            },
            [](const chat::AckFrame& ack) {
                return Json{{"conversation_id", hexOf(ack.conversation_id)},
                            {"origin_device_id", hexOf(ack.origin_device_id)},
                            {"stream", hexOf(ack.stream)},
                            {"received", ack.received},
                            {"have", ack.have}};
            },
            [](const chat::PresenceFrame& presence) {
                return Json{{"state", chat::presenceStateName(presence.state)}, {"note", presence.note}, {"changed_at", presence.changed_at}};
            },
            [](const chat::TypingFrame& typing) { return Json{{"conversation_id", hexOf(typing.conversation_id)}, {"active", typing.active}}; },
            [](const chat::ByeFrame& bye) { return Json{{"reason", chat::byeReasonName(bye.reason)}}; },
        },
        frame);
    value["type"] = chat::frameTypeName(frame);
    return value;
}

Result<chat::Frame> frameFromJson(const Json& value) {
    ObjectReader      reader(value, "frame");
    const std::string type = reader.text("type");
    chat::Frame       frame;
    if (type == "hello") {
        chat::HelloFrame hello;
        hello.protocol_versions.clear();
        if (const Json* versions = reader.array("protocol_versions")) {
            for (const Json& version : *versions) {
                if (!version.is_number_unsigned() || version.get<uint64_t>() > 65535) return invalid("frame.protocol_versions has a wrong value");
                hello.protocol_versions.push_back(static_cast<uint16_t>(version.get<uint64_t>()));
            }
        } else {
            reader.fail("frame.protocol_versions is missing");
        }
        hello.device_id = reader.fixed<32>("device_id");
        frame = std::move(hello);
    } else if (type == "sync") {
        chat::SyncFrame sync;
        sync.conversation_id = reader.fixed<16>("conversation_id");
        const std::optional<chat::ConversationKind> kind = chat::parseConversationKind(reader.text("kind"));
        if (!kind.has_value() && !reader.failed()) reader.fail("frame.kind has a wrong value");
        sync.kind = kind.value_or(chat::ConversationKind::Self);
        if (const Json* have = reader.array("have")) {
            for (const Json& item : *have) {
                ObjectReader     entry(item, "frame.have[]");
                chat::StreamSeq  stream;
                stream.origin_device_id = entry.fixed<32>("origin_device_id");
                stream.stream = entry.fixed<8>("stream");
                stream.seq = entry.number("seq");
                const Status read = entry.finish();
                if (!read.ok()) return read;
                sync.have.push_back(stream);
            }
        } else {
            reader.fail("frame.have is missing");
        }
        const Json* more = value.contains("more") ? &value["more"] : nullptr;
        sync.more = reader.booleanOr("more", false);
        if (more == nullptr) reader.fail("frame.more is missing");
        frame = std::move(sync);
    } else if (type == "message") {
        chat::MessageFrame message;
        message.conversation_id = reader.fixed<16>("conversation_id");
        message.origin_device_id = reader.fixed<32>("origin_device_id");
        message.stream = reader.fixed<8>("stream");
        message.seq = reader.number("seq");
        message.sent_at_ms = reader.number("sent_at_ms");
        message.text = reader.text("text");
        frame = std::move(message);
    } else if (type == "ack") {
        chat::AckFrame ack;
        ack.conversation_id = reader.fixed<16>("conversation_id");
        ack.origin_device_id = reader.fixed<32>("origin_device_id");
        ack.stream = reader.fixed<8>("stream");
        ack.received = reader.number("received");
        ack.have = reader.number("have");
        frame = ack;
    } else if (type == "presence") {
        chat::PresenceFrame presence;
        const std::optional<chat::PresenceState> state = chat::parsePresenceState(reader.text("state"));
        if (!state.has_value() && !reader.failed()) reader.fail("frame.state has a wrong value");
        presence.state = state.value_or(chat::PresenceState::Available);
        presence.note = reader.text("note");
        presence.changed_at = reader.number("changed_at");
        frame = std::move(presence);
    } else if (type == "typing") {
        chat::TypingFrame typing;
        typing.conversation_id = reader.fixed<16>("conversation_id");
        if (!value.contains("active")) reader.fail("frame.active is missing");
        typing.active = reader.booleanOr("active", false);
        frame = typing;
    } else if (type == "bye") {
        const std::optional<chat::ByeReason> reason = chat::parseByeReason(reader.text("reason"));
        if (!reason.has_value() && !reader.failed()) reader.fail("frame.reason has a wrong value");
        frame = chat::ByeFrame{reason.value_or(chat::ByeReason::Shutdown)};
    } else if (!reader.failed()) {
        reader.fail("frame.type is unknown");
    }
    const Status read = reader.finish();
    if (!read.ok()) return read;
    return frame;
}

// Udalost zarizeni z JSON (jen druhy, o kterych chat rozhoduje). nullopt = jina udalost.
Result<std::optional<device::Event>> deviceEventFromJson(const Json& value) {
    if (!value.is_object() || !value.contains("event") || !value["event"].is_string()) return invalid("event.event is missing");
    const std::string name = value["event"].get<std::string>();
    const auto        text = [&](const char* key) { return value.contains(key) && value[key].is_string() ? value[key].get<std::string>() : std::string(); };
    const auto        bytes = [&](const char* key, uint8_t* out, size_t size) -> bool {
        const Result<std::vector<uint8_t>> decoded = codec::fromHex(text(key));
        if (!decoded.ok() || decoded.value().size() != size) return false;
        std::memcpy(out, decoded.value().data(), size);
        return true;
    };
    const auto number = [&](const char* key) { return value.contains(key) && value[key].is_number_unsigned() ? value[key].template get<uint32_t>() : 0U; };
    const auto blob = [&](const char* key) {
        const Result<std::vector<uint8_t>> decoded = codec::fromHex(text(key));
        return decoded.ok() ? decoded.value() : std::vector<uint8_t>();
    };
    if (name == "incoming_session") {
        device::IncomingSession incoming;
        if (!bytes("session_id", incoming.session_id.data(), incoming.session_id.size())) return invalid("event.session_id has a wrong value");
        (void)bytes("from_device_id", incoming.from_device_id.data(), incoming.from_device_id.size());
        incoming.peer_user_id = text("peer_user_id");
        incoming.from_device_name = text("from_device_name");
        incoming.application = text("application");
        return std::optional<device::Event>(incoming);
    }
    if (name == "operation_failed") {
        device::OperationFailed failed;
        failed.operation = text("operation");
        failed.error = text("error");
        if (value.contains("target_device_id")) (void)bytes("target_device_id", failed.target_device_id.data(), failed.target_device_id.size());
        failed.application = text("application");
        failed.retry_after = number("retry_after");
        failed.id = blob("id");
        return std::optional<device::Event>(failed);
    }
    const auto handle = [&](auto& event) -> bool { return bytes("handle", event.handle.data(), event.handle.size()); };
    if (name == "invite_created") {
        device::InviteCreated e;
        if (!handle(e)) return invalid("event.handle has a wrong value");
        e.expires_in = number("expires_in");
        return std::optional<device::Event>(e);
    }
    if (name == "invite_cancel_done") { device::InviteCancelDone e; if (!handle(e)) return invalid("event.handle has a wrong value"); return std::optional<device::Event>(e); }
    if (name == "invite_fetched") {
        device::InviteFetched e;
        if (!handle(e)) return invalid("event.handle has a wrong value");
        e.box = blob("box");
        return std::optional<device::Event>(e);
    }
    if (name == "invite_accepted") {
        device::InviteAccepted e;
        if (!handle(e)) return invalid("event.handle has a wrong value");
        e.expires_in = number("expires_in");
        return std::optional<device::Event>(e);
    }
    if (name == "invite_reject_done") { device::InviteRejectDone e; if (!handle(e)) return invalid("event.handle has a wrong value"); return std::optional<device::Event>(e); }
    if (name == "invite_approved") { device::InviteApproved e; if (!handle(e)) return invalid("event.handle has a wrong value"); return std::optional<device::Event>(e); }
    if (name == "invite_cancelled_by_relay") { device::InviteCancelledByRelay e; if (!handle(e)) return invalid("event.handle has a wrong value"); return std::optional<device::Event>(e); }
    if (name == "invite_status_received") {
        device::InviteStatusReceived e;
        if (!handle(e)) return invalid("event.handle has a wrong value");
        const std::string state = text("state");
        e.state = state == "done" ? control::InviteState::Done : state == "rejected" ? control::InviteState::Rejected
                  : state == "expired" ? control::InviteState::Expired : control::InviteState::Waiting;
        e.expires_in = number("expires_in");
        return std::optional<device::Event>(e);
    }
    if (name == "invite_requested") {
        device::InviteRequested e;
        if (!handle(e)) return invalid("event.handle has a wrong value");
        e.box = blob("box");
        e.expires_in = number("expires_in");
        return std::optional<device::Event>(e);
    }
    if (name == "invite_result_received") {
        device::InviteResultReceived e;
        if (!handle(e)) return invalid("event.handle has a wrong value");
        const std::string outcome = text("outcome");
        e.outcome = outcome == "rejected" ? control::InviteOutcome::Rejected : outcome == "expired" ? control::InviteOutcome::Expired
                                                                                                  : control::InviteOutcome::Done;
        return std::optional<device::Event>(e);
    }
    if (name == "contact_removed") { device::ContactRemoved e; e.user_id = text("user_id"); return std::optional<device::Event>(e); }
    if (name == "contact_list_received") return std::optional<device::Event>(device::ContactListReceived{});
    if (name == "contact_list_updated") {
        device::ContactListUpdated e;
        e.user_id = text("user_id");
        e.signed_device_list = blob("signed_device_list");
        e.version = number("version");
        return std::optional<device::Event>(e);
    }
    if (name == "connected") return std::optional<device::Event>(device::Connected{value.value("registered", false)});
    if (name == "connection_changed") return std::optional<device::Event>(device::ConnectionChanged{});
    if (name == "devices_changed") return std::optional<device::Event>(device::DevicesChanged{});
    return std::optional<device::Event>();
}

Result<chat::ConversationId> conversationArg(const uint8_t* data, size_t size) { return fixedArray<16>(data, size, "conversation_id"); }

const char* stateName(const std::optional<chat::PresenceState>& state) { return state.has_value() ? chat::presenceStateName(*state) : "unknown"; }

}  // namespace

extern "C" {

static_assert(AP_API_VERSION / 10000 == 1, "apchat stavi na ap_c.h verze 1.x");

uint32_t apchat_api_version(void) { return APCHAT_API_VERSION; }

int32_t apchat_open(ap_device* device, const uint8_t* options_json, size_t options_size, apchat_service** out_chat) {
    return guardedCall([&]() -> Status {
        if (out_chat == nullptr) return invalid("out_chat is NULL");
        *out_chat = nullptr;
        device::Device* const target = ext::deviceOf(device);
        if (target == nullptr) return invalid("device is NULL");
        chat::ChatService::Options options;
        if (options_json != nullptr && options_size != 0) {
            const Result<Json> parsed = ::apchat::c_json::parseObject(options_json, options_size, "options");
            if (!parsed.ok()) return parsed.error();
            ObjectReader reader(parsed.value(), "options");
            options.idle_close_ms = static_cast<int>(reader.numberOr("idle_close_ms", 120000));
            options.poll_ms = static_cast<int>(reader.numberOr("poll_ms", 3000));
            options.connect_timeout_ms = static_cast<int>(reader.numberOr("connect_timeout_ms", 30000));
            options.retry_first_ms = static_cast<int>(reader.numberOr("retry_first_ms", 5000));
            options.retry_max_ms = static_cast<int>(reader.numberOr("retry_max_ms", 300000));
            options.max_sessions = static_cast<size_t>(reader.numberOr("max_sessions", 16));
            options.max_queued_events = static_cast<size_t>(reader.numberOr("max_queued_events", 10000));
            options.store_directory = reader.textOr("store_directory", "");
            options.memory_store = reader.booleanOr("memory_store", false);
            options.own_name = reader.textOr("own_name", "");
            const std::optional<chat::Language> language = chat::parseLanguage(reader.textOr("language", "en"));
            if (!language.has_value()) return invalid("options.language must be en or cs");
            options.language = *language;
            const Status read = reader.finish();
            if (!read.ok()) return read;
            if (options.idle_close_ms < 1000 || options.poll_ms < 10 || options.connect_timeout_ms < 100 || options.retry_first_ms < 1 ||
                options.retry_max_ms < options.retry_first_ms || options.max_sessions == 0 || options.max_queued_events == 0)
                return invalid("options are out of range");
        }
        Result<std::unique_ptr<chat::ChatService>> opened = chat::ChatService::open(*target, std::move(options));
        if (!opened.ok()) return opened.error();
        auto handle = std::make_unique<apchat_service>();
        handle->service = opened.take();
        handle->link = ext::linkOf(device);
        {
            const std::lock_guard<std::mutex> lock(handle->link->mutex);
            if (!handle->link->alive) return makeError(ErrorCode::Io, "the device is closed");
            handle->token = handle->link->next++;
            chat::ChatService* const service = handle->service.get();
            handle->link->closers[handle->token] = [service] { service->close(); };
        }
        *out_chat = handle.release();
        return okStatus();
    });
}

void apchat_free(apchat_service* chat) {
    if (chat == nullptr) return;
    try {
        if (chat->link != nullptr) {
            // Pod zamkem vazby: ap_device_free mezitim zarizeni neuvolni. Destruktor sluzby pocka na
            // volani z jinych vlaken (napr. apchat_wait_events).
            const std::lock_guard<std::mutex> lock(chat->link->mutex);
            chat->link->closers.erase(chat->token);
            chat->service.reset();
        }
        delete chat;
    } catch (...) {
    }
}

int32_t apchat_start(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) -> Status {
        service.start();
        return okStatus();
    });
}

int32_t apchat_close(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) -> Status {
        service.close();
        return okStatus();
    });
}

int32_t apchat_settings(const apchat_service* chat, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) {
        const chat::ChatSettings settings = service.settings();
        return ext::giveJson(out_json, Json{{"enabled", settings.enabled},
                                              {"store_open", settings.store_open},
                                              {"visibility", chat::visibilityName(settings.visibility)},
                                              {"state", chat::presenceStateName(settings.state)},
                                              {"note", settings.note},
                                              {"changed_at", settings.changed_at}});
    });
}

int32_t apchat_set_enabled(apchat_service* chat, int32_t enabled) {
    return onChat(chat, [&](chat::ChatService& service) { return service.setEnabled(enabled != 0); });
}

int32_t apchat_set_visibility(apchat_service* chat, const char* visibility) {
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const std::optional<chat::Visibility> parsed = chat::parseVisibility(visibility == nullptr ? "" : visibility);
        if (!parsed.has_value()) return invalid("visibility must be hidden, devices or contacts");
        return service.setVisibility(*parsed);
    });
}

int32_t apchat_set_presence(apchat_service* chat, const char* state, const char* note) {
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const std::optional<chat::PresenceState> parsed = chat::parsePresenceState(state == nullptr ? "" : state);
        if (!parsed.has_value()) return invalid("state must be available, away or busy");
        return service.setPresence(*parsed, note == nullptr ? "" : note);
    });
}

int32_t apchat_accept(apchat_service* chat, const uint8_t* session_id, size_t size) {
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const Result<control::Id16> id = fixedArray<16>(session_id, size, "session_id");
        if (!id.ok()) return id.error();
        return service.accept(id.value());
    });
}

int32_t apchat_wake(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) -> Status {
        service.wake();
        return okStatus();
    });
}

int32_t apchat_handle_device_event(apchat_service* chat, const uint8_t* event_json, size_t size, int32_t* out_handled) {
    if (out_handled != nullptr) *out_handled = 0;
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        if (out_handled == nullptr) return invalid("out_handled is NULL");
        const Result<Json> parsed = ::apchat::c_json::parseObject(event_json, size, "event");
        if (!parsed.ok()) return parsed.error();
        const Result<std::optional<device::Event>> event = deviceEventFromJson(parsed.value());
        if (!event.ok()) return event.error();
        if (event.value().has_value()) *out_handled = service.handleDeviceEvent(*event.value()) ? 1 : 0;
        return okStatus();
    });
}

int32_t apchat_conversations(const apchat_service* chat, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) {
        Json list = Json::array();
        for (const chat::ConversationInfo& info : service.conversations()) {
            Json item{{"conversation_id", hexOf(info.conversation_id)},
                      {"kind", chat::conversationKindName(info.kind)},
                      {"peer_user_id", info.peer_user_id},
                      {"title", info.title},
                      {"archived", info.archived},
                      {"message_count", info.message_count},
                      {"unread", info.unread}};
            if (info.last.has_value()) item["last"] = messageJson(*info.last, false);
            list.push_back(std::move(item));
        }
        return ext::giveJson(out_json, list);
    });
}

int32_t apchat_history(const apchat_service* chat, const uint8_t* conversation_id, size_t size, const uint8_t* query_json,
                           size_t query_size, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const Result<chat::ConversationId> id = conversationArg(conversation_id, size);
        if (!id.ok()) return id.error();
        size_t                                limit = 50;
        std::optional<chat::MessagePosition> before;
        if (query_json != nullptr && query_size != 0) {
            const Result<Json> parsed = ::apchat::c_json::parseObject(query_json, query_size, "query");
            if (!parsed.ok()) return parsed.error();
            ObjectReader reader(parsed.value(), "query");
            limit = static_cast<size_t>(reader.numberOr("limit", 50));
            if (const Json* position = reader.object("before")) {
                ObjectReader          at(*position, "query.before");
                chat::MessagePosition value;
                value.sent_at_ms = at.number("sent_at_ms");
                value.origin_device_id = at.fixed<32>("origin_device_id");
                value.stream = at.fixed<8>("stream");
                value.seq = at.number("seq");
                const Status read = at.finish();
                if (!read.ok()) return read;
                before = value;
            }
            const Status read = reader.finish();
            if (!read.ok()) return read;
        }
        const Result<std::vector<chat::HistoryEntry>> entries = service.history(id.value(), limit, before);
        if (!entries.ok()) return entries.error();
        Json list = Json::array();
        for (const chat::HistoryEntry& entry : entries.value()) {
            Json item = messageJson(entry.message, entry.own);
            item["delivered_to"] = idList(entry.delivered_to);
            item["recipients"] = entry.recipients;
            item["delivery"] = chat::deliveryName(entry.delivery);
            item["held"] = entry.held;
            list.push_back(std::move(item));
        }
        return ext::giveJson(out_json, list);
    });
}

int32_t apchat_send(apchat_service* chat, const uint8_t* conversation_id, size_t size, const char* text, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const Result<chat::ConversationId> id = conversationArg(conversation_id, size);
        if (!id.ok()) return id.error();
        if (text == nullptr) return invalid("text is NULL");
        const Result<chat::StoredMessage> sent = service.send(id.value(), text);
        if (!sent.ok()) return sent.error();
        return ext::giveJson(out_json, messageJson(sent.value(), true));
    });
}

int32_t apchat_mark_read(apchat_service* chat, const uint8_t* conversation_id, size_t size) {
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const Result<chat::ConversationId> id = conversationArg(conversation_id, size);
        if (!id.ok()) return id.error();
        return service.markRead(id.value());
    });
}

int32_t apchat_delete_conversation(apchat_service* chat, const uint8_t* conversation_id, size_t size) {
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const Result<chat::ConversationId> id = conversationArg(conversation_id, size);
        if (!id.ok()) return id.error();
        return service.deleteConversation(id.value());
    });
}

int32_t apchat_set_typing(apchat_service* chat, const uint8_t* conversation_id, size_t size, int32_t active) {
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const Result<chat::ConversationId> id = conversationArg(conversation_id, size);
        if (!id.ok()) return id.error();
        return service.setTyping(id.value(), active != 0);
    });
}

int32_t apchat_peers(const apchat_service* chat, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) {
        Json list = Json::array();
        for (const chat::PeerInfo& peer : service.peers()) {
            list.push_back(Json{{"device_id", hexOf(peer.device_id)},
                                {"user_id", peer.user_id},
                                {"name", peer.name},
                                {"status_known", peer.status_known},
                                {"online", peer.online},
                                {"live", peer.live},
                                {"path", peer.path},
                                {"state", stateName(peer.state)},
                                {"note", peer.note},
                                {"changed_at", peer.changed_at},
                                {"pending", peer.pending}});
        }
        return ext::giveJson(out_json, list);
    });
}

int32_t apchat_wait_events(apchat_service* chat, int32_t timeout_ms, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        const Result<std::vector<chat::ChatEvent>> events = service.waitEvents(timeout_ms);
        if (!events.ok()) return events.error();
        Json list = Json::array();
        for (const chat::ChatEvent& event : events.value()) list.push_back(eventJson(event));
        return ext::giveJson(out_json, list);
    });
}

int32_t apchat_conversation_id(const char* kind, const char* user_id, const char* other_user_id, ap_buffer* out_id) {
    ext::resetBuffer(out_id);
    return guardedCall([&]() -> Status {
        const std::string name = kind == nullptr ? "" : kind;
        if (user_id == nullptr) return invalid("user_id is NULL");
        Result<chat::ConversationId> id = makeError(ErrorCode::InvalidArgument, "kind must be self or contact");
        if (name == "self") {
            if (other_user_id != nullptr) return invalid("kind self takes one user_id");
            id = chat::selfConversationId(user_id);
        } else if (name == "contact") {
            // user_id a other_user_id jsou otisky uzivatelskych klicu (64 hex malymi), ne user_id uctu.
            if (other_user_id == nullptr) return invalid("kind contact takes two key fingerprints");
            id = chat::contactConversationId(user_id, other_user_id);
        }
        if (!id.ok()) return id.error();
        return ext::giveBytes(out_id, id.value().data(), id.value().size());
    });
}

// ---- Kontakty ----

namespace {

std::string argText(const char* value) { return value == nullptr ? std::string() : std::string(value); }

Json contactJson(const chat::ContactInfo& info) {
    Json item{{"user_fp", info.user_fp},
              {"user_id", info.user_id},
              {"alias", info.alias},
              {"suggested_name", info.suggested_name},
              {"state", chat::contactStateName(info.state)},
              {"verified", info.verified},
              {"security_code", info.security_code},
              {"live", info.live},
              {"blocked", info.blocked},
              {"undelivered", info.undelivered},
              {"held", info.held},
              {"devices", info.devices}};
    item["conversation_id"] = info.conversation_id.has_value() ? Json(hexOf(*info.conversation_id)) : Json(nullptr);
    return item;
}

}  // namespace

int32_t apchat_invitation(const apchat_service* chat, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) { return ext::giveJson(out_json, inviterJson(service.invitation())); });
}
int32_t apchat_invitation_create(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) { return service.createInvitation(); });
}
int32_t apchat_invitation_close(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) { return service.closeInvitation(); });
}
int32_t apchat_invitation_approve(apchat_service* chat, const char* alias, int32_t codes_match, int32_t confirm_key_change) {
    return onChat(chat, [&](chat::ChatService& service) { return service.approveInvitation(argText(alias), codes_match != 0, confirm_key_change != 0); });
}
int32_t apchat_invitation_reject(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) { return service.rejectInvitation(); });
}
int32_t apchat_invitee(const apchat_service* chat, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) { return ext::giveJson(out_json, inviteeJson(service.invitee())); });
}
int32_t apchat_invite_enter(apchat_service* chat, const char* code) {
    return onChat(chat, [&](chat::ChatService& service) { return service.enterInviteCode(argText(code)); });
}
int32_t apchat_invite_confirm(apchat_service* chat, const char* alias, int32_t confirm_key_change) {
    return onChat(chat, [&](chat::ChatService& service) { return service.confirmInvitee(argText(alias), confirm_key_change != 0); });
}
int32_t apchat_invite_cancel(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) { return service.cancelInvitee(); });
}
int32_t apchat_contacts(const apchat_service* chat, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) {
        Json list = Json::array();
        for (const chat::ContactInfo& info : service.contacts()) list.push_back(contactJson(info));
        return ext::giveJson(out_json, list);
    });
}
int32_t apchat_contact_remove(apchat_service* chat, const char* user_fp) {
    return onChat(chat, [&](chat::ChatService& service) { return service.removeContact(argText(user_fp)); });
}
int32_t apchat_contact_block(apchat_service* chat, const char* user_fp) {
    return onChat(chat, [&](chat::ChatService& service) { return service.blockContact(argText(user_fp)); });
}
int32_t apchat_contact_unblock(apchat_service* chat, const char* user_fp) {
    return onChat(chat, [&](chat::ChatService& service) { return service.unblockContact(argText(user_fp)); });
}
int32_t apchat_contact_set_alias(apchat_service* chat, const char* user_fp, const char* alias) {
    return onChat(chat, [&](chat::ChatService& service) { return service.setContactAlias(argText(user_fp), argText(alias)); });
}
int32_t apchat_contact_resend(apchat_service* chat, const char* user_fp) {
    return onChat(chat, [&](chat::ChatService& service) { return service.resendUndelivered(argText(user_fp)); });
}
int32_t apchat_wipe_notes(apchat_service* chat) {
    return onChat(chat, [](chat::ChatService& service) { return service.wipeNotes(); });
}
int32_t apchat_replacement(const apchat_service* chat, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onChat(chat, [&](chat::ChatService& service) {
        const chat::ReplacementStatus status = service.replacement();
        Json originals = Json::array();
        for (const chat::DeviceId& id : status.originals) originals.push_back(hexOf(id));
        Json value{{"state", chat::replacementStateName(status.state)},
                   {"expires_in", status.expires_in},
                   {"originals", originals},
                   {"contacts_locked", status.contacts_locked}};
        value["replacement"] = status.replacement.has_value() ? Json(hexOf(*status.replacement)) : Json(nullptr);
        return ext::giveJson(out_json, value);
    });
}
int32_t apchat_replacement_finish(apchat_service* chat, const uint8_t* original_device_id, size_t size) {
    return onChat(chat, [&](chat::ChatService& service) -> Status {
        std::optional<chat::DeviceId> original;
        if (original_device_id != nullptr && size != 0) {
            const Result<chat::DeviceId> id = fixedArray<32>(original_device_id, size, "original_device_id");
            if (!id.ok()) return id.error();
            original = id.value();
        }
        return service.finishReplacement(original);
    });
}
int32_t apchat_message_catalog(ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return guardedCall([&]() -> Status {
        Json list = Json::array();
        for (size_t index = 0; index < chat::kMessageCount; ++index) {
            const chat::Msg message = static_cast<chat::Msg>(index);
            const chat::MessageTexts& texts = chat::messageTexts(message);
            list.push_back(Json{{"code", chat::messageCode(message)}, {"en", std::string(texts.english)}, {"cs", std::string(texts.czech)}});
        }
        return ext::giveJson(out_json, list);
    });
}

int32_t apchat_frame_encode(const uint8_t* frame_json, size_t frame_size, ap_buffer* out_body) {
    ext::resetBuffer(out_body);
    return guardedCall([&]() -> Status {
        const Result<Json> parsed = ::apchat::c_json::parseObject(frame_json, frame_size, "frame");
        if (!parsed.ok()) return parsed.error();
        const Result<chat::Frame> frame = frameFromJson(parsed.value());
        if (!frame.ok()) return frame.error();
        const Result<std::vector<uint8_t>> body = chat::encodeFrame(frame.value());
        if (!body.ok()) return body.error();
        return ext::giveBytes(out_body, body.value().data(), body.value().size());
    });
}

int32_t apchat_frame_decode(const uint8_t* body, size_t size, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return guardedCall([&]() -> Status {
        const Result<chat::Frame> frame = chat::decodeFrame(chat::ByteView(body, body == nullptr ? 0 : size));
        if (!frame.ok()) return frame.error();
        return ext::giveJson(out_json, frameJson(frame.value()));
    });
}

}  // extern "C"
