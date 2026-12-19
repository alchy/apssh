// @component apchat_c_v2
// @purpose   Implementace stabilniho C ABI v2 (apchat_c_v2.h) nad Single-Actor ChatServiceV2: JSON serializace, NULL kontroly, bezpecne nulovani tajemstvi a streamovany FD import.
// @depends   core, crypto, ap_c, ap_codec, apchat_service_v2
// @thread    any
#include <apchat/v2/apchat_c_v2.h>

#include <apchat/v2/service.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/software_device_keys.h>

#include <nlohmann/json.hpp>

#include <array>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace ::ithaca;
using namespace ::apchat::v2;
using Json = nlohmann::json;

struct apchat_v2_service {
    std::shared_ptr<ChatServiceV2> service;
};

struct apchat_v2_blob_reader {
    std::shared_ptr<ChatServiceV2> service;
    BlobId                         blob_id{};
};

namespace {

struct LastErrorState {
    std::string message;
    std::string code        = "ok";
    std::string category    = "internal";
    std::string relay_error;
    uint32_t    retry_after_sec = 0;
};

thread_local LastErrorState t_last_error_v2;

const char* errorCodeSlug(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok:                 return "ok";
        case ErrorCode::InvalidArgument:    return "invalid_argument";
        case ErrorCode::NotFound:           return "not_found";
        case ErrorCode::Io:                 return "io";
        case ErrorCode::Format:             return "format";
        case ErrorCode::VerificationFailed: return "verification_failed";
        case ErrorCode::Timeout:            return "timeout";
        case ErrorCode::Busy:               return "busy";
        case ErrorCode::Cancelled:          return "cancelled";
        case ErrorCode::Device:             return "device";
        case ErrorCode::Unsupported:        return "unsupported";
        case ErrorCode::Internal:           return "internal";
    }
    return "internal";
}

bool containsIcase(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty() || hay.size() < needle.size()) return false;
    auto toLower = [](char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    };
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (toLower(hay[i + j]) != toLower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

std::string classifyErrorCategory(ErrorCode code, std::string_view msg) {
    if (containsIcase(msg, "totp") && containsIcase(msg, "lock")) return "totp_lockout";
    if (containsIcase(msg, "mitm") || containsIcase(msg, "service_key") ||
        containsIcase(msg, "pin") || containsIcase(msg, "signature") ||
        containsIcase(msg, "signeddevicelist") || containsIcase(msg, "tamper")) {
        return "mitm";
    }
    if (containsIcase(msg, "keystore") || containsIcase(msg, "device_keys") ||
        containsIcase(msg, "master_key")) {
        return "keystore";
    }
    if (containsIcase(msg, "bad_code") || containsIcase(msg, "unauth") ||
        containsIcase(msg, "auth")) {
        return "auth";
    }
    if (containsIcase(msg, "sqlite") || containsIcase(msg, "blob") ||
        containsIcase(msg, "database") || containsIcase(msg, "store")) {
        return "storage";
    }
    if (containsIcase(msg, "relay") || containsIcase(msg, "network") ||
        containsIcase(msg, "connect") || code == ErrorCode::Timeout) {
        return "network";
    }
    switch (code) {
        case ErrorCode::VerificationFailed: return "mitm";
        case ErrorCode::Io:                 return "storage";
        case ErrorCode::Timeout:            return "network";
        case ErrorCode::Busy:               return "network";
        case ErrorCode::Cancelled:          return "network";
        case ErrorCode::Device:             return "keystore";
        case ErrorCode::InvalidArgument:
        case ErrorCode::Format:
        case ErrorCode::NotFound:
        case ErrorCode::Unsupported:        return "protocol";
        case ErrorCode::Ok:
        case ErrorCode::Internal:           return "internal";
    }
    return "internal";
}

void setStructuredError(ErrorCode code, std::string_view msg, std::string_view relay_err = {},
                        uint32_t retry_after = 0) noexcept {
    try {
        t_last_error_v2.message         = std::string(msg);
        t_last_error_v2.code            = errorCodeSlug(code);
        t_last_error_v2.category        = classifyErrorCategory(code, msg);
        t_last_error_v2.relay_error     = std::string(relay_err);
        t_last_error_v2.retry_after_sec = retry_after;
    } catch (...) {
    }
}

void clearStructuredError() noexcept {
    try {
        t_last_error_v2 = LastErrorState{};
    } catch (...) {
    }
}

Error invalidArg(const std::string& msg) {
    return makeError(ErrorCode::InvalidArgument, msg);
}

int finishCall(const Status& st) noexcept {
    try {
        if (st.ok()) {
            clearStructuredError();
            return AP_OK;
        }
        setStructuredError(st.code, st.message);
        return static_cast<int>(st.code);
    } catch (...) {
        return AP_INTERNAL;
    }
}

template <typename Fn>
int guardedCall(Fn&& fn) noexcept {
    try {
        return finishCall(fn());
    } catch (const nlohmann::json::exception&) {
        // Nikdy nepropoustime surovy text C++ vyjimky do UI.
        setStructuredError(ErrorCode::InvalidArgument, "invalid JSON payload");
        return AP_INVALID_ARGUMENT;
    } catch (const std::bad_alloc&) {
        setStructuredError(ErrorCode::Internal, "out of memory");
        return AP_INTERNAL;
    } catch (...) {
        setStructuredError(ErrorCode::Internal, "internal error");
        return AP_INTERNAL;
    }
}

void resetBuffer(ap_buffer* out) noexcept {
    if (out != nullptr) {
        out->data = nullptr;
        out->size = 0;
    }
}

Status giveText(ap_buffer* out, std::string_view text) {
    if (out == nullptr) return invalidArg("out_json is NULL");
    resetBuffer(out);
    if (text.empty()) {
        return okStatus();
    }
    uint8_t* mem = static_cast<uint8_t*>(std::malloc(text.size()));
    if (mem == nullptr) {
        return makeError(ErrorCode::Internal, "out of memory");
    }
    std::memcpy(mem, text.data(), text.size());
    out->data = mem;
    out->size = text.size();
    return okStatus();
}

Status giveJson(ap_buffer* out, const Json& val) {
    std::string dumped = val.dump(-1, ' ', false, Json::error_handler_t::replace);
    const Status st = giveText(out, dumped);
    crypto::secureZero(dumped.data(), dumped.size());
    return st;
}

std::string hexOf(ByteView bytes) {
    return ithaca::ap::codec::toHexLower(bytes);
}

template <size_t N>
Result<std::array<uint8_t, N>> parseHexFixed(std::string_view hex, const char* name) {
    auto decoded = ithaca::ap::codec::fromHex(hex);
    if (!decoded.ok()) return invalidArg(std::string(name) + " is not valid hex");
    if (decoded.value().size() != N) {
        crypto::secureZero(decoded.value().data(), decoded.value().size());
        return invalidArg(std::string(name) + " has wrong byte length");
    }
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), decoded.value().data(), N);
    crypto::secureZero(decoded.value().data(), decoded.value().size());
    return out;
}

Result<Json> parseJsonObjectParam(const char* ptr, size_t size, bool allow_empty, const char* what) {
    if (ptr == nullptr && size > 0) {
        return invalidArg(std::string(what) + " is NULL with non-zero size");
    }
    if (ptr == nullptr || size == 0) {
        if (allow_empty) return Json::object();
        return invalidArg(std::string(what) + " is empty");
    }
    Json parsed = Json::parse(ptr, ptr + size, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
        return invalidArg(std::string(what) + " is not a valid JSON object");
    }
    return parsed;
}

std::optional<std::string> extractPayloadText(ByteView payload_cbor) {
    auto decoded = ithaca::ap::codec::decodeCbor(payload_cbor);
    if (!decoded.ok() || !decoded.value().isMap()) return std::nullopt;
    const auto* text_val = decoded.value().find("text");
    if (text_val != nullptr && text_val->isText()) {
        return std::string(text_val->asText());
    }
    return std::nullopt;
}

Json storedMessageJson(const StoredMessage& m) {
    Json j{
        {"conversation_id", hexOf(m.frame.conversation_id)},
        {"origin_device_id", hexOf(m.frame.origin_device_id)},
        {"stream", hexOf(m.frame.stream)},
        {"seq", m.frame.seq},
        {"sent_at_ms", m.frame.sent_at_ms},
        {"received_at_ms", m.received_at_ms},
        {"kind", m.frame.kind},
        {"roster_ver", m.frame.roster_ver},
        {"payload_cbor_hex", hexOf(m.frame.payload_cbor)},
    };
    if (auto txt = extractPayloadText(m.frame.payload_cbor); txt.has_value()) {
        j["text"] = *txt;
    }
    return j;
}

Json blobMetaJson(const BlobMetaRecord& b) {
    return Json{
        {"blob_id", hexOf(b.blob_id)},
        {"sha256", hexOf(b.sha256)},
        {"size_bytes", b.size_bytes},
        {"media_kind", b.media_kind},
        {"mime", b.mime},
        {"filename", b.filename},
        {"mode", b.mode},
        {"state", b.state},
        {"bytes_done", b.bytes_done},
        {"ref_count", b.ref_count},
    };
}

Json conversationJson(const ConversationRecord& c) {
    Json j{
        {"conversation_id", hexOf(c.conv_id)},
        {"kind", conversationKindV2Name(c.kind)},
        {"title", c.title},
        {"archived", c.archived},
        {"unread_count", c.unread_count},
        {"last_sent_at_ms", c.last_sent_at_ms},
        {"muted_until_ms", c.muted_until_ms},
    };
    if (c.peer_user_fp.has_value()) {
        j["peer_user_fp"] = hexOf(*c.peer_user_fp);
    }
    return j;
}

Json contactJson(const ContactRecord& c, const std::vector<ContactAttrValue>& attrs) {
    Json a = Json::object();
    for (const auto& kv : attrs) {
        a[kv.attr_key] = kv.value;
    }
    return Json{
        {"user_fp", hexOf(c.user_fp)},
        {"display_name", c.display_name},
        {"nickname", c.nickname},
        {"company", c.company},
        {"email", c.email},
        {"phone", c.phone},
        {"key_verified", c.key_verified},
        {"visibility", contactVisibilityName(c.visibility)},
        {"notify_online", c.notify_online},
        {"blocked", c.blocked},
        {"last_seen_ms", c.last_seen_ms},
        {"created_at_ms", c.created_at_ms},
        {"updated_at_ms", c.updated_at_ms},
        {"custom_attrs", std::move(a)},
    };
}

Json appSettingsJson(const AppSettingsRecord& s) {
    return Json{
        {"is_invisible", s.is_invisible},
        {"is_sleep", s.is_sleep},
        {"theme_mode", s.theme_mode},
        {"palette", s.palette},
        {"wallpaper", s.wallpaper},
        {"surface_alpha", s.surface_alpha},
        {"lock_screen_privacy", s.lock_screen_privacy},
        {"notification_sounds_json", s.notification_sounds_json},
        {"exif_strip", s.exif_strip},
    };
}

Json customAttrDefJson(const ContactAttrDef& d) {
    return Json{
        {"attr_key", d.attr_key},
        {"label", d.label},
        {"value_type", d.value_type},
        {"sort_order", d.sort_order},
    };
}

Json scratchpadRevisionJson(const ScratchpadRevisionRecord& r) {
    return Json{
        {"rev_id", r.rev_id},
        {"conversation_id", hexOf(r.conv_id)},
        {"pad_id", hexOf(r.pad_id)},
        {"counter", r.version.counter},
        {"parent_counter", r.version.parent_counter},
        {"origin_device_id", hexOf(r.version.origin_device_id)},
        {"title", r.title},
        {"text", r.text},
        {"updated_at_ms", r.updated_at_ms},
        {"is_conflict_backup", r.is_conflict_backup},
    };
}

Json reminderJson(const ReminderRecord& r) {
    return Json{
        {"reminder_id", hexOf(r.reminder_id)},
        {"proposer_user_fp", hexOf(r.proposer_user_fp)},
        {"fire_at_ms", r.fire_at_ms},
        {"text", r.text},
        {"state", reminderStateName(r.state)},
        {"created_at_ms", r.created_at_ms},
        {"updated_at_ms", r.updated_at_ms},
        {"repeat_weekdays_mask", r.repeat_weekdays_mask},
        {"base_time_of_day_ms", r.base_time_of_day_ms},
        {"snoozed_until_ms", r.snoozed_until_ms},
    };
}

Json callStateJson(const CallStateSnapshot& s) {
    Json out{
        {"state", callStateName(s.state)},
        {"conversation_id", hexOf(s.conv_id)},
        {"audio_profile", audioProfileName(s.audio_profile)},
        {"video_enabled", s.video_enabled},
        {"relay_fallback_allowed", s.relay_fallback_allowed},
        {"has_media_keys", s.has_media_keys},
        {"video_resolution", videoResolutionName(s.decision.video_resolution)},
    };
    if (s.call_id.has_value()) {
        out["call_id"] = hexOf(*s.call_id);
    } else {
        out["call_id"] = nullptr;
    }
    return out;
}

Json scratchpadJson(const ScratchpadRecord& p) {
    return Json{
        {"conversation_id", hexOf(p.conv_id)},
        {"pad_id", hexOf(p.pad_id)},
        {"title", p.title},
        {"text", p.text},
        {"counter", p.version.counter},
        {"parent_counter", p.version.parent_counter},
        {"origin_device_id", hexOf(p.version.origin_device_id)},
        {"updated_at_ms", p.updated_at_ms},
        {"deleted", p.deleted},
    };
}

Json groupRosterJson(const GroupRosterPayload& r) {
    Json members = Json::array();
    for (const auto& m : r.members) {
        members.push_back(Json{
            {"user_fp", hexOf(m.user_fp)},
            {"signing_public_key", hexOf(m.signing_public_key)},
            {"role", groupRoleName(m.role)},
        });
    }
    return Json{
        {"group_id", hexOf(r.group_id)},
        {"version", r.version},
        {"prev_hash", hexOf(r.prev_hash)},
        {"name", r.name},
        {"admin_user_fp", hexOf(r.admin_user_fp)},
        {"members", std::move(members)},
    };
}

template <typename... Ts>
struct Overloaded : Ts... {
    using Ts::operator()...;
};
template <typename... Ts>
Overloaded(Ts...) -> Overloaded<Ts...>;

Json serviceEventJson(const ServiceEventV2& ev) {
    Json j = std::visit(
        Overloaded{
            [](const MessageAddedEvent& e) {
                Json m = storedMessageJson(e.message);
                m["own"] = e.own;
                return m;
            },
            [](const ConversationUpdatedEvent& e) {
                return Json{{"conversation_id", hexOf(e.conv_id)}};
            },
            [](const PresenceChangedEvent& e) {
                return Json{
                    {"state", presenceStateV2Name(e.state)},
                    {"note", e.note},
                    {"changed_at_ms", e.changed_at_ms},
                };
            },
            [](const ContactUpdatedEvent& e) {
                return Json{{"user_fp", hexOf(e.user_fp)}};
            },
            [](const ScratchpadUpdatedEvent& e) {
                return Json{
                    {"conversation_id", hexOf(e.conv_id)},
                    {"pad_id", hexOf(e.pad_id)},
                    {"counter", e.version.counter},
                    {"conflict_detected", e.conflict_detected},
                };
            },
            [](const GroupUpdatedEvent& e) {
                return Json{
                    {"group_id", hexOf(e.group_id)},
                    {"version", e.version},
                };
            },
            [](const BlobProgressEvent& e) {
                return Json{
                    {"blob_id", hexOf(e.progress.blob_id)},
                    {"bytes_done", e.progress.bytes_done},
                    {"total_bytes", e.progress.total_bytes},
                    {"ewma_bytes_per_sec", e.progress.ewma_bytes_per_sec},
                    {"eta_ms", e.progress.eta_ms},
                    {"is_big", e.progress.is_big},
                };
            },
            [](const LifecycleChangedEvent& e) {
                return Json{
                    {"state", e.state},
                    {"budget_ms", e.budget_ms},
                };
            },
            [](const InviteUpdatedEvent& e) {
                Json out{
                    {"handle_hex", hexOf(e.handle)},
                    {"state", e.state},
                    {"peer_name", e.peer_name},
                    {"safety_code_formatted", e.safety_code_formatted},
                };
                if (e.peer_user_fp.has_value()) {
                    out["peer_user_fp"] = hexOf(*e.peer_user_fp);
                }
                return out;
            },
        },
        ev);
    j["event"] = serviceEventV2Name(ev);
    return j;
}

Json eventsArrayJson(const std::vector<ServiceEventV2>& events) {
    Json arr = Json::array();
    for (const auto& ev : events) {
        arr.push_back(serviceEventJson(ev));
    }
    return arr;
}

}  // namespace

extern "C" {

uint32_t apchat_v2_api_version(void) {
    return APCHAT_V2_API_VERSION;
}

void apchat_v2_buffer_free(ap_buffer* buffer) {
    if (buffer == nullptr) return;
    if (buffer->data != nullptr && buffer->size != 0) {
        crypto::secureZero(buffer->data, buffer->size);
    }
    std::free(buffer->data);
    buffer->data = nullptr;
    buffer->size = 0;
}

int apchat_v2_last_error(ap_buffer* out_text) {
    if (out_text == nullptr) return AP_INVALID_ARGUMENT;
    resetBuffer(out_text);
    try {
        const std::string copy = t_last_error_v2.message;
        const Status st = giveText(out_text, copy);
        return st.ok() ? AP_OK : static_cast<int>(st.code);
    } catch (...) {
        return AP_INTERNAL;
    }
}

int apchat_v2_last_error_json(ap_buffer* out_json) {
    if (out_json == nullptr) return AP_INVALID_ARGUMENT;
    resetBuffer(out_json);
    try {
        Json j{
            {"code", t_last_error_v2.code},
            {"category", t_last_error_v2.category},
            {"relay_error", t_last_error_v2.relay_error},
            {"retry_after_sec", t_last_error_v2.retry_after_sec},
        };
        const Status st = giveJson(out_json, j);
        return st.ok() ? AP_OK : static_cast<int>(st.code);
    } catch (...) {
        return AP_INTERNAL;
    }
}

int apchat_v2_open(const char* config_json, size_t config_size, apchat_v2_service** out) {
    return guardedCall([&]() -> Status {
        if (out == nullptr) return invalidArg("out is NULL");
        *out = nullptr;
        auto cfg_json = parseJsonObjectParam(config_json, config_size, false, "config_json");
        if (!cfg_json.ok()) return cfg_json.error();
        Json& j = cfg_json.value();

        // RAII guard: vzdy vynuluje tajne retezce primo uvnitr nlohmann::json objektu pri odchodu ze scope.
        struct SecretJsonWiper {
            Json* obj = nullptr;
            ~SecretJsonWiper() noexcept {
                if (obj == nullptr || !obj->is_object()) return;
                for (const char* key : {"master_key_hex", "device_keys_hex"}) {
                    auto it = obj->find(key);
                    if (it != obj->end() && it->is_string()) {
                        std::string& s = it->get_ref<std::string&>();
                        if (!s.empty()) crypto::secureZero(s.data(), s.size());
                    }
                }
            }
        } secret_wiper{&j};

        if (!j.contains("store_dir") || !j["store_dir"].is_string()) {
            return invalidArg("config_json: missing string store_dir");
        }
        if (!j.contains("master_key_hex") || !j["master_key_hex"].is_string()) {
            return invalidArg("config_json: missing string master_key_hex");
        }

        ChatServiceV2Config cfg;
        cfg.store_dir = j["store_dir"].get<std::string>();

        std::string mk_hex = j["master_key_hex"].get<std::string>();
        auto mk_arr = parseHexFixed<32>(mk_hex, "master_key_hex");
        crypto::secureZero(mk_hex.data(), mk_hex.size());
        if (!mk_arr.ok()) return mk_arr.error();
        cfg.master_key = crypto::SecretBytes(mk_arr.value());
        crypto::secureZero(mk_arr.value().data(), mk_arr.value().size());

        if (j.contains("device_keys_hex") && !j["device_keys_hex"].is_null()) {
            if (!j["device_keys_hex"].is_string()) {
                return invalidArg("config_json: device_keys_hex must be string");
            }
            std::string dk_hex = j["device_keys_hex"].get<std::string>();
            auto dk_arr = parseHexFixed<crypto::kSoftwareDeviceKeysSerializedSize>(dk_hex, "device_keys_hex");
            crypto::secureZero(dk_hex.data(), dk_hex.size());
            if (!dk_arr.ok()) return dk_arr.error();
            auto keys = crypto::SoftwareDeviceKeys::fromSerialized(dk_arr.value());
            crypto::secureZero(dk_arr.value().data(), dk_arr.value().size());
            if (!keys.ok()) return keys.error();
            cfg.device_keys = keys.take();
        } else {
            auto keys = crypto::SoftwareDeviceKeys::generate();
            if (!keys.ok()) return keys.error();
            cfg.device_keys = keys.take();
        }

        if (j.contains("self_user_fp_hex") && !j["self_user_fp_hex"].is_null()) {
            if (!j["self_user_fp_hex"].is_string()) {
                return invalidArg("config_json: self_user_fp_hex must be string");
            }
            auto fp = parseHexFixed<32>(j["self_user_fp_hex"].get<std::string>(), "self_user_fp_hex");
            if (!fp.ok()) return fp.error();
            cfg.self_user_fp = fp.value();
        }

        if (j.contains("big_blob_rate_bytes_per_sec") && j["big_blob_rate_bytes_per_sec"].is_number_unsigned()) {
            cfg.big_blob_rate_bytes_per_sec = j["big_blob_rate_bytes_per_sec"].get<uint64_t>();
        }
        if (j.contains("big_blob_burst_bytes") && j["big_blob_burst_bytes"].is_number_unsigned()) {
            cfg.big_blob_burst_bytes = j["big_blob_burst_bytes"].get<uint64_t>();
        }
        if (j.contains("max_queued_events") && j["max_queued_events"].is_number_unsigned()) {
            cfg.max_queued_events = j["max_queued_events"].get<size_t>();
        }

        auto svc = ChatServiceV2::open(std::move(cfg));
        if (!svc.ok()) return svc.error();

        auto handle = std::make_unique<apchat_v2_service>();
        handle->service = std::shared_ptr<ChatServiceV2>(svc.take());
        *out = handle.release();
        return okStatus();
    });
}

void apchat_v2_free(apchat_v2_service* svc) {
    if (svc == nullptr) return;
    try {
        if (svc->service) {
            (void)svc->service->close();
        }
        delete svc;
    } catch (...) {
    }
}

int apchat_v2_start(apchat_v2_service* svc) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->start();
    });
}

int apchat_v2_close(apchat_v2_service* svc) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->close();
    });
}

int apchat_v2_wipe_device(apchat_v2_service* svc) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->wipeDevice();
    });
}

int apchat_v2_set_wake_callback(apchat_v2_service* svc, void (*cb)(void*), void* ctx) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (cb == nullptr) {
            svc->service->setWakeCallback(nullptr);
        } else {
            svc->service->setWakeCallback([cb, ctx]() { cb(ctx); });
        }
        return okStatus();
    });
}

int apchat_v2_drain_events(apchat_v2_service* svc, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        const auto events = svc->service->drainEvents();
        return giveJson(out_json, eventsArrayJson(events));
    });
}

int apchat_v2_wait_events(apchat_v2_service* svc, int timeout_ms, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        const auto events = svc->service->waitEvents(timeout_ms);
        return giveJson(out_json, eventsArrayJson(events));
    });
}

int apchat_v2_on_foreground(apchat_v2_service* svc) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->onForeground();
    });
}

int apchat_v2_on_background(apchat_v2_service* svc) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->onBackground();
    });
}

int apchat_v2_on_network_changed(apchat_v2_service* svc) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->onNetworkChanged();
    });
}

int apchat_v2_on_push_wake(apchat_v2_service* svc, uint32_t budget_ms) {
    return guardedCall([&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->onPushWake(budget_ms);
    });
}

int apchat_v2_snapshot(apchat_v2_service* svc, const char* kind,
                       const char* params_json, size_t params_size, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (kind == nullptr) return invalidArg("kind is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");

        auto params_res = parseJsonObjectParam(params_json, params_size, true, "params_json");
        if (!params_res.ok()) return params_res.error();
        const Json& p = params_res.value();
        const std::string_view k(kind);

        if (k == "conversations") {
            const bool include_archived = p.value("include_archived", false);
            auto convs = svc->service->conversations(include_archived);
            if (!convs.ok()) return convs.error();
            Json arr = Json::array();
            for (const auto& c : convs.value()) {
                arr.push_back(conversationJson(c));
            }
            return giveJson(out_json, arr);
        }

        if (k == "history") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string()) {
                return invalidArg("history: missing conversation_id");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            const size_t limit = p.value("limit", size_t{50});

            std::optional<MessageCursor> cursor;
            if (p.contains("before") && p["before"].is_object()) {
                const Json& b = p["before"];
                if (!b.contains("sent_at_ms") || !b["sent_at_ms"].is_number_unsigned() ||
                    !b.contains("origin_device_id") || !b["origin_device_id"].is_string() ||
                    !b.contains("stream") || !b["stream"].is_string() ||
                    !b.contains("seq") || !b["seq"].is_number_unsigned()) {
                    return invalidArg("history: invalid before cursor");
                }
                auto dev = parseHexFixed<32>(b["origin_device_id"].get<std::string>(), "origin_device_id");
                if (!dev.ok()) return dev.error();
                auto st = parseHexFixed<8>(b["stream"].get<std::string>(), "stream");
                if (!st.ok()) return st.error();
                cursor = MessageCursor{b["sent_at_ms"].get<uint64_t>(), dev.value(), st.value(),
                                       b["seq"].get<uint64_t>()};
            }

            auto page = svc->service->historyPage(conv_id.value(), limit, cursor);
            if (!page.ok()) return page.error();
            Json msgs = Json::array();
            for (const auto& m : page.value().messages) {
                msgs.push_back(storedMessageJson(m));
            }
            Json out{
                {"messages", std::move(msgs)},
                {"has_more", page.value().has_more},
            };
            if (page.value().next_cursor.has_value()) {
                const auto& nc = *page.value().next_cursor;
                out["next_cursor"] = Json{
                    {"sent_at_ms", nc.sent_at_ms},
                    {"origin_device_id", hexOf(nc.origin_device_id)},
                    {"stream", hexOf(nc.stream)},
                    {"seq", nc.seq},
                };
            }
            return giveJson(out_json, out);
        }

        if (k == "contacts") {
            auto contacts = svc->service->listContacts();
            if (!contacts.ok()) return contacts.error();
            Json arr = Json::array();
            for (const auto& c : contacts.value()) {
                auto attrs = svc->service->getContactCustomAttrs(c.user_fp);
                arr.push_back(contactJson(c, attrs.ok() ? attrs.value() : std::vector<ContactAttrValue>{}));
            }
            return giveJson(out_json, arr);
        }

        if (k == "custom_attr_defs") {
            auto defs = svc->service->listCustomAttrDefs();
            if (!defs.ok()) return defs.error();
            Json arr = Json::array();
            for (const auto& d : defs.value()) {
                arr.push_back(customAttrDefJson(d));
            }
            return giveJson(out_json, arr);
        }

        if (k == "scratchpads") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string()) {
                return invalidArg("scratchpads: missing conversation_id");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            auto pads = svc->service->listScratchpads(conv_id.value());
            if (!pads.ok()) return pads.error();
            Json arr = Json::array();
            for (const auto& pad : pads.value()) {
                arr.push_back(scratchpadJson(pad));
            }
            return giveJson(out_json, arr);
        }

        if (k == "scratchpad_revisions") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string() ||
                !p.contains("pad_id") || !p["pad_id"].is_string()) {
                return invalidArg("scratchpad_revisions: missing conversation_id or pad_id");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            auto pad_id = parseHexFixed<16>(p["pad_id"].get<std::string>(), "pad_id");
            if (!pad_id.ok()) return pad_id.error();
            auto revs = svc->service->listScratchpadRevisions(conv_id.value(), pad_id.value());
            if (!revs.ok()) return revs.error();
            Json arr = Json::array();
            for (const auto& rev : revs.value()) {
                arr.push_back(scratchpadRevisionJson(rev));
            }
            return giveJson(out_json, arr);
        }

        if (k == "blob_progress") {
            if (!p.contains("blob_id") || !p["blob_id"].is_string()) {
                return invalidArg("blob_progress: missing blob_id");
            }
            auto bid = parseHexFixed<32>(p["blob_id"].get<std::string>(), "blob_id");
            if (!bid.ok()) return bid.error();
            const auto prog = svc->service->blobProgress(bid.value());
            if (!prog.has_value()) {
                return giveJson(out_json, Json{{"found", false}, {"blob_id", hexOf(bid.value())}});
            }
            return giveJson(out_json, Json{
                {"found", true},
                {"blob_id", hexOf(prog->blob_id)},
                {"bytes_done", prog->bytes_done},
                {"total_bytes", prog->total_bytes},
                {"ewma_bytes_per_sec", prog->ewma_bytes_per_sec},
                {"eta_ms", prog->eta_ms},
                {"is_big", prog->is_big},
            });
        }

        if (k == "reminders") {
            std::optional<ConversationId> conv_opt;
            if (p.contains("conversation_id") && !p["conversation_id"].is_null()) {
                if (!p["conversation_id"].is_string()) {
                    return invalidArg("reminders: conversation_id must be string");
                }
                auto cid = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
                if (!cid.ok()) return cid.error();
                conv_opt = cid.value();
            }
            const auto list = svc->service->listReminders(conv_opt);
            const auto next = svc->service->nextActiveReminder(conv_opt);
            Json arr = Json::array();
            for (const auto& r : list) {
                arr.push_back(reminderJson(r));
            }
            Json out{
                {"reminders", std::move(arr)},
                {"next_active_reminder", next.has_value() ? reminderJson(*next) : Json(nullptr)},
            };
            return giveJson(out_json, out);
        }

        if (k == "call_state") {
            return giveJson(out_json, callStateJson(svc->service->callState()));
        }

        if (k == "groups") {
            auto grps = svc->service->listGroups();
            if (!grps.ok()) return grps.error();
            Json arr = Json::array();
            for (const auto& g : grps.value()) {
                arr.push_back(groupRosterJson(g));
            }
            return giveJson(out_json, arr);
        }

        if (k == "app_settings") {
            auto st = svc->service->loadAppSettings();
            if (!st.ok()) return st.error();
            return giveJson(out_json, appSettingsJson(st.value()));
        }

        if (k == "self") {
            const auto pres = svc->service->myPresence();
            Json out{
                {"device_id", hexOf(svc->service->deviceId())},
                {"user_fp", hexOf(svc->service->selfUserFp())},
                {"store_open", svc->service->isStoreOpen()},
                {"dropped_events", svc->service->droppedEvents()},
                {"presence", Json{
                    {"state", presenceStateV2Name(pres.state)},
                    {"note", pres.note},
                    {"changed_at", pres.changed_at},
                }},
            };
            if (auto self_conv = selfConversationIdV2(svc->service->selfUserFp()); self_conv.ok()) {
                out["self_conversation_id"] = hexOf(self_conv.value());
            }
            return giveJson(out_json, out);
        }

        return invalidArg("unknown snapshot kind");
    });
}

int apchat_v2_dispatch_intent(apchat_v2_service* svc, const char* action,
                              const char* params_json, size_t params_size, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (action == nullptr) return invalidArg("action is NULL");

        const std::string_view act(action);
        const bool allow_empty_params =
            (act == "reminder_tick" || act == "invite_create" || act == "call_hangup" || act == "wipe_device");
        auto params_res = parseJsonObjectParam(params_json, params_size, allow_empty_params, "params_json");
        if (!params_res.ok()) return params_res.error();
        const Json& p = params_res.value();

        if (act == "send_text") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string() ||
                !p.contains("text") || !p["text"].is_string()) {
                return invalidArg("send_text: missing conversation_id or text");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            auto sent = svc->service->sendText(conv_id.value(), p["text"].get<std::string>());
            if (!sent.ok()) return sent.error();
            if (out_json != nullptr) {
                return giveJson(out_json, storedMessageJson(sent.value()));
            }
            return okStatus();
        }

        if (act == "mark_read") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string()) {
                return invalidArg("mark_read: missing conversation_id");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            return svc->service->markRead(conv_id.value());
        }

        if (act == "set_conversation_muted" || act == "mute_conversation") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string() ||
                !p.contains("muted_until_ms") || !p["muted_until_ms"].is_number_unsigned()) {
                return invalidArg("set_conversation_muted: missing conversation_id or muted_until_ms");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            return svc->service->setConversationMutedUntil(conv_id.value(), p["muted_until_ms"].get<uint64_t>());
        }

        if (act == "save_app_settings") {
            auto cur = svc->service->loadAppSettings();
            if (!cur.ok()) return cur.error();
            AppSettingsRecord s = cur.take();
            if (p.contains("is_invisible") && p["is_invisible"].is_boolean()) s.is_invisible = p["is_invisible"].get<bool>();
            if (p.contains("is_sleep") && p["is_sleep"].is_boolean()) s.is_sleep = p["is_sleep"].get<bool>();
            if (p.contains("theme_mode") && p["theme_mode"].is_string()) s.theme_mode = p["theme_mode"].get<std::string>();
            if (p.contains("palette") && p["palette"].is_string()) s.palette = p["palette"].get<std::string>();
            if (p.contains("wallpaper") && p["wallpaper"].is_string()) s.wallpaper = p["wallpaper"].get<std::string>();
            if (p.contains("surface_alpha") && p["surface_alpha"].is_number()) s.surface_alpha = p["surface_alpha"].get<double>();
            if (p.contains("lock_screen_privacy") && p["lock_screen_privacy"].is_string()) {
                s.lock_screen_privacy = p["lock_screen_privacy"].get<std::string>();
            }
            if (p.contains("notification_sounds_json") && p["notification_sounds_json"].is_string()) {
                s.notification_sounds_json = p["notification_sounds_json"].get<std::string>();
            }
            if (p.contains("exif_strip") && p["exif_strip"].is_boolean()) s.exif_strip = p["exif_strip"].get<bool>();
            return svc->service->saveAppSettings(s);
        }

        if (act == "wipe_device") {
            return svc->service->wipeDevice();
        }

        if (act == "set_presence") {
            if (!p.contains("state") || !p["state"].is_string()) {
                return invalidArg("set_presence: missing state");
            }
            auto state = parsePresenceStateV2(p["state"].get<std::string>());
            if (!state.has_value()) return invalidArg("set_presence: invalid state");
            const std::string note = p.value("note", std::string{});
            return svc->service->setMyPresence(*state, note);
        }

        if (act == "upsert_contact") {
            if (!p.contains("user_fp") || !p["user_fp"].is_string()) {
                return invalidArg("upsert_contact: missing user_fp");
            }
            auto fp = parseHexFixed<32>(p["user_fp"].get<std::string>(), "user_fp");
            if (!fp.ok()) return fp.error();
            ContactRecord rec;
            rec.user_fp       = fp.value();
            rec.display_name  = p.value("display_name", std::string{});
            rec.nickname      = p.value("nickname", std::string{});
            rec.company       = p.value("company", std::string{});
            rec.email         = p.value("email", std::string{});
            rec.phone         = p.value("phone", std::string{});
            rec.key_verified  = p.value("key_verified", false);
            rec.notify_online = p.value("notify_online", false);
            rec.blocked       = p.value("blocked", false);
            if (p.contains("visibility") && p["visibility"].is_string()) {
                auto vis = parseContactVisibility(p["visibility"].get<std::string>());
                if (!vis.has_value()) return invalidArg("upsert_contact: invalid visibility");
                rec.visibility = *vis;
            }
            return svc->service->upsertContact(rec);
        }

        if (act == "set_contact_visibility") {
            if (!p.contains("user_fp") || !p["user_fp"].is_string() ||
                !p.contains("visible") || !p["visible"].is_boolean()) {
                return invalidArg("set_contact_visibility: missing user_fp or visible");
            }
            auto fp = parseHexFixed<32>(p["user_fp"].get<std::string>(), "user_fp");
            if (!fp.ok()) return fp.error();
            return svc->service->setContactVisibility(fp.value(), p["visible"].get<bool>());
        }

        if (act == "block_contact") {
            if (!p.contains("user_fp") || !p["user_fp"].is_string() ||
                !p.contains("blocked") || !p["blocked"].is_boolean()) {
                return invalidArg("block_contact: missing user_fp or blocked");
            }
            auto fp = parseHexFixed<32>(p["user_fp"].get<std::string>(), "user_fp");
            if (!fp.ok()) return fp.error();
            return svc->service->blockContact(fp.value(), p["blocked"].get<bool>());
        }

        if (act == "delete_contact" || act == "contact_remove") {
            if (!p.contains("user_fp") || !p["user_fp"].is_string()) {
                return invalidArg(std::string(act) + ": missing user_fp");
            }
            auto fp = parseHexFixed<32>(p["user_fp"].get<std::string>(), "user_fp");
            if (!fp.ok()) return fp.error();
            return svc->service->removeContact(fp.value());
        }

        if (act == "define_custom_attr") {
            if (!p.contains("attr_key") || !p["attr_key"].is_string() ||
                !p.contains("label") || !p["label"].is_string()) {
                return invalidArg("define_custom_attr: missing attr_key or label");
            }
            ContactAttrDef def;
            def.attr_key   = p["attr_key"].get<std::string>();
            def.label      = p["label"].get<std::string>();
            def.value_type = p.value("value_type", std::string("text"));
            def.sort_order = p.value("sort_order", 0);
            return svc->service->defineCustomAttr(def);
        }

        if (act == "set_contact_custom_attr") {
            if (!p.contains("user_fp") || !p["user_fp"].is_string() ||
                !p.contains("attr_key") || !p["attr_key"].is_string() ||
                !p.contains("value") || !p["value"].is_string()) {
                return invalidArg("set_contact_custom_attr: missing fields");
            }
            auto fp = parseHexFixed<32>(p["user_fp"].get<std::string>(), "user_fp");
            if (!fp.ok()) return fp.error();
            return svc->service->setContactCustomAttr(fp.value(),
                                                      p["attr_key"].get<std::string>(),
                                                      p["value"].get<std::string>());
        }

        if (act == "scratchpad_commit") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string() ||
                !p.contains("pad_id") || !p["pad_id"].is_string() ||
                !p.contains("body") || !p["body"].is_string()) {
                return invalidArg("scratchpad_commit: missing conversation_id, pad_id or body");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            auto pad_id = parseHexFixed<16>(p["pad_id"].get<std::string>(), "pad_id");
            if (!pad_id.ok()) return pad_id.error();
            const std::string title = p.value("title", std::string{});
            auto rec = svc->service->commitScratchpadWord(conv_id.value(), pad_id.value(),
                                                          title, p["body"].get<std::string>());
            if (!rec.ok()) return rec.error();
            if (out_json != nullptr) {
                return giveJson(out_json, scratchpadJson(rec.value()));
            }
            return okStatus();
        }

        if (act == "create_group") {
            if (!p.contains("name") || !p["name"].is_string()) {
                return invalidArg("create_group: missing name");
            }
            std::vector<GroupMember> members;
            if (p.contains("members")) {
                if (!p["members"].is_array()) return invalidArg("create_group: members must be array");
                for (const auto& item : p["members"]) {
                    if (!item.is_object() ||
                        !item.contains("user_fp") || !item["user_fp"].is_string() ||
                        !item.contains("signing_public_key") || !item["signing_public_key"].is_string()) {
                        return invalidArg("create_group: invalid member object");
                    }
                    auto fp = parseHexFixed<32>(item["user_fp"].get<std::string>(), "user_fp");
                    if (!fp.ok()) return fp.error();
                    auto pk = parseHexFixed<65>(item["signing_public_key"].get<std::string>(), "signing_public_key");
                    if (!pk.ok()) return pk.error();
                    GroupMember gm;
                    gm.user_fp            = fp.value();
                    gm.signing_public_key = pk.value();
                    if (item.contains("role") && item["role"].is_string()) {
                        auto r = parseGroupRole(item["role"].get<std::string>());
                        if (!r.has_value()) return invalidArg("create_group: invalid role");
                        gm.role = *r;
                    }
                    members.push_back(gm);
                }
            }
            auto roster = svc->service->createGroup(p["name"].get<std::string>(), std::move(members));
            if (!roster.ok()) return roster.error();
            if (out_json != nullptr) {
                return giveJson(out_json, groupRosterJson(roster.value()));
            }
            return okStatus();
        }

        if (act == "reminder_offer") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string() ||
                !p.contains("fire_at_ms") || !p["fire_at_ms"].is_number_unsigned() ||
                !p.contains("text") || !p["text"].is_string()) {
                return invalidArg("reminder_offer: missing conversation_id, fire_at_ms or text");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            const uint64_t fire_at_ms = p["fire_at_ms"].get<uint64_t>();
            const uint64_t mask_u64   = p.value("repeat_weekdays_mask", uint64_t{0});
            if (mask_u64 > kWeekdayMaskMax) {
                return invalidArg("reminder_offer: repeat_weekdays_mask out of range");
            }
            std::optional<ReminderId> rid;
            if (p.contains("reminder_id") && !p["reminder_id"].is_null()) {
                if (!p["reminder_id"].is_string()) return invalidArg("reminder_offer: reminder_id must be string");
                auto parsed_rid = parseHexFixed<16>(p["reminder_id"].get<std::string>(), "reminder_id");
                if (!parsed_rid.ok()) return parsed_rid.error();
                rid = parsed_rid.value();
            }
            const uint64_t now_ms = p.value("now_ms", uint64_t{0});
            auto rec = svc->service->offerReminder(conv_id.value(), fire_at_ms, p["text"].get<std::string>(),
                                                   static_cast<uint8_t>(mask_u64), rid, now_ms);
            if (!rec.ok()) return rec.error();
            if (out_json != nullptr) {
                return giveJson(out_json, reminderJson(rec.value()));
            }
            return okStatus();
        }

        if (act == "reminder_accept" || act == "reminder_decline" ||
            act == "reminder_ack" || act == "reminder_cancel") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string() ||
                !p.contains("reminder_id") || !p["reminder_id"].is_string()) {
                return invalidArg(std::string(act) + ": missing conversation_id or reminder_id");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();
            auto rid = parseHexFixed<16>(p["reminder_id"].get<std::string>(), "reminder_id");
            if (!rid.ok()) return rid.error();
            const uint64_t now_ms = p.value("now_ms", uint64_t{0});

            ReminderOp op = ReminderOp::Accept;
            if (act == "reminder_decline") op = ReminderOp::Decline;
            else if (act == "reminder_ack") op = ReminderOp::Ack;
            else if (act == "reminder_cancel") op = ReminderOp::Cancel;

            auto rec = svc->service->applyReminderOp(conv_id.value(), rid.value(), op, now_ms);
            if (!rec.ok()) return rec.error();
            if (out_json != nullptr) {
                return giveJson(out_json, reminderJson(rec.value()));
            }
            return okStatus();
        }

        if (act == "reminder_snooze") {
            if (!p.contains("reminder_id") || !p["reminder_id"].is_string()) {
                return invalidArg("reminder_snooze: missing reminder_id");
            }
            auto rid = parseHexFixed<16>(p["reminder_id"].get<std::string>(), "reminder_id");
            if (!rid.ok()) return rid.error();
            std::optional<ConversationId> conv_opt;
            if (p.contains("conversation_id") && !p["conversation_id"].is_null()) {
                if (!p["conversation_id"].is_string()) return invalidArg("reminder_snooze: conversation_id must be string");
                auto cid = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
                if (!cid.ok()) return cid.error();
                conv_opt = cid.value();
            }
            const uint64_t now_ms    = p.value("now_ms", uint64_t{0});
            const uint64_t snooze_ms = p.value("snooze_ms", kDefaultReminderSnoozeMs);
            if (const Status st = svc->service->snoozeReminder(rid.value(), now_ms, snooze_ms, conv_opt); !st.ok()) {
                return st;
            }
            if (out_json != nullptr) {
                const auto next = svc->service->nextActiveReminder(conv_opt);
                return giveJson(out_json, Json{
                    {"snoozed", true},
                    {"reminder_id", hexOf(rid.value())},
                    {"next_active_reminder", next.has_value() ? reminderJson(*next) : Json(nullptr)},
                });
            }
            return okStatus();
        }

        if (act == "reminder_tick") {
            const uint64_t now_ms = p.value("now_ms", uint64_t{0});
            const size_t ringing  = svc->service->tickReminders(now_ms);
            if (out_json != nullptr) {
                const auto next = svc->service->nextActiveReminder();
                return giveJson(out_json, Json{
                    {"ringing_count", ringing},
                    {"next_active_reminder", next.has_value() ? reminderJson(*next) : Json(nullptr)},
                });
            }
            return okStatus();
        }

        if (act == "invite_create") {
            const std::string name = p.value("name", std::string{});
            std::vector<uint8_t> sdl;
            if (p.contains("signed_device_list_hex") && !p["signed_device_list_hex"].is_null()) {
                if (!p["signed_device_list_hex"].is_string()) {
                    return invalidArg("invite_create: signed_device_list_hex must be string");
                }
                auto decoded = ithaca::ap::codec::fromHex(p["signed_device_list_hex"].get<std::string>());
                if (!decoded.ok()) return invalidArg("invite_create: invalid signed_device_list_hex");
                sdl = decoded.take();
            }
            auto created = svc->service->createInvite(name, sdl);
            if (!created.ok()) return created.error();
            if (out_json != nullptr) {
                Json out{
                    {"code", created.value().code},
                    {"handle_hex", hexOf(created.value().handle)},
                    {"box_a_hex", hexOf(created.value().box_a)},
                };
                return giveJson(out_json, out);
            }
            return okStatus();
        }

        if (act == "invite_verify" || act == "invite_fetch") {
            if (!p.contains("code") || !p["code"].is_string()) {
                return invalidArg(std::string(act) + ": missing code");
            }
            std::vector<uint8_t> box_a;
            if (p.contains("box_a_hex") && !p["box_a_hex"].is_null()) {
                if (!p["box_a_hex"].is_string()) return invalidArg("invite_verify: box_a_hex must be string");
                auto decoded = ithaca::ap::codec::fromHex(p["box_a_hex"].get<std::string>());
                if (!decoded.ok()) return invalidArg("invite_verify: invalid box_a_hex");
                box_a = decoded.take();
            }
            std::optional<UserFp> peer_fp;
            if (p.contains("peer_user_fp") && !p["peer_user_fp"].is_null()) {
                if (!p["peer_user_fp"].is_string()) return invalidArg("invite_verify: peer_user_fp must be string");
                auto parsed_fp = parseHexFixed<32>(p["peer_user_fp"].get<std::string>(), "peer_user_fp");
                if (!parsed_fp.ok()) return parsed_fp.error();
                peer_fp = parsed_fp.value();
            }
            auto verified = svc->service->parseInvite(p["code"].get<std::string>(), box_a, peer_fp);
            if (!verified.ok()) return verified.error();
            if (out_json != nullptr) {
                const auto& v = verified.value();
                Json out{
                    {"valid", true},
                    {"handle_hex", hexOf(v.handle)},
                };
                if (v.peer_user_fp.has_value()) {
                    out["peer_user_fp"] = hexOf(*v.peer_user_fp);
                }
                if (v.safety_code.has_value()) {
                    out["safety_code_hex"]       = hexOf(*v.safety_code);
                    out["safety_code_formatted"] = v.safety_code_formatted;
                }
                if (v.bundle.has_value()) {
                    out["name"]                   = v.bundle->name;
                    out["user_public_key_hex"]    = hexOf(v.bundle->user_public_key);
                    out["signed_device_list_hex"] = hexOf(v.bundle->signed_device_list);
                }
                Json devs = Json::array();
                for (const auto& d : v.peer_devices) {
                    devs.push_back(Json{
                        {"device_id", hexOf(d.device_id)},
                        {"signing_public_key_hex", hexOf(d.signing_public_key)},
                    });
                }
                out["peer_devices"] = std::move(devs);
                return giveJson(out_json, out);
            }
            return okStatus();
        }

        if (act == "invite_accept") {
            if (!p.contains("code") || !p["code"].is_string() ||
                !p.contains("box_a_hex") || !p["box_a_hex"].is_string()) {
                return invalidArg("invite_accept: missing code or box_a_hex");
            }
            auto box_a = ithaca::ap::codec::fromHex(p["box_a_hex"].get<std::string>());
            if (!box_a.ok()) return invalidArg("invite_accept: invalid box_a_hex");
            const std::string name = p.value("name", std::string{});
            std::vector<uint8_t> sdl;
            if (p.contains("signed_device_list_hex") && !p["signed_device_list_hex"].is_null()) {
                if (!p["signed_device_list_hex"].is_string()) {
                    return invalidArg("invite_accept: signed_device_list_hex must be string");
                }
                auto decoded = ithaca::ap::codec::fromHex(p["signed_device_list_hex"].get<std::string>());
                if (!decoded.ok()) return invalidArg("invite_accept: invalid signed_device_list_hex");
                sdl = decoded.take();
            }
            auto acc = svc->service->acceptInvite(p["code"].get<std::string>(), box_a.value(), name, sdl);
            if (!acc.ok()) return acc.error();
            if (out_json != nullptr) {
                Json out{
                    {"handle_hex", hexOf(acc.value().handle)},
                    {"box_b_hex", hexOf(acc.value().box_b)},
                    {"peer_user_fp", hexOf(acc.value().peer_user_fp)},
                    {"peer_name", acc.value().peer_name},
                    {"safety_code_hex", hexOf(acc.value().safety_code)},
                    {"safety_code_formatted", acc.value().safety_code_formatted},
                };
                return giveJson(out_json, out);
            }
            return okStatus();
        }

        if (act == "invite_done" || act == "invite_complete") {
            if (!p.contains("handle_hex") || !p["handle_hex"].is_string()) {
                return invalidArg(std::string(act) + ": missing handle_hex");
            }
            auto handle = parseHexFixed<8>(p["handle_hex"].get<std::string>(), "handle_hex");
            if (!handle.ok()) return handle.error();
            std::vector<uint8_t> box_b;
            if (p.contains("box_b_hex") && !p["box_b_hex"].is_null()) {
                if (!p["box_b_hex"].is_string()) return invalidArg("invite_done: box_b_hex must be string");
                auto decoded = ithaca::ap::codec::fromHex(p["box_b_hex"].get<std::string>());
                if (!decoded.ok()) return invalidArg("invite_done: invalid box_b_hex");
                box_b = decoded.take();
            }
            auto done = svc->service->completeInvite(handle.value(), box_b);
            if (!done.ok()) return done.error();
            if (out_json != nullptr) {
                Json out{
                    {"handle_hex", hexOf(done.value().handle)},
                    {"peer_user_fp", hexOf(done.value().contact.user_fp)},
                    {"peer_name", done.value().contact.display_name},
                    {"device_count", done.value().peer_devices.size()},
                    {"safety_code_hex", hexOf(done.value().safety_code)},
                    {"safety_code_formatted", done.value().safety_code_formatted},
                };
                return giveJson(out_json, out);
            }
            return okStatus();
        }

        if (act == "invite_cancel") {
            if (!p.contains("handle_hex") || !p["handle_hex"].is_string()) {
                return invalidArg("invite_cancel: missing handle_hex");
            }
            auto handle = parseHexFixed<8>(p["handle_hex"].get<std::string>(), "handle_hex");
            if (!handle.ok()) return handle.error();
            return svc->service->cancelInvite(handle.value());
        }

        if (act == "invite_reject") {
            if (!p.contains("handle_hex") || !p["handle_hex"].is_string()) {
                return invalidArg("invite_reject: missing handle_hex");
            }
            auto handle = parseHexFixed<8>(p["handle_hex"].get<std::string>(), "handle_hex");
            if (!handle.ok()) return handle.error();
            return svc->service->rejectInvite(handle.value());
        }

        if (act == "call_start") {
            if (!p.contains("conversation_id") || !p["conversation_id"].is_string()) {
                return invalidArg("call_start: missing conversation_id");
            }
            auto conv_id = parseHexFixed<16>(p["conversation_id"].get<std::string>(), "conversation_id");
            if (!conv_id.ok()) return conv_id.error();

            AudioProfile profile = AudioProfile::VoiceOpus;
            if (p.contains("audio_profile") && p["audio_profile"].is_string()) {
                auto parsed_prof = parseAudioProfile(p["audio_profile"].get<std::string>());
                if (!parsed_prof.has_value()) return invalidArg("call_start: invalid audio_profile");
                profile = *parsed_prof;
            }
            const bool    video_enabled          = p.value("video_enabled", false);
            const bool    relay_fallback_allowed = p.value("relay_fallback_allowed", true);
            const uint8_t music_channels         = static_cast<uint8_t>(p.value("music_channels", 1));
            std::optional<CallId> cid;
            if (p.contains("call_id") && !p["call_id"].is_null()) {
                if (!p["call_id"].is_string()) return invalidArg("call_start: call_id must be string");
                auto parsed_cid = parseHexFixed<16>(p["call_id"].get<std::string>(), "call_id");
                if (!parsed_cid.ok()) return parsed_cid.error();
                cid = parsed_cid.value();
            }
            auto sig = svc->service->startCall(conv_id.value(), profile, video_enabled,
                                               relay_fallback_allowed, music_channels, cid);
            if (!sig.ok()) return sig.error();
            if (out_json != nullptr) {
                return giveJson(out_json, callStateJson(svc->service->callState()));
            }
            return okStatus();
        }

        if (act == "call_accept") {
            if (!p.contains("call_id") || !p["call_id"].is_string()) {
                return invalidArg("call_accept: missing call_id");
            }
            auto cid = parseHexFixed<16>(p["call_id"].get<std::string>(), "call_id");
            if (!cid.ok()) return cid.error();
            AudioProfile profile = AudioProfile::VoiceOpus;
            if (p.contains("audio_profile") && p["audio_profile"].is_string()) {
                auto parsed_prof = parseAudioProfile(p["audio_profile"].get<std::string>());
                if (!parsed_prof.has_value()) return invalidArg("call_accept: invalid audio_profile");
                profile = *parsed_prof;
            }
            const bool    video_enabled  = p.value("video_enabled", false);
            const uint8_t music_channels = static_cast<uint8_t>(p.value("music_channels", 1));
            auto sig = svc->service->acceptCall(cid.value(), profile, video_enabled, music_channels);
            if (!sig.ok()) return sig.error();
            if (out_json != nullptr) {
                return giveJson(out_json, callStateJson(svc->service->callState()));
            }
            return okStatus();
        }

        if (act == "call_mode") {
            CallId cid{};
            if (p.contains("call_id") && !p["call_id"].is_null()) {
                if (!p["call_id"].is_string()) return invalidArg("call_mode: call_id must be string");
                auto parsed_cid = parseHexFixed<16>(p["call_id"].get<std::string>(), "call_id");
                if (!parsed_cid.ok()) return parsed_cid.error();
                cid = parsed_cid.value();
            } else {
                const auto st = svc->service->callState();
                if (!st.call_id.has_value()) return invalidArg("call_mode: no active call");
                cid = *st.call_id;
            }
            if (!p.contains("audio_profile") || !p["audio_profile"].is_string()) {
                return invalidArg("call_mode: missing audio_profile");
            }
            auto parsed_prof = parseAudioProfile(p["audio_profile"].get<std::string>());
            if (!parsed_prof.has_value()) return invalidArg("call_mode: invalid audio_profile");
            const bool    video_enabled  = p.value("video_enabled", false);
            const uint8_t music_channels = static_cast<uint8_t>(p.value("music_channels", 1));
            auto sig = svc->service->changeCallMode(cid, *parsed_prof, video_enabled, music_channels);
            if (!sig.ok()) return sig.error();
            if (out_json != nullptr) {
                return giveJson(out_json, callStateJson(svc->service->callState()));
            }
            return okStatus();
        }

        if (act == "call_hangup") {
            CallId cid{};
            if (p.contains("call_id") && !p["call_id"].is_null()) {
                if (!p["call_id"].is_string()) return invalidArg("call_hangup: call_id must be string");
                auto parsed_cid = parseHexFixed<16>(p["call_id"].get<std::string>(), "call_id");
                if (!parsed_cid.ok()) return parsed_cid.error();
                cid = parsed_cid.value();
            } else {
                const auto st = svc->service->callState();
                if (!st.call_id.has_value()) return invalidArg("call_hangup: no active call");
                cid = *st.call_id;
            }
            const std::string reason = p.value("reason", std::string{});
            auto sig = svc->service->hangupCall(cid, reason);
            if (!sig.ok()) return sig.error();
            if (out_json != nullptr) {
                return giveJson(out_json, callStateJson(svc->service->callState()));
            }
            return okStatus();
        }

        return invalidArg("unknown intent action");
    });
}

int apchat_v2_blob_import_fd(apchat_v2_service* svc, int fd, const char* conv_id_hex,
                             const char* mime_hint, const char* filename, const char* caption,
                             ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (fd < 0) return invalidArg("fd is negative");
        if (conv_id_hex == nullptr) return invalidArg("conv_id_hex is NULL");

        auto conv_id = parseHexFixed<16>(conv_id_hex, "conv_id_hex");
        if (!conv_id.ok()) return conv_id.error();

        const std::string_view mime_sv = mime_hint != nullptr ? std::string_view(mime_hint) : std::string_view{};
        const std::string_view file_sv = filename != nullptr ? std::string_view(filename) : std::string_view{};
        const std::string_view cap_sv  = caption != nullptr ? std::string_view(caption) : std::string_view{};

        auto res = svc->service->importAndSendAttachmentFd(conv_id.value(), fd, mime_sv, file_sv, cap_sv);
        if (!res.ok()) return res.error();

        if (out_json != nullptr) {
            Json out{
                {"message", storedMessageJson(res.value().message)},
                {"blob", blobMetaJson(res.value().blob)},
            };
            return giveJson(out_json, out);
        }
        return okStatus();
    });
}

int apchat_v2_blob_import_handle(apchat_v2_service* svc, void* win32_handle, const char* conv_id_hex,
                                 const char* mime_hint, const char* filename, const char* caption,
                                 ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (conv_id_hex == nullptr) return invalidArg("conv_id_hex is NULL");

        auto conv_id = parseHexFixed<16>(conv_id_hex, "conv_id_hex");
        if (!conv_id.ok()) return conv_id.error();

        const std::string_view mime_sv = mime_hint != nullptr ? std::string_view(mime_hint) : std::string_view{};
        const std::string_view file_sv = filename != nullptr ? std::string_view(filename) : std::string_view{};
        const std::string_view cap_sv  = caption != nullptr ? std::string_view(caption) : std::string_view{};

        auto res = svc->service->importAndSendAttachmentHandle(conv_id.value(), win32_handle,
                                                               mime_sv, file_sv, cap_sv);
        if (!res.ok()) return res.error();

        if (out_json != nullptr) {
            Json out{
                {"message", storedMessageJson(res.value().message)},
                {"blob", blobMetaJson(res.value().blob)},
            };
            return giveJson(out_json, out);
        }
        return okStatus();
    });
}

int apchat_v2_blob_reader_open(apchat_v2_service* svc, const char* blob_id_hex,
                               apchat_v2_blob_reader** out) {
    return guardedCall([&]() -> Status {
        if (out == nullptr) return invalidArg("out is NULL");
        *out = nullptr;
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (blob_id_hex == nullptr) return invalidArg("blob_id_hex is NULL");
        if (svc->service->isClosed()) {
            return makeError(ErrorCode::Io, "apchat_v2_blob_reader_open: service is closed");
        }

        auto bid = parseHexFixed<32>(blob_id_hex, "blob_id_hex");
        if (!bid.ok()) return bid.error();

        auto exists = svc->service->hasBlob(bid.value());
        if (!exists.ok()) return exists.error();
        if (!exists.value()) {
            return makeError(ErrorCode::NotFound, "apchat_v2_blob_reader_open: blob not found");
        }

        auto reader = std::make_unique<apchat_v2_blob_reader>();
        reader->service = svc->service;
        reader->blob_id = bid.value();
        *out = reader.release();
        return okStatus();
    });
}

int apchat_v2_blob_reader_read_at(apchat_v2_blob_reader* reader, uint64_t offset,
                                  uint8_t* dst, size_t len, size_t* out_read) {
    return guardedCall([&]() -> Status {
        if (out_read != nullptr) *out_read = 0;
        if (reader == nullptr || !reader->service) return invalidArg("reader is NULL");
        if (dst == nullptr && len > 0) return invalidArg("dst is NULL with non-zero len");
        if (out_read == nullptr) return invalidArg("out_read is NULL");
        if (len == 0) return okStatus();

        auto n = reader->service->readBlobAt(reader->blob_id, offset, std::span<uint8_t>(dst, len));
        if (!n.ok()) return n.error();
        *out_read = n.value();
        return okStatus();
    });
}

void apchat_v2_blob_reader_close(apchat_v2_blob_reader* reader) {
    try {
        delete reader;
    } catch (...) {
    }
}

}  // extern "C"
