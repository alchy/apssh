// @component apchat_c_v2
// @purpose   Implementace stabilniho C ABI v2 (apchat_c_v2.h) nad ChatServiceV2 a IthacaTransportAdapter: HW klice, JSON limity, per-handle chyby a nulovani tajemstvi.
// @depends   core, crypto, ap_c, ap_codec, apchat_service_v2, apchat_transport_v2
// @thread    any
#include <apchat/v2/apchat_c_v2.h>

#include <apchat/v2/ithaca_transport.h>
#include <apchat/v2/migration.h>
#include <apchat/v2/service.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/p256.h>
#include <ithaca/crypto/platform_device_keys.h>
#include <ithaca/crypto/platform_secret_store.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/software_device_keys.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace ::ithaca;
using namespace ::apchat::v2;
using Json = nlohmann::json;

namespace {

inline constexpr size_t kMaxCAbiJsonBytes  = 262144;  // 256 KiB
inline constexpr size_t kMaxCAbiJsonDepth  = 32;
inline constexpr size_t kMaxHistoryLimit   = 1000;

struct LastErrorState {
    int         rc              = AP_OK;
    std::string message;
    std::string code            = "ok";
    std::string error_domain    = "none";
    std::string subcode         = "ok";
    std::string category        = "internal";
    std::string relay_error;
    uint32_t    retry_after_sec = 0;
};

// Thread-local fallback pro chyby pred vytvorenim / po zaniku handle (napr. apchat_v2_open*)
// a zaroven pro bezparametrove apchat_v2_last_error* na aktualnim vlakne.
thread_local LastErrorState t_last_error_v2;

ErrorCode errorCodeFromCInt(int32_t rc) noexcept {
    switch (rc) {
        case AP_OK:                  return ErrorCode::Ok;
        case AP_INVALID_ARGUMENT:    return ErrorCode::InvalidArgument;
        case AP_NOT_FOUND:           return ErrorCode::NotFound;
        case AP_IO:                  return ErrorCode::Io;
        case AP_FORMAT:              return ErrorCode::Format;
        case AP_UNSUPPORTED:         return ErrorCode::Unsupported;
        case AP_BUSY:                return ErrorCode::Busy;
        case AP_CANCELLED:           return ErrorCode::Cancelled;
        case AP_TIMEOUT:             return ErrorCode::Timeout;
        case AP_DEVICE:              return ErrorCode::Device;
        case AP_VERIFICATION_FAILED: return ErrorCode::VerificationFailed;
        default:                     return ErrorCode::Device;
    }
}

// Adapter nad ap_device_keys_callbacks (HW uloziste klicu).
// KRITICKE PRAVIDLO: callbacks_.destroy(callbacks_.user_data) se vola VYHRADNE pokud byla sluzba
// uspesne otevrena (armDestroy()), NIKDY pri selhani apchat_v2_open_with_keys!
class CallbackDeviceKeys final : public crypto::DeviceKeys {
public:
    static Result<std::shared_ptr<CallbackDeviceKeys>> create(const ap_device_keys_callbacks& cb) {
        if (cb.signing_public_key == nullptr || cb.agreement_public_key == nullptr ||
            cb.sign == nullptr || cb.agree == nullptr) {
            return makeError(ErrorCode::InvalidArgument,
                             "hw_keys: signing_public_key, agreement_public_key, sign and agree are required");
        }

        crypto::P256PublicKey sig_pub{};
        const int32_t sig_rc = cb.signing_public_key(cb.user_data, sig_pub.data(), sig_pub.size());
        if (sig_rc != AP_OK) {
            return makeError(errorCodeFromCInt(sig_rc), "hw_keys: signing_public_key callback failed");
        }
        if (const auto parsed = crypto::p256ParsePublicKey(sig_pub); !parsed.ok()) {
            return makeError(ErrorCode::InvalidArgument, "hw_keys: invalid P-256 signing_public_key");
        }

        crypto::P256PublicKey ka_pub{};
        const int32_t ka_rc = cb.agreement_public_key(cb.user_data, ka_pub.data(), ka_pub.size());
        if (ka_rc != AP_OK) {
            return makeError(errorCodeFromCInt(ka_rc), "hw_keys: agreement_public_key callback failed");
        }
        if (const auto parsed = crypto::p256ParsePublicKey(ka_pub); !parsed.ok()) {
            return makeError(ErrorCode::InvalidArgument, "hw_keys: invalid P-256 agreement_public_key");
        }

        return std::shared_ptr<CallbackDeviceKeys>(new CallbackDeviceKeys(cb, sig_pub, ka_pub));
    }

    ~CallbackDeviceKeys() override {
        if (destroy_armed_ && callbacks_.destroy != nullptr) {
            callbacks_.destroy(callbacks_.user_data);
        }
    }

    CallbackDeviceKeys(const CallbackDeviceKeys&) = delete;
    CallbackDeviceKeys& operator=(const CallbackDeviceKeys&) = delete;

    void armDestroy() noexcept {
        destroy_armed_ = true;
    }

    std::string keyStoreName() const {
        if (callbacks_.key_store_name != nullptr) {
            const char* name = callbacks_.key_store_name(callbacks_.user_data);
            if (name != nullptr && name[0] != '\0') {
                return std::string(name);
            }
        }
        return "external";
    }

    Result<crypto::P256Signature> sign(crypto::ByteView message) override {
        crypto::P256Signature raw_sig{};
        const uint8_t empty_byte = 0;
        const uint8_t* msg_ptr = message.empty() ? &empty_byte : message.data();
        const int32_t rc = callbacks_.sign(callbacks_.user_data, msg_ptr, message.size(),
                                           raw_sig.data(), raw_sig.size());
        if (rc != AP_OK) {
            crypto::secureZero(raw_sig.data(), raw_sig.size());
            return makeError(errorCodeFromCInt(rc), "hw_keys: sign callback failed");
        }
        auto normalized = crypto::p256NormalizeLowS(raw_sig);
        crypto::secureZero(raw_sig.data(), raw_sig.size());
        return normalized;
    }

    crypto::P256PublicKey signingPublicKey() const override {
        return signing_pub_;
    }

    Result<crypto::SecretBytes> agree(crypto::ByteView peer_public_key) override {
        if (const auto parsed = crypto::p256ParsePublicKey(peer_public_key); !parsed.ok()) {
            return makeError(ErrorCode::InvalidArgument, "hw_keys: invalid peer P-256 public key");
        }
        crypto::SecretBytes secret(crypto::kP256SharedSecretSize);
        const int32_t rc = callbacks_.agree(callbacks_.user_data, peer_public_key.data(),
                                            peer_public_key.size(), secret.data(), secret.size());
        if (rc != AP_OK) {
            crypto::secureZero(secret.data(), secret.size());
            return makeError(errorCodeFromCInt(rc), "hw_keys: agree callback failed");
        }
        return secret;
    }

    crypto::P256PublicKey keyAgreementPublicKey() const override {
        return agreement_pub_;
    }

    Status deleteStoredKeys() override {
        if (callbacks_.delete_keys == nullptr) {
            return makeError(ErrorCode::Unsupported, "hw_keys: delete_keys callback is not supported");
        }
        if (deleted_.exchange(true, std::memory_order_acq_rel)) {
            return okStatus();
        }
        const int32_t rc = callbacks_.delete_keys(callbacks_.user_data);
        if (rc != AP_OK) {
            return makeError(errorCodeFromCInt(rc), "hw_keys: delete_keys callback failed");
        }
        return okStatus();
    }

private:
    CallbackDeviceKeys(const ap_device_keys_callbacks& cb,
                       const crypto::P256PublicKey& sig_pub,
                       const crypto::P256PublicKey& ka_pub) noexcept
        : callbacks_(cb), signing_pub_(sig_pub), agreement_pub_(ka_pub) {}

    ap_device_keys_callbacks callbacks_{};
    crypto::P256PublicKey    signing_pub_{};
    crypto::P256PublicKey    agreement_pub_{};
    bool                     destroy_armed_ = false;
    std::atomic<bool>        deleted_{false};
};

}  // namespace

struct apchat_v2_service {
    std::shared_ptr<crypto::DeviceKeys>     device_keys_keepalive;
    std::shared_ptr<ChatServiceV2>          service;
    std::unique_ptr<IthacaTransportAdapter> transport;
    std::string                             primary_relay;
    std::string                             secondary_relay;
    mutable std::mutex                      error_mutex;
    LastErrorState                          last_error;
};

struct apchat_v2_blob_reader {
    std::shared_ptr<ChatServiceV2> service;
    apchat_v2_service*             owner = nullptr;
    BlobId                         blob_id{};
};

namespace {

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

// Sanitizace chybovych zprav: zadne cesty k souborum (/..., C:\...) ani surove sqlite3 detaily.
std::string sanitizeErrorMessage(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    while (i < raw.size()) {
        const bool unix_path = (raw[i] == '/' && (i == 0 || raw[i - 1] == ' ' || raw[i - 1] == ':' || raw[i - 1] == '(') &&
                                i + 1 < raw.size() && raw[i + 1] != ' ');
        const bool win_path  = (i + 2 < raw.size() &&
                                ((raw[i] >= 'A' && raw[i] <= 'Z') || (raw[i] >= 'a' && raw[i] <= 'z')) &&
                                raw[i + 1] == ':' && (raw[i + 2] == '\\' || raw[i + 2] == '/'));
        if (unix_path || win_path) {
            out += "<redacted-path>";
            while (i < raw.size() && raw[i] != ' ' && raw[i] != ')' && raw[i] != '"' && raw[i] != '\'') {
                ++i;
            }
            continue;
        }
        const auto c = static_cast<unsigned char>(raw[i]);
        if (c >= 0x20 && c != 0x7F) {
            out.push_back(raw[i]);
        }
        ++i;
    }
    if (out.size() > 256) {
        out.resize(256);
    }
    return out;
}

std::string classifyErrorCategory(ErrorCode code, std::string_view msg) {
    if (containsIcase(msg, "totp") && containsIcase(msg, "lock")) return "totp_lockout";
    if (containsIcase(msg, "mitm") || containsIcase(msg, "service_key") ||
        containsIcase(msg, "pin") || containsIcase(msg, "signature") ||
        containsIcase(msg, "signeddevicelist") || containsIcase(msg, "tamper")) {
        return "mitm";
    }
    if (containsIcase(msg, "keystore") || containsIcase(msg, "device_keys") ||
        containsIcase(msg, "hw_keys") || containsIcase(msg, "master_key")) {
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

std::pair<std::string, std::string> classifyErrorDomainAndSubcode(ErrorCode code, std::string_view msg) {
    if (containsIcase(msg, "deferred_v1_1") || containsIcase(msg, "deferred to v1.1")) {
        return {"call", "deferred_v1_1"};
    }
    if (containsIcase(msg, "pin_mismatch") || containsIcase(msg, "mitm") ||
        containsIcase(msg, "service_key") || containsIcase(msg, "service public key")) {
        return {"gateway", "pin_mismatch_mitm"};
    }
    if (containsIcase(msg, "dns txt") || containsIcase(msg, "_ap.") ||
        containsIcase(msg, "dns_pin_missing")) {
        return {"gateway", "dns_pin_missing"};
    }
    if (containsIcase(msg, "throttl") || containsIcase(msg, "rate limit")) {
        return {"gateway", "throttled"};
    }
    if (containsIcase(msg, "totp") && containsIcase(msg, "lock")) {
        return {"crypto", "totp_lockout"};
    }
    if (containsIcase(msg, "invite") || containsIcase(msg, "crockford") ||
        containsIcase(msg, "box_a") || containsIcase(msg, "box_b") ||
        containsIcase(msg, "safety code") || containsIcase(msg, "pairing bundle")) {
        return {"invite", code == ErrorCode::VerificationFailed ? "verification_failed" : "invalid_invite"};
    }
    if (containsIcase(msg, "mediaguard") || containsIcase(msg, "iso-bmff") ||
        containsIcase(msg, "exif") || containsIcase(msg, "xmp") ||
        containsIcase(msg, "gps") || containsIcase(msg, "svg") ||
        containsIcase(msg, "mime") || containsIcase(msg, "mp4") ||
        containsIcase(msg, "jpeg") || containsIcase(msg, "png") ||
        containsIcase(msg, "webp") || containsIcase(msg, "heic")) {
        const bool meta = containsIcase(msg, "exif") || containsIcase(msg, "xmp") || containsIcase(msg, "gps");
        return {"media", meta ? "forbidden_metadata" : "invalid_media"};
    }
    if (containsIcase(msg, "sqlite") || containsIcase(msg, "chatstorev2") ||
        containsIcase(msg, "blobstorev2") || containsIcase(msg, "aeadvfs") ||
        containsIcase(msg, "migration") || containsIcase(msg, ".apbackup") ||
        containsIcase(msg, "quota")) {
        if (containsIcase(msg, "quota")) return {"store", "quota_exceeded"};
        if (code == ErrorCode::VerificationFailed) return {"store", "integrity_failed"};
        return {"store", "io_error"};
    }
    if (containsIcase(msg, "relay") || containsIcase(msg, "gateway") ||
        containsIcase(msg, "connect") || code == ErrorCode::Timeout) {
        return {"gateway", code == ErrorCode::Timeout ? "timeout" : "connection_failed"};
    }
    if (containsIcase(msg, "keychain") || containsIcase(msg, "keystore") ||
        containsIcase(msg, "device_keys") || containsIcase(msg, "hw_keys") ||
        containsIcase(msg, "master_key") || containsIcase(msg, "secretstore") ||
        containsIcase(msg, "signature") || containsIcase(msg, "aead") ||
        code == ErrorCode::VerificationFailed || code == ErrorCode::Device) {
        return {"crypto", code == ErrorCode::Device ? "keystore_failed" : "verification_failed"};
    }
    return {"policy", errorCodeSlug(code)};
}

LastErrorState buildErrorState(ErrorCode code, std::string_view msg, std::string_view relay_err = {},
                               uint32_t retry_after = 0,
                               std::string_view explicit_domain = {},
                               std::string_view explicit_subcode = {}) {
    LastErrorState st;
    st.rc              = static_cast<int>(code);
    st.message         = sanitizeErrorMessage(msg);
    st.code            = errorCodeSlug(code);
    auto [dom, sub]    = classifyErrorDomainAndSubcode(code, st.message);
    st.error_domain    = explicit_domain.empty() ? std::move(dom) : std::string(explicit_domain);
    st.subcode         = explicit_subcode.empty() ? std::move(sub) : std::string(explicit_subcode);
    st.category        = classifyErrorCategory(code, st.message);
    st.relay_error     = sanitizeErrorMessage(relay_err);
    st.retry_after_sec = retry_after;
    return st;
}

void recordErrorOnHandle(apchat_v2_service* svc, const LastErrorState& st) noexcept {
    try {
        if (svc != nullptr) {
            std::lock_guard<std::mutex> lk(svc->error_mutex);
            svc->last_error = st;
        }
        t_last_error_v2 = st;
    } catch (...) {
    }
}

Error invalidArg(const std::string& msg) {
    return makeError(ErrorCode::InvalidArgument, msg);
}

int finishCall(apchat_v2_service* svc, const Status& st) noexcept {
    try {
        if (st.ok()) {
            recordErrorOnHandle(svc, LastErrorState{});
            return AP_OK;
        }
        recordErrorOnHandle(svc, buildErrorState(st.code, st.message));
        return static_cast<int>(st.code);
    } catch (...) {
        return AP_INTERNAL;
    }
}

template <typename Fn>
int guardedCall(apchat_v2_service* svc, Fn&& fn) noexcept {
    try {
        return finishCall(svc, fn());
    } catch (const nlohmann::json::exception&) {
        recordErrorOnHandle(svc, buildErrorState(ErrorCode::InvalidArgument, "invalid JSON payload"));
        return AP_INVALID_ARGUMENT;
    } catch (const std::bad_alloc&) {
        recordErrorOnHandle(svc, buildErrorState(ErrorCode::Internal, "out of memory"));
        return AP_INTERNAL;
    } catch (...) {
        recordErrorOnHandle(svc, buildErrorState(ErrorCode::Internal, "internal error"));
        return AP_INTERNAL;
    }
}

void resetBuffer(ap_buffer* out) noexcept {
    if (out != nullptr) {
        out->data = nullptr;
        out->size = 0;
    }
}

int failCallDeferred(apchat_v2_service* svc, ap_buffer* out_json) noexcept {
    resetBuffer(out_json);
    recordErrorOnHandle(svc, buildErrorState(
        ErrorCode::Unsupported,
        "VoIP calls are deferred to v1.1",
        {},
        0,
        "call",
        "deferred_v1_1"));
    return APCHAT_V2_ERR_UNSUPPORTED;
}

Status giveBytes(ap_buffer* out, ByteView bytes) {
    if (out == nullptr) return invalidArg("out_buffer is NULL");
    resetBuffer(out);
    if (bytes.empty()) {
        return okStatus();
    }
    uint8_t* mem = static_cast<uint8_t*>(std::malloc(bytes.size()));
    if (mem == nullptr) {
        return makeError(ErrorCode::Internal, "out of memory");
    }
    std::memcpy(mem, bytes.data(), bytes.size());
    out->data = mem;
    out->size = bytes.size();
    return okStatus();
}

Status giveText(ap_buffer* out, std::string_view text) {
    return giveBytes(out, ByteView(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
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

// Pre-kontrola maximalni hloubky vnoreni JSON (<= 32) jeste pred volanim Json::parse!
bool checkJsonDepthLimit(std::string_view raw, size_t max_depth) noexcept {
    size_t depth     = 0;
    bool   in_string = false;
    bool   escape    = false;
    for (const char ch : raw) {
        if (in_string) {
            if (escape) {
                escape = false;
            } else if (ch == '\\') {
                escape = true;
            } else if (ch == '"') {
                in_string = false;
            }
            continue;
        }
        if (ch == '"') {
            in_string = true;
        } else if (ch == '{' || ch == '[') {
            ++depth;
            if (depth > max_depth) return false;
        } else if (ch == '}' || ch == ']') {
            if (depth == 0) return false;
            --depth;
        }
    }
    return true;
}

Result<Json> parseJsonObjectParam(const char* ptr, size_t size, bool allow_empty, const char* what) {
    if (ptr == nullptr && size > 0) {
        return invalidArg(std::string(what) + " is NULL with non-zero size");
    }
    if (size > kMaxCAbiJsonBytes) {
        return invalidArg(std::string(what) + " exceeds 256 KiB size limit");
    }
    if (ptr == nullptr || size == 0) {
        if (allow_empty) return Json::object();
        return invalidArg(std::string(what) + " is empty");
    }
    if (!checkJsonDepthLimit(std::string_view(ptr, size), kMaxCAbiJsonDepth)) {
        return invalidArg(std::string(what) + " exceeds maximum JSON nesting depth 32");
    }
    Json parsed = Json::parse(ptr, ptr + size, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
        return invalidArg(std::string(what) + " is not a valid JSON object");
    }
    return parsed;
}

// RAII guard pro bezpecne vynulovani citlivych poli v JSON parametrech (code, totp_code, passphrase, *_key_hex).
struct SensitiveJsonWiper {
    Json* obj = nullptr;
    ~SensitiveJsonWiper() noexcept {
        if (obj == nullptr || !obj->is_object()) return;
        for (const char* key : {"code", "totp_code", "passphrase", "master_key_hex", "device_keys_hex"}) {
            auto it = obj->find(key);
            if (it != obj->end() && it->is_string()) {
                std::string& s = it->get_ref<std::string&>();
                if (!s.empty()) {
                    crypto::secureZero(s.data(), s.size());
                }
            }
        }
    }
};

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
    if (s.expected_peer_fp.has_value()) {
        out["expected_peer_fp"] = hexOf(*s.expected_peer_fp);
    } else {
        out["expected_peer_fp"] = nullptr;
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

const char* registrationStateSlug(ithaca::ap::profile::RegistrationState st) noexcept {
    switch (st) {
        case ithaca::ap::profile::RegistrationState::Unregistered: return "unregistered";
        case ithaca::ap::profile::RegistrationState::Registered:   return "registered";
        case ithaca::ap::profile::RegistrationState::Lost:         return "lost";
    }
    return "unregistered";
}

Json gatewaySnapshotJson(const apchat_v2_service& svc) {
    if (svc.transport && svc.transport->hasDevice()) {
        const auto st  = svc.transport->device().status();
        const auto sec = svc.transport->device().secondaryRelay();
        Json pending_reqs = Json::array();
        for (const auto& pr : svc.transport->device().pendingRequests()) {
            pending_reqs.push_back(Json{
                {"pairing_id", hexOf(pr.pairing_id)},
                {"device_name", pr.device_name},
                {"device_class", ithaca::ap::identity::deviceClassName(pr.device_class)},
                {"new_device_id", hexOf(pr.new_device_id)},
                {"client_address", pr.client_address},
                {"expires_at", pr.expires_at},
                {"pairing_code_hex", hexOf(pr.pairing_code)},
            });
        }
        const auto manual_pin = svc.transport->device().primaryServiceKeyPin();
        const std::string psk_hex = manual_pin.has_value()
                                        ? hexOf(*manual_pin)
                                        : (st.service_pin.has_value()
                                               ? hexOf(st.service_pin->service_key)
                                               : (svc.service->primaryServiceKey().has_value()
                                                      ? hexOf(*svc.service->primaryServiceKey())
                                                      : std::string{}));
        return Json{
            {"has_transport", true},
            {"gateway_state", ithaca::ap::device::gatewayStateName(st.gateway_state)},
            {"primary_pin_mismatch", st.primary_pin_mismatch},
            {"pin_source", st.pin_source},
            {"primary_service_key_hex", psk_hex},
            {"connected", st.connected},
            {"started", st.started},
            {"registered", st.registration == ithaca::ap::profile::RegistrationState::Registered},
            {"registration_state", registrationStateSlug(st.registration)},
            {"pending_operation", ithaca::ap::device::pendingOperationName(st.pending)},
            {"self_device_id", hexOf(st.device_id)},
            {"user_id", !st.user_id.empty() ? st.user_id : svc.service->selfUserId()},
            {"relay", !st.settings.relay.empty() ? st.settings.relay : svc.service->primaryRelay()},
            {"secondary_relay", sec.has_value() ? sec->host : svc.secondary_relay},
            {"active_relay", st.active_relay == ithaca::ap::transport::RelayRole::Secondary ? "secondary" : "primary"},
            {"invisible", st.invisible},
            {"safety_code_hex", st.safety_code.has_value() ? hexOf(*st.safety_code) : std::string{}},
            {"pairing_code_hex", st.pairing_code.has_value() ? hexOf(*st.pairing_code) : std::string{}},
            {"active_peer_sessions", svc.transport->activePeerSessionCount()},
            {"pending_requests", std::move(pending_reqs)},
        };
    }

    bool invisible = (svc.service->myPresence().state == PresenceStateV2::Unavailable);
    if (auto app_st = svc.service->loadAppSettings(); app_st.ok()) {
        invisible = app_st.value().is_invisible;
    } else {
        invisible = true;
    }
    return Json{
        {"has_transport", false},
        {"gateway_state", "unconfigured"},
        {"primary_pin_mismatch", false},
        {"pin_source", svc.service->primaryServiceKey().has_value() ? "manual" : "unset"},
        {"primary_service_key_hex", svc.service->primaryServiceKey().has_value()
                                        ? hexOf(*svc.service->primaryServiceKey())
                                        : std::string{}},
        {"connected", false},
        {"started", false},
        {"registered", !svc.service->selfUserId().empty()},
        {"registration_state", !svc.service->selfUserId().empty() ? "registered" : "unregistered"},
        {"pending_operation", "none"},
        {"self_device_id", hexOf(svc.service->deviceId())},
        {"user_id", svc.service->selfUserId()},
        {"relay", !svc.primary_relay.empty() ? svc.primary_relay : svc.service->primaryRelay()},
        {"secondary_relay", svc.secondary_relay},
        {"active_relay", "primary"},
        {"invisible", invisible},
        {"safety_code_hex", ""},
        {"pairing_code_hex", ""},
        {"active_peer_sessions", 0},
        {"pending_requests", Json::array()},
    };
}

Json devicesSnapshotJson(const apchat_v2_service& svc) {
    Json arr = Json::array();
    if (svc.transport && svc.transport->hasDevice()) {
        for (const auto& d : svc.transport->device().devices()) {
            arr.push_back(Json{
                {"device_id", hexOf(d.device_id)},
                {"name", d.name},
                {"device_class", ithaca::ap::identity::deviceClassName(d.device_class)},
                {"added_at", d.added_at},
                {"this_device", d.this_device},
                {"status_known", d.status_known},
                {"online", d.online},
            });
        }
        return arr;
    }
    arr.push_back(Json{
        {"device_id", hexOf(svc.service->deviceId())},
        {"name", "apchat-device"},
        {"device_class", "computer"},
        {"added_at", 0},
        {"this_device", true},
        {"status_known", false},
        {"online", false},
    });
    return arr;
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
                if (!e.uri.empty()) out["uri"] = e.uri;
                if (!e.error.empty()) out["error"] = e.error;
                if (!e.box_a.empty()) out["box_a_hex"] = hexOf(e.box_a);
                if (!e.box_b.empty()) out["box_b_hex"] = hexOf(e.box_b);
                if (e.peer_user_fp.has_value()) {
                    out["peer_user_fp"] = hexOf(*e.peer_user_fp);
                }
                return out;
            },
            [](const GatewayChangedEvent& e) {
                return Json{
                    {"connected", e.connected},
                    {"gateway_state", e.gateway_state},
                    {"primary_pin_mismatch", e.primary_pin_mismatch},
                    {"pin_source", e.pin_source},
                    {"active_relay", e.active_relay},
                    {"user_id", e.user_id},
                    {"error", sanitizeErrorMessage(e.error)},
                    {"retry_after_sec", e.retry_after_sec},
                };
            },
            [](const RegistrationUpdatedEvent& e) {
                return Json{
                    {"state", e.state},
                    {"user_id", e.user_id},
                    {"totp_secret", e.totp_secret},
                    {"totp_uri", e.totp_uri},
                    {"error", sanitizeErrorMessage(e.error)},
                };
            },
            [](const PairRequestEvent& e) {
                return Json{
                    {"kind", e.kind},
                    {"pairing_code", e.pairing_code},
                    {"new_device_id", hexOf(e.new_device_id)},
                    {"device_name", e.device_name},
                };
            },
            [](const DeliveryUpdatedEvent& e) {
                return Json{
                    {"conversation_id", hexOf(e.conv_id)},
                    {"peer_device_id", hexOf(e.peer_device_id)},
                    {"origin_device_id", hexOf(e.origin_device_id)},
                    {"stream", hexOf(e.stream)},
                    {"have_seq", e.have_seq},
                    {"read_seq", e.read_seq},
                    {"read_at_ms", e.read_at_ms},
                };
            },
            [](const BlobReadyEvent& e) {
                return Json{
                    {"conversation_id", hexOf(e.conv_id)},
                    {"blob_id", hexOf(e.blob_id)},
                    {"size_bytes", e.size_bytes},
                    {"mime", e.mime},
                    {"filename", e.filename},
                };
            },
            [](const ReminderUpdatedEvent& e) {
                return Json{
                    {"conversation_id", hexOf(e.conv_id)},
                    {"reminder", reminderJson(e.reminder)},
                };
            },
            [](const SecurityAlertEvent& e) {
                Json out{
                    {"subcode", e.subcode},
                    {"message", sanitizeErrorMessage(e.message)},
                };
                if (e.peer_device_id.has_value()) {
                    out["peer_device_id"] = hexOf(*e.peer_device_id);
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
            {"rc", t_last_error_v2.rc},
            {"error_domain", t_last_error_v2.error_domain},
            {"subcode", t_last_error_v2.subcode},
            {"message", t_last_error_v2.message},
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

int apchat_v2_p256_der_to_raw64(const uint8_t* der_sig, size_t der_size, ap_buffer* out_raw64) {
    return guardedCall(nullptr, [&]() -> Status {
        resetBuffer(out_raw64);
        if (out_raw64 == nullptr) return invalidArg("out_raw64 is NULL");
        if (der_sig == nullptr || der_size == 0) {
            return invalidArg("der_sig is NULL or empty");
        }
        auto raw64 = crypto::p256DerToRaw64LowS(ByteView(der_sig, der_size));
        if (!raw64.ok()) return raw64.error();
        const Status st = giveBytes(out_raw64, raw64.value());
        crypto::secureZero(raw64.value().data(), raw64.value().size());
        return st;
    });
}

int apchat_v2_open_with_keys(const char* config_json, size_t config_size,
                             const ap_device_keys_callbacks* hw_keys,
                             apchat_v2_service** out) {
    return guardedCall(nullptr, [&]() -> Status {
        if (out == nullptr) return invalidArg("out is NULL");
        *out = nullptr;
        auto cfg_json = parseJsonObjectParam(config_json, config_size, false, "config_json");
        if (!cfg_json.ok()) return cfg_json.error();
        Json& j = cfg_json.value();
        SensitiveJsonWiper secret_wiper{&j};

        if (!j.contains("store_dir") || !j["store_dir"].is_string() ||
            j["store_dir"].get<std::string>().empty()) {
            return invalidArg("config_json: missing non-empty string store_dir");
        }

        ChatServiceV2Config cfg;
        cfg.store_dir = j["store_dir"].get<std::string>();
        const std::string store_dir_saved = cfg.store_dir;

        const bool allow_software_keys_for_tests = j.value("allow_software_keys_for_tests", false);
        const bool require_service_key_pin       = j.value("require_service_key_pin", true);
        const bool allow_unverified_tofu         = j.value("allow_unverified_tofu", false);

        // C-07: Pokud master_key_hex neni predan, nacteme nebo vytvorime 32B AEAD master_key
        // v OS ulozisti tajemstvi (macOS Keychain / Windows DPAPI / Linux libsecret) — 0 B plaintextu na disku!
        bool used_platform_secret_store = false;
        std::string secret_store_account;
        if (j.contains("master_key_hex") && !j["master_key_hex"].is_null()) {
            if (!j["master_key_hex"].is_string()) {
                return invalidArg("config_json: master_key_hex must be string or null");
            }
            std::string mk_hex = j["master_key_hex"].get<std::string>();
            if (!mk_hex.empty()) {
                auto mk_arr = parseHexFixed<32>(mk_hex, "master_key_hex");
                crypto::secureZero(mk_hex.data(), mk_hex.size());
                if (!mk_arr.ok()) return mk_arr.error();
                cfg.master_key = crypto::SecretBytes(mk_arr.value());
                crypto::secureZero(mk_arr.value().data(), mk_arr.value().size());
            }
        }
        if (cfg.master_key.empty()) {
            auto store_id_res = crypto::PlatformDeviceKeys::profileIdFromDirectory(store_dir_saved);
            if (!store_id_res.ok()) return store_id_res.error();
            secret_store_account = "store-master-key:" + store_id_res.value();
            auto secret_res = crypto::PlatformSecretStore::loadOrCreateSecret(
                kApchatKeychainServiceName, secret_store_account, store_dir_saved, 32);
            if (!secret_res.ok()) return secret_res.error();
            cfg.master_key             = secret_res.take();
            used_platform_secret_store = true;
        }

        std::string profile_dir_cfg;
        if (j.contains("profile_dir") && j["profile_dir"].is_string()) {
            profile_dir_cfg = j["profile_dir"].get<std::string>();
        }

        std::shared_ptr<CallbackDeviceKeys> cb_keys;
        if (hw_keys != nullptr) {
            auto created_cb = CallbackDeviceKeys::create(*hw_keys);
            if (!created_cb.ok()) return created_cb.error();
            cb_keys                = std::move(created_cb.value());
            cfg.shared_device_keys = cb_keys;
        } else if (j.contains("device_keys_hex") && !j["device_keys_hex"].is_null()) {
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
            cfg.shared_device_keys = std::shared_ptr<crypto::DeviceKeys>(keys.take());
        } else if (!profile_dir_cfg.empty()) {
            // C-07: V produkci VZDY PlatformDeviceKeys::open(..., allow_software_fallback = false)!
            auto keys = openProfileDeviceKeys(profile_dir_cfg, allow_software_keys_for_tests);
            if (!keys.ok()) return keys.error();
            cfg.shared_device_keys = std::move(keys.value());
        } else {
            auto keys = crypto::SoftwareDeviceKeys::generate();
            if (!keys.ok()) return keys.error();
            cfg.shared_device_keys = std::shared_ptr<crypto::DeviceKeys>(keys.take());
        }

        if (j.contains("self_user_id") && j["self_user_id"].is_string()) {
            cfg.self_user_id = j["self_user_id"].get<std::string>();
        }
        if (j.contains("self_user_fp_hex") && !j["self_user_fp_hex"].is_null()) {
            if (!j["self_user_fp_hex"].is_string()) {
                return invalidArg("config_json: self_user_fp_hex must be string");
            }
            auto fp = parseHexFixed<32>(j["self_user_fp_hex"].get<std::string>(), "self_user_fp_hex");
            if (!fp.ok()) return fp.error();
            cfg.self_user_fp = fp.value();
        }

        if (j.contains("primary_relay") && j["primary_relay"].is_string()) {
            cfg.primary_relay = j["primary_relay"].get<std::string>();
        } else if (j.contains("relay") && j["relay"].is_string()) {
            cfg.primary_relay = j["relay"].get<std::string>();
        }

        // H-01 + Pokrocile: Prazdny primary_service_key_hex = automaticky DNS TXT _ap.<FQDN> pin;
        // 64-hex = rucne pripnuty X25519 service public key.
        if (j.contains("primary_service_key_hex") && !j["primary_service_key_hex"].is_null()) {
            if (!j["primary_service_key_hex"].is_string()) {
                return invalidArg("config_json: primary_service_key_hex must be string");
            }
            const std::string psk_hex = j["primary_service_key_hex"].get<std::string>();
            if (!psk_hex.empty()) {
                auto pin = parseHexFixed<32>(psk_hex, "primary_service_key_hex");
                if (!pin.ok()) return pin.error();
                cfg.primary_service_key = pin.value();
            }
        }

        std::string secondary_relay_host;
        if (j.contains("secondary_relay") && j["secondary_relay"].is_object()) {
            const Json& sr = j["secondary_relay"];
            RelayEndpointConfig ep;
            ep.host = sr.value("host", std::string{});
            secondary_relay_host = ep.host;
            if (sr.contains("service_key_hex") && sr["service_key_hex"].is_string() &&
                !sr["service_key_hex"].get<std::string>().empty()) {
                auto sk = parseHexFixed<32>(sr["service_key_hex"].get<std::string>(), "secondary_relay.service_key_hex");
                if (!sk.ok()) return sk.error();
                ep.service_key = sk.value();
            }
            if (!ep.host.empty()) {
                cfg.secondary_relay = std::move(ep);
            }
        } else if (j.contains("secondary_relay") && j["secondary_relay"].is_string()) {
            secondary_relay_host = j["secondary_relay"].get<std::string>();
            if (!secondary_relay_host.empty()) {
                RelayEndpointConfig ep;
                ep.host = secondary_relay_host;
                if (j.contains("secondary_service_key_hex") && j["secondary_service_key_hex"].is_string() &&
                    !j["secondary_service_key_hex"].get<std::string>().empty()) {
                    auto sk = parseHexFixed<32>(j["secondary_service_key_hex"].get<std::string>(),
                                                "secondary_service_key_hex");
                    if (!sk.ok()) return sk.error();
                    ep.service_key = sk.value();
                }
                cfg.secondary_relay = std::move(ep);
            }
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

        const std::string primary_relay_saved = cfg.primary_relay;
        const auto primary_pin_saved          = cfg.primary_service_key;
        const auto secondary_cfg_saved        = cfg.secondary_relay;
        auto keys_keepalive                   = cfg.shared_device_keys;
        auto svc                              = ChatServiceV2::open(std::move(cfg));
        if (!svc.ok()) return svc.error();

        auto handle                   = std::make_unique<apchat_v2_service>();
        handle->device_keys_keepalive = std::move(keys_keepalive);
        handle->service               = std::shared_ptr<ChatServiceV2>(svc.take());
        handle->primary_relay         = !primary_relay_saved.empty()
                                            ? primary_relay_saved
                                            : handle->service->primaryRelay();
        handle->secondary_relay       = !secondary_relay_host.empty()
                                            ? secondary_relay_host
                                            : (handle->service->secondaryRelay().has_value()
                                                   ? handle->service->secondaryRelay()->host
                                                   : std::string{});

        // H-04: Krok 4 wipeDevice() smaze master_key z PlatformSecretStore az PO skartaci DB, blobu a profilu!
        if (used_platform_secret_store) {
            handle->service->setSecretStoreDeleteCallback(
                [store_dir_saved, secret_store_account]() -> Status {
                    return crypto::PlatformSecretStore::deleteSecret(
                        kApchatKeychainServiceName, secret_store_account, store_dir_saved);
                });
        }

        if (!profile_dir_cfg.empty()) {
            IthacaTransportConfig tcfg;
            tcfg.profile_dir                   = profile_dir_cfg;
            tcfg.default_realm                 = j.value("default_realm", std::string(kApchatDefaultRealm));
            tcfg.create_profile                = j.value("create_profile", true);
            tcfg.log_to_profile                = j.value("log_to_profile", false);
            tcfg.allow_software_keys_for_tests = allow_software_keys_for_tests;
            tcfg.require_service_key_pin       = require_service_key_pin;
            tcfg.allow_unverified_tofu         = allow_unverified_tofu;
            tcfg.primary_relay                 = handle->primary_relay;
            tcfg.primary_service_key           = primary_pin_saved.has_value()
                                                     ? primary_pin_saved
                                                     : handle->service->primaryServiceKey();
            if (secondary_cfg_saved.has_value()) {
                ithaca::ap::transport::RelayEndpoint ep;
                ep.host              = secondary_cfg_saved->host;
                ep.service_key       = secondary_cfg_saved->service_key;
                tcfg.secondary_relay = std::move(ep);
            } else if (auto rehydrated_sec = handle->service->secondaryRelay(); rehydrated_sec.has_value()) {
                ithaca::ap::transport::RelayEndpoint ep;
                ep.host              = rehydrated_sec->host;
                ep.service_key       = rehydrated_sec->service_key;
                tcfg.secondary_relay = std::move(ep);
            }

            auto transport_res = IthacaTransportAdapter::open(*handle->service, std::move(tcfg));
            if (!transport_res.ok()) {
                // cb_keys NENI armed -> hw_keys->destroy se pri selhani open_with_keys NEZAVOLA!
                (void)handle->service->close();
                return transport_res.error();
            }
            handle->transport = transport_res.take();
            if (!handle->primary_relay.empty() && handle->transport->hasDevice()) {
                (void)handle->transport->device().setSetting("relay", handle->primary_relay);
            }
            if (primary_pin_saved.has_value() && handle->transport->hasDevice()) {
                const Status pin_st = handle->transport->device().setPrimaryServiceKeyPin(*primary_pin_saved);
                if (!pin_st.ok()) {
                    handle->transport.reset();
                    (void)handle->service->close();
                    return pin_st;
                }
            }
        }

        // Sluzba je 100 % uspesne otevrena -> teprve nyni aktivujeme volani hw_keys->destroy pri zaniku!
        if (cb_keys) {
            cb_keys->armDestroy();
        }
        *out = handle.release();
        return okStatus();
    });
}

int apchat_v2_open(const char* config_json, size_t config_size, apchat_v2_service** out) {
    return apchat_v2_open_with_keys(config_json, config_size, nullptr, out);
}

void apchat_v2_free(apchat_v2_service* svc) {
    if (svc == nullptr) return;
    try {
        svc->transport.reset();
        if (svc->service) {
            (void)svc->service->close();
            svc->service.reset();
        }
        svc->device_keys_keepalive.reset();
        delete svc;
    } catch (...) {
    }
}

int apchat_v2_start(apchat_v2_service* svc) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->start();
    });
}

int apchat_v2_close(apchat_v2_service* svc) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (svc->transport) {
            svc->transport->disconnect();
        }
        return svc->service->close();
    });
}

int apchat_v2_wipe_device(apchat_v2_service* svc) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        const Status st = svc->service->wipeDevice();
        svc->transport.reset();
        return st;
    });
}

int apchat_v2_set_wake_callback(apchat_v2_service* svc, void (*cb)(void*), void* ctx) {
    return guardedCall(svc, [&]() -> Status {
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
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        const auto events = svc->service->drainEvents();
        return giveJson(out_json, eventsArrayJson(events));
    });
}

int apchat_v2_wait_events(apchat_v2_service* svc, int timeout_ms, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        const auto events = svc->service->waitEvents(timeout_ms);
        return giveJson(out_json, eventsArrayJson(events));
    });
}

int apchat_v2_on_foreground(apchat_v2_service* svc) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->onForeground();
    });
}

int apchat_v2_on_background(apchat_v2_service* svc) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->onBackground();
    });
}

int apchat_v2_on_network_changed(apchat_v2_service* svc) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (svc->transport) {
            return svc->transport->onNetworkChanged();
        }
        return svc->service->onNetworkChanged();
    });
}

int apchat_v2_on_push_wake(apchat_v2_service* svc, uint32_t budget_ms) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        return svc->service->onPushWake(budget_ms);
    });
}

int apchat_v2_snapshot(apchat_v2_service* svc, const char* kind,
                       const char* params_json, size_t params_size, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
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

            uint64_t raw_limit = 50;
            if (p.contains("limit")) {
                if (!p["limit"].is_number_unsigned()) {
                    return invalidArg("history: limit must be unsigned integer");
                }
                raw_limit = p["limit"].get<uint64_t>();
            }
            const size_t limit = static_cast<size_t>(std::min<uint64_t>(raw_limit, kMaxHistoryLimit));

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

        if (k == "gateway") {
            return giveJson(out_json, gatewaySnapshotJson(*svc));
        }

        if (k == "devices") {
            return giveJson(out_json, devicesSnapshotJson(*svc));
        }

        if (k == "self") {
            const auto pres = svc->service->myPresence();
            const auto psk  = svc->service->primaryServiceKey();
            Json out{
                {"device_id", hexOf(svc->service->deviceId())},
                {"user_id", svc->service->selfUserId()},
                {"user_fp", hexOf(svc->service->selfUserFp())},
                {"primary_relay", !svc->primary_relay.empty() ? svc->primary_relay : svc->service->primaryRelay()},
                {"primary_service_key_hex", psk.has_value() ? hexOf(*psk) : std::string{}},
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
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (action == nullptr) return invalidArg("action is NULL");

        const std::string_view act(action);
        // H-05: VoIP hovory jsou v 1.0 ciste odlozeny do v1.1 (nulove polovicni chovani).
        if (act == "call_start" || act == "call_accept" || act == "call_mode" || act == "call_hangup") {
            resetBuffer(out_json);
            recordErrorOnHandle(svc, buildErrorState(
                ErrorCode::Unsupported,
                "VoIP calls are deferred to v1.1",
                {},
                0,
                "call",
                "deferred_v1_1"));
            return makeError(ErrorCode::Unsupported, "VoIP calls are deferred to v1.1");
        }

        const bool allow_empty_params =
            (act == "reminder_tick" || act == "invite_create" ||
             act == "wipe_device" || act == "gateway_connect" || act == "gateway_disconnect");
        auto params_res = parseJsonObjectParam(params_json, params_size, allow_empty_params, "params_json");
        if (!params_res.ok()) return params_res.error();
        Json& p = params_res.value();
        SensitiveJsonWiper param_wiper{&p};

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
            const Status st = svc->service->saveAppSettings(s);
            if (st.ok() && svc->transport && svc->transport->hasDevice()) {
                svc->transport->device().setInvisible(s.is_invisible);
            }
            return st;
        }

        if (act == "wipe_device") {
            const Status st = svc->service->wipeDevice();
            svc->transport.reset();
            return st;
        }

        if (act == "gateway_connect") {
            if (!svc->transport || !svc->transport->hasDevice()) {
                return makeError(ErrorCode::Unsupported, "gateway_connect: service was opened without profile_dir");
            }
            if (p.contains("relay") && p["relay"].is_string() && !p["relay"].get<std::string>().empty()) {
                const std::string relay = p["relay"].get<std::string>();
                svc->primary_relay = relay;
                if (!svc->transport->device().status().started) {
                    if (const Status set_st = svc->transport->device().setSetting("relay", relay); !set_st.ok()) {
                        return set_st;
                    }
                }
            }
            const Status st = svc->transport->connect();
            if (!st.ok()) return st;
            if (out_json != nullptr) {
                return giveJson(out_json, gatewaySnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "gateway_disconnect") {
            if (svc->transport && svc->transport->hasDevice()) {
                svc->transport->disconnect();
            }
            if (out_json != nullptr) {
                return giveJson(out_json, gatewaySnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "set_relay" || act == "gateway_configure") {
            std::string new_primary = !svc->primary_relay.empty() ? svc->primary_relay : svc->service->primaryRelay();
            if (p.contains("primary_relay") && p["primary_relay"].is_string()) {
                new_primary = p["primary_relay"].get<std::string>();
            } else if (p.contains("relay") && p["relay"].is_string()) {
                new_primary = p["relay"].get<std::string>();
            }

            std::optional<crypto::X25519PublicKey> new_primary_pin = svc->service->primaryServiceKey();
            if (p.contains("primary_service_key_hex")) {
                if (p["primary_service_key_hex"].is_null()) {
                    new_primary_pin.reset();
                } else if (p["primary_service_key_hex"].is_string()) {
                    const std::string pin_hex = p["primary_service_key_hex"].get<std::string>();
                    if (pin_hex.empty()) {
                        new_primary_pin.reset();
                    } else {
                        auto pin = parseHexFixed<32>(pin_hex, "primary_service_key_hex");
                        if (!pin.ok()) return pin.error();
                        new_primary_pin = pin.value();
                    }
                } else {
                    return invalidArg("set_relay: primary_service_key_hex must be string or null");
                }
            }

            std::optional<RelayEndpointConfig> new_sec = svc->service->secondaryRelay();
            if (p.contains("secondary_relay")) {
                if (p["secondary_relay"].is_null() ||
                    (p["secondary_relay"].is_string() && p["secondary_relay"].get<std::string>().empty())) {
                    new_sec.reset();
                } else if (p["secondary_relay"].is_string()) {
                    RelayEndpointConfig ep;
                    ep.host = p["secondary_relay"].get<std::string>();
                    if (p.contains("secondary_service_key_hex") && p["secondary_service_key_hex"].is_string() &&
                        !p["secondary_service_key_hex"].get<std::string>().empty()) {
                        auto sk = parseHexFixed<32>(p["secondary_service_key_hex"].get<std::string>(),
                                                    "secondary_service_key_hex");
                        if (!sk.ok()) return sk.error();
                        ep.service_key = sk.value();
                    }
                    new_sec = std::move(ep);
                } else if (p["secondary_relay"].is_object()) {
                    const Json& sr = p["secondary_relay"];
                    const std::string host = sr.value("host", std::string{});
                    if (host.empty()) {
                        new_sec.reset();
                    } else {
                        RelayEndpointConfig ep;
                        ep.host = host;
                        if (sr.contains("service_key_hex") && sr["service_key_hex"].is_string() &&
                            !sr["service_key_hex"].get<std::string>().empty()) {
                            auto sk = parseHexFixed<32>(sr["service_key_hex"].get<std::string>(),
                                                        "secondary_relay.service_key_hex");
                            if (!sk.ok()) return sk.error();
                            ep.service_key = sk.value();
                        }
                        new_sec = std::move(ep);
                    }
                } else {
                    return invalidArg("set_relay: invalid secondary_relay");
                }
            }

            svc->primary_relay   = new_primary;
            svc->secondary_relay = new_sec.has_value() ? new_sec->host : std::string{};
            if (const Status st = svc->service->setRelayConfig(new_primary, new_primary_pin, new_sec); !st.ok()) {
                return st;
            }
            if (svc->transport && svc->transport->hasDevice()) {
                if (!new_primary.empty() && !svc->transport->device().status().started) {
                    if (const Status st = svc->transport->device().setSetting("relay", new_primary); !st.ok()) {
                        return st;
                    }
                }
                if (const Status st = svc->transport->device().setPrimaryServiceKeyPin(new_primary_pin); !st.ok()) {
                    return st;
                }
                if (new_sec.has_value()) {
                    ithaca::ap::transport::RelayEndpoint ep;
                    ep.host        = new_sec->host;
                    ep.service_key = new_sec->service_key;
                    if (const Status st = svc->transport->device().setSecondaryRelay(std::move(ep)); !st.ok()) {
                        return st;
                    }
                } else {
                    if (const Status st = svc->transport->device().setSecondaryRelay(std::nullopt); !st.ok()) {
                        return st;
                    }
                }
            }
            if (out_json != nullptr) {
                return giveJson(out_json, gatewaySnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "set_invisible") {
            if (!p.contains("invisible") || !p["invisible"].is_boolean()) {
                return invalidArg("set_invisible: missing boolean invisible");
            }
            const bool inv = p["invisible"].get<bool>();
            auto cur = svc->service->loadAppSettings();
            if (!cur.ok()) return cur.error();
            AppSettingsRecord s = cur.take();
            s.is_invisible = inv;
            if (const Status st = svc->service->saveAppSettings(s); !st.ok()) return st;
            if (svc->transport && svc->transport->hasDevice()) {
                svc->transport->device().setInvisible(inv);
            }
            if (out_json != nullptr) {
                return giveJson(out_json, gatewaySnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "register_account") {
            if (!svc->transport || !svc->transport->hasDevice()) {
                return makeError(ErrorCode::Unsupported, "register_account: service was opened without profile_dir");
            }
            Status st = okStatus();
            if (p.value("cancel", false)) {
                st = svc->transport->device().cancelRegistration();
            } else if ((p.contains("totp_code") && p["totp_code"].is_string()) ||
                       (p.contains("code") && p["code"].is_string())) {
                std::string code = p.contains("totp_code") ? p["totp_code"].get<std::string>()
                                                           : p["code"].get<std::string>();
                st = svc->transport->device().completeRegistration(code);
                crypto::secureZero(code.data(), code.size());
            } else if (p.contains("email") && p["email"].is_string()) {
                st = svc->transport->device().registerAccount(p["email"].get<std::string>());
            } else {
                return invalidArg("register_account: missing email or totp_code/code");
            }
            if (!st.ok()) return st;
            if (out_json != nullptr) {
                return giveJson(out_json, gatewaySnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "pair_start") {
            if (!svc->transport || !svc->transport->hasDevice()) {
                return makeError(ErrorCode::Unsupported, "pair_start: service was opened without profile_dir");
            }
            Status st = okStatus();
            if (p.value("discard", false)) {
                st = svc->transport->device().discardDeviceAdd();
            } else if (p.value("confirm_pairing", false)) {
                st = svc->transport->device().confirmPairingCode();
            } else if ((p.contains("totp_code") && p["totp_code"].is_string()) ||
                       (p.contains("code") && p["code"].is_string())) {
                std::string code = p.contains("totp_code") ? p["totp_code"].get<std::string>()
                                                           : p["code"].get<std::string>();
                st = svc->transport->device().confirmDeviceAdd(code);
                crypto::secureZero(code.data(), code.size());
            } else if (p.contains("email") && p["email"].is_string()) {
                st = svc->transport->device().requestDeviceAdd(p["email"].get<std::string>());
            } else {
                return invalidArg("pair_start: missing email, totp_code/code, confirm_pairing or discard");
            }
            if (!st.ok()) return st;
            if (out_json != nullptr) {
                return giveJson(out_json, gatewaySnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "pair_approve") {
            if (!svc->transport || !svc->transport->hasDevice()) {
                return makeError(ErrorCode::Unsupported, "pair_approve: service was opened without profile_dir");
            }
            const std::string pid_hex = p.contains("pairing_id") && p["pairing_id"].is_string()
                                            ? p["pairing_id"].get<std::string>()
                                            : p.value("pairing_id_hex", std::string{});
            if (pid_hex.empty()) {
                return invalidArg("pair_approve: missing pairing_id");
            }
            auto pid = parseHexFixed<16>(pid_hex, "pairing_id");
            if (!pid.ok()) return pid.error();
            const bool approve = p.value("approve", true);
            const Status st = approve ? svc->transport->device().approveDeviceAdd(pid.value())
                                      : svc->transport->device().rejectDeviceAdd(pid.value());
            if (!st.ok()) return st;
            if (out_json != nullptr) {
                return giveJson(out_json, gatewaySnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "revoke_device") {
            if (!svc->transport || !svc->transport->hasDevice()) {
                return makeError(ErrorCode::Unsupported, "revoke_device: service was opened without profile_dir");
            }
            const std::string did_hex = p.contains("device_id") && p["device_id"].is_string()
                                            ? p["device_id"].get<std::string>()
                                            : p.value("device_id_hex", std::string{});
            if (did_hex.empty()) {
                return invalidArg("revoke_device: missing device_id");
            }
            auto did = parseHexFixed<32>(did_hex, "device_id");
            if (!did.ok()) return did.error();
            const Status st = svc->transport->device().revoke(did.value());
            if (!st.ok()) return st;
            if (out_json != nullptr) {
                return giveJson(out_json, devicesSnapshotJson(*svc));
            }
            return okStatus();
        }

        if (act == "export_backup") {
            const std::string file_path = p.contains("file_path") && p["file_path"].is_string()
                                              ? p["file_path"].get<std::string>()
                                              : p.value("path", std::string{});
            if (file_path.empty() || !p.contains("passphrase") || !p["passphrase"].is_string()) {
                return invalidArg("export_backup: missing file_path/path or passphrase");
            }
            std::string passphrase = p["passphrase"].get<std::string>();
            struct PassWiper {
                std::string& s;
                ~PassWiper() {
                    if (!s.empty()) crypto::secureZero(s.data(), s.size());
                }
            } pw{passphrase};

            BackupExportOptions opts;
            opts.include_blobs   = p.value("include_blobs", true);
            opts.kdf_mem_kib     = p.value("kdf_mem_kib", kDefaultBackupKdfMemKib);
            opts.kdf_iterations  = p.value("kdf_iterations", kDefaultBackupKdfIterations);
            opts.kdf_parallelism = p.value("kdf_parallelism", kDefaultBackupKdfParallelism);

            MigrationAccountData account;
            account.user_id             = svc->service->selfUserId();
            account.user_fp             = svc->service->selfUserFp();
            account.signed_device_list  = svc->service->selfSignedDeviceList();
            account.primary_relay       = !svc->primary_relay.empty() ? svc->primary_relay : svc->service->primaryRelay();
            account.primary_service_key = svc->service->primaryServiceKey();
            account.secondary_relay     = svc->service->secondaryRelay();
            if (auto upk = svc->service->selfUserPublicKey(); upk.has_value()) {
                account.user_public_key.assign(upk->begin(), upk->end());
            }
            if (auto app_st = svc->service->loadAppSettings(); app_st.ok()) {
                account.app_settings = app_st.take();
            }
            if (svc->transport && svc->transport->hasDevice()) {
                (void)svc->transport->syncSelfIdentityFromDevice();
                const auto dst = svc->transport->device().status();
                if (!dst.user_id.empty()) account.user_id = dst.user_id;
                if (dst.safety_code.has_value()) account.user_fp = *dst.safety_code;
                if (!dst.settings.relay.empty()) account.primary_relay = dst.settings.relay;
                if (dst.service_pin.has_value()) account.primary_service_key = dst.service_pin->service_key;
            }

            const Status st = svc->service->withStoresForMigration(
                [&](ChatStoreV2& store, BlobStoreV2& blob_store) -> Status {
                    return exportApBackup(store, &blob_store, account, passphrase, file_path, opts);
                },
                false);
            if (!st.ok()) return st;
            if (out_json != nullptr) {
                return giveJson(out_json, Json{{"exported", true}, {"file_path", file_path}});
            }
            return okStatus();
        }

        if (act == "import_backup") {
            const std::string file_path = p.contains("file_path") && p["file_path"].is_string()
                                              ? p["file_path"].get<std::string>()
                                              : p.value("path", std::string{});
            if (file_path.empty() || !p.contains("passphrase") || !p["passphrase"].is_string()) {
                return invalidArg("import_backup: missing file_path/path or passphrase");
            }
            std::string passphrase = p["passphrase"].get<std::string>();
            struct PassWiper {
                std::string& s;
                ~PassWiper() {
                    if (!s.empty()) crypto::secureZero(s.data(), s.size());
                }
            } pw{passphrase};

            BackupImportResult imp_res;
            const Status st = svc->service->withStoresForMigration(
                [&](ChatStoreV2& store, BlobStoreV2& blob_store) -> Status {
                    auto r = importApBackup(file_path, passphrase, store, &blob_store);
                    if (!r.ok()) return r.error();
                    imp_res = std::move(r.value());
                    return okStatus();
                },
                /*rehydrate_after=*/true);
            if (!st.ok()) return st;

            if (!imp_res.account.primary_relay.empty()) {
                svc->primary_relay = imp_res.account.primary_relay;
            }
            if (imp_res.account.secondary_relay.has_value()) {
                svc->secondary_relay = imp_res.account.secondary_relay->host;
            }
            if (svc->transport && svc->transport->hasDevice()) {
                if (!imp_res.account.primary_relay.empty() && !svc->transport->device().status().started) {
                    (void)svc->transport->device().setSetting("relay", imp_res.account.primary_relay);
                }
                if (imp_res.account.primary_service_key.has_value()) {
                    (void)svc->transport->device().setPrimaryServiceKeyPin(imp_res.account.primary_service_key);
                }
                if (imp_res.account.secondary_relay.has_value()) {
                    ithaca::ap::transport::RelayEndpoint ep;
                    ep.host        = imp_res.account.secondary_relay->host;
                    ep.service_key = imp_res.account.secondary_relay->service_key;
                    (void)svc->transport->device().setSecondaryRelay(std::move(ep));
                }
                (void)svc->transport->syncContactPeers();
            }
            if (out_json != nullptr) {
                Json out{
                    {"imported", true},
                    {"blobs_imported", imp_res.blobs_imported},
                    {"db_bytes_restored", imp_res.db_bytes_restored},
                    {"user_id", imp_res.account.user_id},
                    {"user_fp", hexOf(imp_res.account.user_fp)},
                    {"primary_relay", imp_res.account.primary_relay},
                    {"primary_service_key_hex", imp_res.account.primary_service_key.has_value()
                                                    ? hexOf(*imp_res.account.primary_service_key)
                                                    : std::string{}},
                };
                imp_res.account.secureWipe();
                return giveJson(out_json, out);
            }
            imp_res.account.secureWipe();
            return okStatus();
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
            // H-12: Caller JSON "key_verified": true NEMUZE obejit kryptograficke parovani + safety code!
            rec.key_verified  = false;
            rec.notify_online = p.value("notify_online", false);
            rec.blocked       = p.value("blocked", false);
            if (p.contains("visibility") && p["visibility"].is_string()) {
                auto vis = parseContactVisibility(p["visibility"].get<std::string>());
                if (!vis.has_value()) return invalidArg("upsert_contact: invalid visibility");
                rec.visibility = *vis;
            }
            return svc->service->upsertContactUntrusted(rec);
        }

        if (act == "verify_contact_safety_code") {
            if (!p.contains("user_fp") || !p["user_fp"].is_string()) {
                return invalidArg("verify_contact_safety_code: missing user_fp");
            }
            auto fp = parseHexFixed<32>(p["user_fp"].get<std::string>(), "user_fp");
            if (!fp.ok()) return fp.error();
            const std::string sc = p.value("safety_code", std::string{});
            const Status st = svc->service->verifyContactSafetyCode(fp.value(), sc);
            if (!st.ok()) return st;
            if (out_json != nullptr) {
                return giveJson(out_json, Json{{"user_fp", hexOf(fp.value())}, {"key_verified", true}});
            }
            return okStatus();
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
            const Status st = svc->service->blockContact(fp.value(), p["blocked"].get<bool>());
            if (st.ok() && svc->transport && svc->transport->hasDevice()) {
                (void)svc->transport->syncContactPeers();
            }
            return st;
        }

        if (act == "delete_contact" || act == "contact_remove") {
            if (!p.contains("user_fp") || !p["user_fp"].is_string()) {
                return invalidArg(std::string(act) + ": missing user_fp");
            }
            auto fp = parseHexFixed<32>(p["user_fp"].get<std::string>(), "user_fp");
            if (!fp.ok()) return fp.error();
            if (svc->transport && svc->transport->hasDevice()) {
                return svc->transport->removeContact(fp.value(), p.value("peer_user_id", std::string{}));
            }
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
            auto created = (svc->transport && svc->transport->hasDevice())
                               ? svc->transport->createInvite(name, sdl)
                               : svc->service->createInvite(name, sdl);
            if (!created.ok()) return created.error();
            if (out_json != nullptr) {
                Json out{
                    {"code", created.value().code},
                    {"compact_code", created.value().compact_code},
                    {"uri", created.value().uri},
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
            std::string code = p["code"].get<std::string>();
            struct CodeWiper {
                std::string& s;
                ~CodeWiper() {
                    if (!s.empty()) crypto::secureZero(s.data(), s.size());
                }
            } cw{code};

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
            auto verified = svc->service->parseInvite(code, box_a, peer_fp);
            if (!verified.ok()) return verified.error();
            if (act == "invite_fetch" && box_a.empty() && svc->transport && svc->transport->hasDevice() &&
                svc->transport->device().status().connected) {
                if (const Status fst = svc->transport->fetchInvite(verified.value().handle); !fst.ok()) {
                    return fst;
                }
            }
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
            const std::string raw_code = p.contains("uri") && p["uri"].is_string()
                                             ? p["uri"].get<std::string>()
                                             : p.value("code", std::string{});
            if (raw_code.empty()) {
                return invalidArg("invite_accept: missing code or uri");
            }
            std::string code = raw_code;
            struct CodeWiper {
                std::string& s;
                ~CodeWiper() {
                    if (!s.empty()) crypto::secureZero(s.data(), s.size());
                }
            } cw{code};

            std::vector<uint8_t> box_a_bytes;
            if (p.contains("box_a_hex") && !p["box_a_hex"].is_null()) {
                if (!p["box_a_hex"].is_string()) return invalidArg("invite_accept: box_a_hex must be string");
                const std::string box_hex = p["box_a_hex"].get<std::string>();
                if (!box_hex.empty()) {
                    auto box_a = ithaca::ap::codec::fromHex(box_hex);
                    if (!box_a.ok()) return invalidArg("invite_accept: invalid box_a_hex");
                    box_a_bytes = box_a.take();
                }
            }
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
            auto acc = (svc->transport && svc->transport->hasDevice())
                           ? svc->transport->acceptInvite(code, box_a_bytes, name, sdl)
                           : svc->service->acceptInvite(code, box_a_bytes, name, sdl);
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
            auto done = (svc->transport && svc->transport->hasDevice())
                            ? svc->transport->completeInvite(handle.value(), box_b)
                            : svc->service->completeInvite(handle.value(), box_b);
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
            if (svc->transport && svc->transport->hasDevice()) {
                return svc->transport->cancelInvite(handle.value());
            }
            return svc->service->cancelInvite(handle.value());
        }

        if (act == "invite_reject") {
            if (!p.contains("handle_hex") || !p["handle_hex"].is_string()) {
                return invalidArg("invite_reject: missing handle_hex");
            }
            auto handle = parseHexFixed<8>(p["handle_hex"].get<std::string>(), "handle_hex");
            if (!handle.ok()) return handle.error();
            if (svc->transport && svc->transport->hasDevice()) {
                return svc->transport->rejectInvite(handle.value());
            }
            return svc->service->rejectInvite(handle.value());
        }

        return invalidArg("unknown intent action");
    });
}

int apchat_v2_blob_import_fd(apchat_v2_service* svc, int fd, const char* conv_id_hex,
                             const char* mime_hint, const char* filename, const char* caption,
                             ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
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
    return guardedCall(svc, [&]() -> Status {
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
    return guardedCall(svc, [&]() -> Status {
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

        auto reader     = std::make_unique<apchat_v2_blob_reader>();
        reader->service = svc->service;
        reader->owner   = svc;
        reader->blob_id = bid.value();
        *out            = reader.release();
        return okStatus();
    });
}

int apchat_v2_blob_reader_read_at(apchat_v2_blob_reader* reader, uint64_t offset,
                                  uint8_t* dst, size_t len, size_t* out_read) {
    return guardedCall(reader != nullptr ? reader->owner : nullptr, [&]() -> Status {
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

int apchat_v2_invite_parse(const char* uri_or_code, ap_buffer* out_json) {
    return guardedCall(nullptr, [&]() -> Status {
        resetBuffer(out_json);
        if (uri_or_code == nullptr) return invalidArg("uri_or_code is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");

        auto parsed = parseInviteCode(uri_or_code);
        if (!parsed.ok()) return parsed.error();
        auto formatted = formatInviteCode(parsed.value().handle, parsed.value().secret_k.view());
        if (!formatted.ok()) return formatted.error();
        auto compact = formatCompactInviteCode(parsed.value().handle, parsed.value().secret_k.view());
        if (!compact.ok()) return compact.error();
        auto uri = formatInviteUri(parsed.value().handle, parsed.value().secret_k.view());
        if (!uri.ok()) return uri.error();

        crypto::secureZero(parsed.value().secret_k.data(), parsed.value().secret_k.size());
        Json out{
            {"valid", true},
            {"handle_hex", hexOf(parsed.value().handle)},
            {"code", formatted.value()},
            {"compact_code", compact.value()},
            {"uri", uri.value()},
        };
        return giveJson(out_json, out);
    });
}

int apchat_v2_invite_create(apchat_v2_service* svc, const char* display_name, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        const std::string_view name_sv = display_name != nullptr ? std::string_view(display_name) : std::string_view{};
        auto created = (svc->transport && svc->transport->hasDevice())
                           ? svc->transport->createInvite(name_sv)
                           : svc->service->createInvite(name_sv);
        if (!created.ok()) return created.error();
        Json out{
            {"code", created.value().code},
            {"compact_code", created.value().compact_code},
            {"uri", created.value().uri},
            {"handle_hex", hexOf(created.value().handle)},
            {"box_a_hex", hexOf(created.value().box_a)},
        };
        return giveJson(out_json, out);
    });
}

int apchat_v2_invite_accept(apchat_v2_service* svc, const char* uri_or_code,
                            const char* box_a_hex, const char* display_name, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (uri_or_code == nullptr || uri_or_code[0] == '\0') return invalidArg("uri_or_code is NULL or empty");

        std::vector<uint8_t> box_a;
        if (box_a_hex != nullptr && box_a_hex[0] != '\0') {
            auto decoded = ithaca::ap::codec::fromHex(box_a_hex);
            if (!decoded.ok()) return invalidArg("box_a_hex is not valid hex");
            box_a = decoded.take();
        }
        const std::string_view name_sv = display_name != nullptr ? std::string_view(display_name) : std::string_view{};
        auto acc = (svc->transport && svc->transport->hasDevice())
                       ? svc->transport->acceptInvite(uri_or_code, box_a, name_sv)
                       : svc->service->acceptInvite(uri_or_code, box_a, name_sv);
        if (!acc.ok()) return acc.error();
        if (out_json != nullptr) {
            Json out{
                {"handle_hex", hexOf(acc.value().handle)},
                {"box_b_hex", hexOf(acc.value().box_b)},
                {"user_fp", hexOf(acc.value().peer_user_fp)},
                {"peer_user_fp", hexOf(acc.value().peer_user_fp)},
                {"peer_name", acc.value().peer_name},
                {"safety_code", acc.value().safety_code_formatted},
                {"safety_code_hex", hexOf(acc.value().safety_code)},
                {"safety_code_formatted", acc.value().safety_code_formatted},
            };
            return giveJson(out_json, out);
        }
        return okStatus();
    });
}

int apchat_v2_invite_complete(apchat_v2_service* svc, const char* handle_hex,
                              const char* box_b_hex, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (handle_hex == nullptr) return invalidArg("handle_hex is NULL");

        auto handle = parseHexFixed<8>(handle_hex, "handle_hex");
        if (!handle.ok()) return handle.error();

        std::vector<uint8_t> box_b;
        if (box_b_hex != nullptr && box_b_hex[0] != '\0') {
            auto decoded = ithaca::ap::codec::fromHex(box_b_hex);
            if (!decoded.ok()) return invalidArg("box_b_hex is not valid hex");
            box_b = decoded.take();
        }
        auto done = (svc->transport && svc->transport->hasDevice())
                        ? svc->transport->completeInvite(handle.value(), box_b)
                        : svc->service->completeInvite(handle.value(), box_b);
        if (!done.ok()) return done.error();
        if (out_json != nullptr) {
            Json out{
                {"handle_hex", hexOf(done.value().handle)},
                {"user_fp", hexOf(done.value().contact.user_fp)},
                {"peer_user_fp", hexOf(done.value().contact.user_fp)},
                {"peer_name", done.value().contact.display_name},
                {"device_count", done.value().peer_devices.size()},
                {"safety_code", done.value().safety_code_formatted},
                {"safety_code_hex", hexOf(done.value().safety_code)},
                {"safety_code_formatted", done.value().safety_code_formatted},
            };
            return giveJson(out_json, out);
        }
        return okStatus();
    });
}

int apchat_v2_upsert_contact(apchat_v2_service* svc, const char* contact_json, size_t contact_size) {
    return apchat_v2_dispatch_intent(svc, "upsert_contact", contact_json, contact_size, nullptr);
}

int apchat_v2_verify_contact_safety_code(apchat_v2_service* svc, const char* user_fp_hex,
                                         const char* safety_code) {
    return guardedCall(svc, [&]() -> Status {
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (user_fp_hex == nullptr) return invalidArg("user_fp_hex is NULL");
        auto fp = parseHexFixed<32>(user_fp_hex, "user_fp_hex");
        if (!fp.ok()) return fp.error();
        const std::string_view sc_sv = safety_code != nullptr ? std::string_view(safety_code) : std::string_view{};
        return svc->service->verifyContactSafetyCode(fp.value(), sc_sv);
    });
}

int apchat_v2_gateway_configure(apchat_v2_service* svc, const char* config_json,
                                size_t config_size, ap_buffer* out_json) {
    return apchat_v2_dispatch_intent(svc, "gateway_configure", config_json, config_size, out_json);
}

int apchat_v2_register_account(apchat_v2_service* svc, const char* email, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (email == nullptr || email[0] == '\0') return invalidArg("email is NULL or empty");
        if (!svc->transport || !svc->transport->hasDevice()) {
            return makeError(ErrorCode::Unsupported, "register_account: service was opened without profile_dir");
        }
        const Status st = svc->transport->device().registerAccount(email);
        if (!st.ok()) return st;
        if (out_json != nullptr) {
            return giveJson(out_json, gatewaySnapshotJson(*svc));
        }
        return okStatus();
    });
}

int apchat_v2_device_add(apchat_v2_service* svc, const char* email, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (email == nullptr || email[0] == '\0') return invalidArg("email is NULL or empty");
        if (!svc->transport || !svc->transport->hasDevice()) {
            return makeError(ErrorCode::Unsupported, "device_add: service was opened without profile_dir");
        }
        const Status st = svc->transport->device().requestDeviceAdd(email);
        if (!st.ok()) return st;
        if (out_json != nullptr) {
            return giveJson(out_json, gatewaySnapshotJson(*svc));
        }
        return okStatus();
    });
}

int apchat_v2_submit_totp_code(apchat_v2_service* svc, const char* totp_code, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (totp_code == nullptr || totp_code[0] == '\0') return invalidArg("totp_code is NULL or empty");
        if (!svc->transport || !svc->transport->hasDevice()) {
            return makeError(ErrorCode::Unsupported, "submit_totp_code: service was opened without profile_dir");
        }
        const auto pending = svc->transport->device().status().pending;
        Status st = okStatus();
        if (pending == ithaca::ap::device::PendingOperation::DeviceAddWaitingCode) {
            st = svc->transport->device().confirmDeviceAdd(totp_code);
        } else {
            st = svc->transport->device().completeRegistration(totp_code);
        }
        if (!st.ok()) return st;
        if (out_json != nullptr) {
            return giveJson(out_json, gatewaySnapshotJson(*svc));
        }
        return okStatus();
    });
}

int apchat_v2_approve_device_add(apchat_v2_service* svc, const char* pairing_id_hex,
                                 int approve, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (pairing_id_hex == nullptr) return invalidArg("pairing_id_hex is NULL");
        if (!svc->transport || !svc->transport->hasDevice()) {
            return makeError(ErrorCode::Unsupported, "approve_device_add: service was opened without profile_dir");
        }
        auto pid = parseHexFixed<16>(pairing_id_hex, "pairing_id_hex");
        if (!pid.ok()) return pid.error();
        const Status st = (approve != 0)
                              ? svc->transport->device().approveDeviceAdd(pid.value())
                              : svc->transport->device().rejectDeviceAdd(pid.value());
        if (!st.ok()) return st;
        if (out_json != nullptr) {
            return giveJson(out_json, gatewaySnapshotJson(*svc));
        }
        return okStatus();
    });
}

int apchat_v2_revoke_device(apchat_v2_service* svc, const char* device_id_hex, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (device_id_hex == nullptr) return invalidArg("device_id_hex is NULL");
        if (!svc->transport || !svc->transport->hasDevice()) {
            return makeError(ErrorCode::Unsupported, "revoke_device: service was opened without profile_dir");
        }
        auto did = parseHexFixed<32>(device_id_hex, "device_id_hex");
        if (!did.ok()) return did.error();
        const Status st = svc->transport->device().revoke(did.value());
        if (!st.ok()) return st;
        if (out_json != nullptr) {
            return giveJson(out_json, devicesSnapshotJson(*svc));
        }
        return okStatus();
    });
}

int apchat_v2_list_account_devices(apchat_v2_service* svc, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        return giveJson(out_json, devicesSnapshotJson(*svc));
    });
}

int apchat_v2_status_json(apchat_v2_service* svc, ap_buffer* out_json) {
    return guardedCall(svc, [&]() -> Status {
        resetBuffer(out_json);
        if (svc == nullptr || !svc->service) return invalidArg("svc is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        const auto pres = svc->service->myPresence();
        Json gw = gatewaySnapshotJson(*svc);
        Json out{
            {"has_transport", gw["has_transport"]},
            {"gateway_state", gw["gateway_state"]},
            {"primary_pin_mismatch", gw["primary_pin_mismatch"]},
            {"pin_source", gw["pin_source"]},
            {"primary_service_key_hex", gw["primary_service_key_hex"]},
            {"relay", gw["relay"]},
            {"secondary_relay", gw["secondary_relay"]},
            {"self", Json{
                {"device_id", hexOf(svc->service->deviceId())},
                {"user_id", svc->service->selfUserId()},
                {"user_fp", hexOf(svc->service->selfUserFp())},
                {"store_open", svc->service->isStoreOpen()},
                {"presence_state", presenceStateV2Name(pres.state)},
            }},
            {"gateway", std::move(gw)},
            {"devices", devicesSnapshotJson(*svc)},
        };
        return giveJson(out_json, out);
    });
}

int apchat_v2_call_start(apchat_v2_service* svc, const char* params_json,
                         size_t params_size, ap_buffer* out_json) {
    (void)params_json;
    (void)params_size;
    return failCallDeferred(svc, out_json);
}

int apchat_v2_call_accept(apchat_v2_service* svc, const char* params_json,
                          size_t params_size, ap_buffer* out_json) {
    (void)params_json;
    (void)params_size;
    return failCallDeferred(svc, out_json);
}

int apchat_v2_call_mode(apchat_v2_service* svc, const char* params_json,
                        size_t params_size, ap_buffer* out_json) {
    (void)params_json;
    (void)params_size;
    return failCallDeferred(svc, out_json);
}

int apchat_v2_call_hangup(apchat_v2_service* svc, const char* params_json,
                          size_t params_size, ap_buffer* out_json) {
    (void)params_json;
    (void)params_size;
    return failCallDeferred(svc, out_json);
}

}  // extern "C"
