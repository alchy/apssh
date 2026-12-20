// @component apchat_totp_c
// @purpose   Implementace izolovaneho C ABI enklavy TOTP (libapchat_totp): thread-safe mutex, zadna sit, zadny ChatStoreV2, secureZero.
// @depends   core, crypto, ap_c, apchat_totp
// @thread    any
#include <apchat/totp/totp_c.h>

#include <apchat/totp/totp.h>
#include <apchat/totp/totp_export.h>
#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/secret_bytes.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

using namespace ::ithaca;
using namespace ::apchat::totp;
using Json = nlohmann::json;

namespace {

thread_local std::string t_last_error_totp;

Error invalidArg(const std::string& msg) {
    return makeError(ErrorCode::InvalidArgument, msg);
}

ErrorCode errorCodeFromAp(int32_t rc) noexcept {
    switch (rc) {
        case AP_INVALID_ARGUMENT:    return ErrorCode::InvalidArgument;
        case AP_NOT_FOUND:           return ErrorCode::NotFound;
        case AP_IO:                  return ErrorCode::Io;
        case AP_FORMAT:              return ErrorCode::Format;
        case AP_UNSUPPORTED:         return ErrorCode::Unsupported;
        case AP_BUSY:                return ErrorCode::Busy;
        case AP_CANCELLED:           return ErrorCode::Cancelled;
        case AP_TIMEOUT:             return ErrorCode::Timeout;
        case AP_DEVICE:              return ErrorCode::Device;
        case AP_INTERNAL:            return ErrorCode::Internal;
        case AP_VERIFICATION_FAILED: return ErrorCode::VerificationFailed;
        default:                     return ErrorCode::Device;
    }
}

uint64_t currentUnixTimeSec() noexcept {
    const auto dur = std::chrono::system_clock::now().time_since_epoch();
    if (dur.count() <= 0) return 0;
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(dur).count());
}

uint64_t currentUnixTimeMs() noexcept {
    const auto dur = std::chrono::system_clock::now().time_since_epoch();
    if (dur.count() <= 0) return 0;
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(dur).count());
}

class CallbackVaultKeyPort final : public VaultKeyPort {
public:
    explicit CallbackVaultKeyPort(const apchat_totp_key_port_callbacks& cb) noexcept : callbacks_(cb) {}

    ~CallbackVaultKeyPort() override {
        if (destroy_armed_ && callbacks_.destroy != nullptr) {
            try {
                callbacks_.destroy(callbacks_.user_data);
            } catch (...) {
            }
        }
        destroy_key_cb_ = nullptr;
        crypto::secureZero(&callbacks_, sizeof(callbacks_));
    }

    void armDestroy() noexcept { destroy_armed_ = true; }

    void setDestroyKeyCallback(int32_t (*destroy_key)(void* user_data)) noexcept {
        destroy_key_cb_ = destroy_key;
    }

    Result<std::vector<uint8_t>> wrapKey(ByteView raw_master_key) override {
        std::vector<uint8_t> out(4096, 0);
        size_t wrapped_len = 0;
        const uint8_t dummy = 0;
        const uint8_t* ptr = raw_master_key.empty() ? &dummy : raw_master_key.data();
        const int32_t rc = callbacks_.wrap_key(callbacks_.user_data, ptr, raw_master_key.size(),
                                               out.data(), out.size(), &wrapped_len);
        if (rc != AP_OK) {
            crypto::secureZero(out.data(), out.size());
            return makeError(errorCodeFromAp(rc), "TotpVault: wrap_key callback failed");
        }
        if (wrapped_len == 0 || wrapped_len > out.size()) {
            crypto::secureZero(out.data(), out.size());
            return makeError(ErrorCode::Format, "TotpVault: invalid wrapped key length from callback");
        }
        out.resize(wrapped_len);
        return out;
    }

    Result<crypto::SecretBytes> unwrapKey(ByteView wrapped_key) override {
        crypto::SecretBytes plain(crypto::kAeadKeySize);
        const uint8_t dummy = 0;
        const uint8_t* ptr = wrapped_key.empty() ? &dummy : wrapped_key.data();
        const int32_t rc = callbacks_.unwrap_key(callbacks_.user_data, ptr, wrapped_key.size(),
                                                 plain.data(), plain.size());
        if (rc != AP_OK) {
            return makeError(errorCodeFromAp(rc), "TotpVault: unwrap_key callback failed");
        }
        return plain;
    }

    Result<uint64_t> readEpoch() override {
        if (callbacks_.read_epoch == nullptr) {
            return makeError(ErrorCode::Unsupported, "VaultKeyPort: epoch not supported");
        }
        uint64_t epoch = 0;
        const int32_t rc = callbacks_.read_epoch(callbacks_.user_data, &epoch);
        if (rc != AP_OK) {
            return makeError(errorCodeFromAp(rc), "TotpVault: read_epoch callback failed");
        }
        return epoch;
    }

    Status writeEpoch(uint64_t epoch) override {
        if (callbacks_.write_epoch == nullptr) {
            return makeError(ErrorCode::Unsupported, "VaultKeyPort: epoch not supported");
        }
        const int32_t rc = callbacks_.write_epoch(callbacks_.user_data, epoch);
        if (rc != AP_OK) {
            return makeError(errorCodeFromAp(rc), "TotpVault: write_epoch callback failed");
        }
        return okStatus();
    }

    Status destroyKey() override {
        if (destroy_key_cb_ != nullptr) {
            const int32_t rc = destroy_key_cb_(callbacks_.user_data);
            if (rc != AP_OK) {
                return makeError(errorCodeFromAp(rc), "TotpVault: destroy_key callback failed");
            }
            return okStatus();
        }
        if (callbacks_.read_epoch != nullptr && callbacks_.write_epoch != nullptr) {
            uint64_t epoch = 0;
            if (callbacks_.read_epoch(callbacks_.user_data, &epoch) == AP_OK &&
                epoch < std::numeric_limits<uint64_t>::max()) {
                const int32_t wrc = callbacks_.write_epoch(callbacks_.user_data, epoch + 1);
                if (wrc != AP_OK) {
                    return makeError(errorCodeFromAp(wrc), "TotpVault: write_epoch during reset failed");
                }
            }
        }
        return okStatus();
    }

private:
    apchat_totp_key_port_callbacks callbacks_{};
    int32_t (*destroy_key_cb_)(void* user_data) = nullptr;
    bool                           destroy_armed_ = false;
};

}  // namespace

struct apchat_totp_vault {
    mutable std::mutex                    mtx;
    std::unique_ptr<CallbackVaultKeyPort> key_port;
    std::unique_ptr<TotpVault>            vault;
};

struct apchat_totp_multi_qr {
    mutable std::mutex mtx;
    MultiQrAssembler   assembler;
};

namespace {

int finishCall(const Status& st) noexcept {
    try {
        if (st.ok()) {
            t_last_error_totp.clear();
            return AP_OK;
        }
        t_last_error_totp = st.message;
        return static_cast<int>(st.code);
    } catch (...) {
        return AP_INTERNAL;
    }
}

template <typename Fn>
int guardedCall(Fn&& fn) noexcept {
    try {
        return finishCall(fn());
    } catch (const nlohmann::json::type_error& ex) {
        try {
            t_last_error_totp = std::string("invalid JSON field type: ") + ex.what();
        } catch (...) {
        }
        return AP_INVALID_ARGUMENT;
    } catch (const std::exception& ex) {
        try {
            t_last_error_totp = std::string("unexpected exception: ") + ex.what();
        } catch (...) {
        }
        return AP_INTERNAL;
    } catch (...) {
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
    if (text.empty()) return okStatus();
    uint8_t* mem = static_cast<uint8_t*>(std::malloc(text.size()));
    if (mem == nullptr) return makeError(ErrorCode::Internal, "out of memory");
    std::memcpy(mem, text.data(), text.size());
    out->data = mem;
    out->size = text.size();
    return okStatus();
}

Status giveBytes(ap_buffer* out, ByteView bytes) {
    if (out == nullptr) return invalidArg("out_buf is NULL");
    resetBuffer(out);
    if (bytes.empty()) return okStatus();
    uint8_t* mem = static_cast<uint8_t*>(std::malloc(bytes.size()));
    if (mem == nullptr) return makeError(ErrorCode::Internal, "out of memory");
    std::memcpy(mem, bytes.data(), bytes.size());
    out->data = mem;
    out->size = bytes.size();
    return okStatus();
}

Status giveJson(ap_buffer* out, const Json& val) {
    std::string dumped = val.dump(-1, ' ', false, Json::error_handler_t::replace);
    const Status st = giveText(out, dumped);
    crypto::secureZero(dumped.data(), dumped.size());
    return st;
}

void appendHexLower(std::string& dst, ByteView bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    for (const uint8_t b : bytes) {
        dst.push_back(kHex[(b >> 4) & 0x0Fu]);
        dst.push_back(kHex[b & 0x0Fu]);
    }
}

std::string toHexLower(ByteView bytes) {
    std::string out;
    out.reserve(bytes.size() * 2);
    appendHexLower(out, bytes);
    return out;
}

int hexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

Result<TotpEntryId> parseEntryIdHex(const char* hex) {
    if (hex == nullptr) return invalidArg("entry_id_hex is NULL");
    const std::string_view sv(hex);
    if (sv.size() != 32) return invalidArg("entry_id_hex must be 32 hex chars");
    TotpEntryId out{};
    for (size_t i = 0; i < 16; ++i) {
        const int hi = hexNibble(sv[i * 2]);
        const int lo = hexNibble(sv[i * 2 + 1]);
        if (hi < 0 || lo < 0) return invalidArg("entry_id_hex contains non-hex char");
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

Result<crypto::SecretBytes> parseQrKeyHex(const char* hex) {
    if (hex == nullptr) return invalidArg("qr_key_hex is NULL");
    const std::string_view sv(hex);
    if (sv.size() != 64) return invalidArg("qr_key_hex must be 64 hex chars");
    crypto::SecretBytes out(32);
    auto dst = out.mutableView();
    for (size_t i = 0; i < 32; ++i) {
        const int hi = hexNibble(sv[i * 2]);
        const int lo = hexNibble(sv[i * 2 + 1]);
        if (hi < 0 || lo < 0) return invalidArg("qr_key_hex contains non-hex char");
        dst[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

// Obnovi puvodni seznam polozek v RAM, pokud nasledny zapis na disk (save) selze (L-25 transakcnost).
void rollbackVaultEntries(TotpVault& v, const std::vector<TotpEntryInfo>& before_infos) noexcept {
    auto cur = v.listEntries();
    if (!cur.ok()) return;
    for (const auto& info : cur.value()) {
        const bool existed = std::any_of(before_infos.begin(), before_infos.end(),
                                         [&](const TotpEntryInfo& b) { return b.id == info.id; });
        if (!existed) {
            (void)v.removeEntry(info.id);
        }
    }
}

Status listCodesAtUnlocked(const TotpVault& totp, uint64_t now_sec, ap_buffer* out_json) {
    resetBuffer(out_json);
    if (out_json == nullptr) return invalidArg("out_json is NULL");

    auto entries = totp.listEntries();
    if (!entries.ok()) return entries.error();

    Json arr = Json::array();
    for (const auto& info : entries.value()) {
        auto code = totp.generateCode(info.id, now_sec);
        if (!code.ok()) return code.error();
        const uint32_t rem = info.period > 0
            ? static_cast<uint32_t>(info.period - (now_sec % info.period))
            : 0;
        arr.push_back(Json{
            {"id", toHexLower(info.id)},
            {"issuer", info.issuer},
            {"account", info.account},
            {"algorithm", totpAlgorithmName(info.algorithm)},
            {"digits", info.digits},
            {"period", info.period},
            {"code", code.value()},
            {"remaining_sec", rem},
        });
        crypto::secureZero(code.value().data(), code.value().size());
    }
    const Status st = giveJson(out_json, arr);
    for (auto& item : arr) {
        if (item.is_object() && item.contains("code") && item["code"].is_string()) {
            auto& s = item["code"].get_ref<std::string&>();
            crypto::secureZero(s.data(), s.size());
        }
    }
    return st;
}

Status finalizeMultiQrImportUnlocked(const MultiQrAssembler& assembler, TotpVault& totp,
                                     const char* qr_key_hex, const char* pin6, size_t pin6_len,
                                     ap_buffer* out_json) {
    if (pin6 == nullptr && pin6_len > 0) return invalidArg("pin6 is NULL with non-zero length");
    if (pin6 == nullptr || pin6_len == 0) return invalidArg("pin6 is empty");
    if (!totp.isUnlocked()) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    }

    auto qr_key = parseQrKeyHex(qr_key_hex);
    if (!qr_key.ok()) return qr_key.error();

    auto imported = assembler.finalize(qr_key.value().view(), std::string_view(pin6, pin6_len));
    if (!imported.ok()) return imported.error();

    auto before = totp.listEntries();
    if (!before.ok()) return before.error();

    auto stats = mergeTotpEntries(totp, imported.value());
    if (!stats.ok()) return stats.error();

    if (stats.value().added > 0) {
        if (const Status st = totp.save(); !st.ok()) {
            rollbackVaultEntries(totp, before.value());
            return st;
        }
    }

    if (out_json != nullptr) {
        return giveJson(out_json, Json{
            {"added", stats.value().added},
            {"skipped_duplicates", stats.value().skipped_duplicates},
        });
    }
    return okStatus();
}

}  // namespace

extern "C" {

uint32_t apchat_totp_api_version(void) {
    return APCHAT_TOTP_API_VERSION;
}

void apchat_totp_buffer_free(ap_buffer* buffer) {
    if (buffer == nullptr) return;
    if (buffer->data != nullptr && buffer->size != 0) {
        crypto::secureZero(buffer->data, buffer->size);
    }
    std::free(buffer->data);
    buffer->data = nullptr;
    buffer->size = 0;
}

int apchat_totp_last_error(ap_buffer* out_text) {
    if (out_text == nullptr) return AP_INVALID_ARGUMENT;
    resetBuffer(out_text);
    try {
        const std::string copy = t_last_error_totp;
        const Status st = giveText(out_text, copy);
        return st.ok() ? AP_OK : static_cast<int>(st.code);
    } catch (...) {
        return AP_INTERNAL;
    }
}

int apchat_totp_open_with_key_port(const char* vault_path, uint32_t kdf_iterations,
                                   const apchat_totp_key_port_callbacks* key_port,
                                   apchat_totp_vault** out) {
    return guardedCall([&]() -> Status {
        if (out == nullptr) return invalidArg("out is NULL");
        *out = nullptr;
        if (vault_path == nullptr || vault_path[0] == '\0') {
            return invalidArg("vault_path is empty");
        }
        VaultOptions opts;
        opts.allow_fast_kdf_for_tests = false;
        opts.allow_pin_only_for_tests = false;
        if (kdf_iterations != 0) {
            if (kdf_iterations < kMinPinKdfIterations || kdf_iterations > kMaxPinKdfIterations) {
                return invalidArg("kdf_iterations must be 0 or within [600000, 2000000]");
            }
            opts.pin_kdf_iterations = kdf_iterations;
        }
        if (key_port != nullptr) {
            if (key_port->wrap_key == nullptr || key_port->unwrap_key == nullptr) {
                return invalidArg("key_port wrap_key and unwrap_key callbacks must not be NULL");
            }
            if ((key_port->read_epoch == nullptr) != (key_port->write_epoch == nullptr)) {
                return invalidArg("key_port read_epoch and write_epoch must both be set or both be NULL");
            }
        }

        auto handle = std::make_unique<apchat_totp_vault>();
        if (key_port != nullptr) {
            handle->key_port = std::make_unique<CallbackVaultKeyPort>(*key_port);
            opts.backoff_key_port = handle->key_port.get();
        }
        handle->vault = std::make_unique<TotpVault>(std::string(vault_path), opts);
        if (handle->key_port) {
            handle->key_port->armDestroy();
        }
        *out = handle.release();
        return okStatus();
    });
}

int apchat_totp_open(const char* vault_path, uint32_t kdf_iterations, apchat_totp_vault** out) {
    return apchat_totp_open_with_key_port(vault_path, kdf_iterations, nullptr, out);
}

int apchat_totp_set_destroy_key_callback(apchat_totp_vault* vault,
                                         int32_t (*destroy_key)(void* user_data)) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr) return invalidArg("vault is NULL");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->key_port) {
            return invalidArg("vault does not use custom key_port callbacks");
        }
        vault->key_port->setDestroyKeyCallback(destroy_key);
        return okStatus();
    });
}

void apchat_totp_free(apchat_totp_vault* vault) {
    if (vault == nullptr) return;
    {
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (vault->vault) {
            vault->vault->lock();
            vault->vault.reset();
        }
        vault->key_port.reset();
    }
    delete vault;
}

int apchat_totp_reset_vault(apchat_totp_vault* vault) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr) return invalidArg("vault is NULL");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return vault->vault->resetVault();
    });
}

int apchat_totp_create_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (pin == nullptr && pin_len > 0) return invalidArg("pin is NULL with non-zero length");
        if (pin == nullptr || pin_len == 0) return invalidArg("pin is empty");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return vault->vault->createWithPin(std::string_view(pin, pin_len));
    });
}

int apchat_totp_unlock_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len, uint64_t now_ms) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (pin == nullptr && pin_len > 0) return invalidArg("pin is NULL with non-zero length");
        if (pin == nullptr || pin_len == 0) return invalidArg("pin is empty");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        // M-11: Vzdy clampovat caller_now_ms na std::max(caller_now_ms, systemNowMs()) + monotonni progresi enklavy.
        const uint64_t clamped_ms = std::max(now_ms, currentUnixTimeMs());
        return vault->vault->unlockWithPin(std::string_view(pin, pin_len), clamped_ms);
    });
}

int apchat_totp_unlock_pin_now(apchat_totp_vault* vault, const char* pin, size_t pin_len) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (pin == nullptr && pin_len > 0) return invalidArg("pin is NULL with non-zero length");
        if (pin == nullptr || pin_len == 0) return invalidArg("pin is empty");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return vault->vault->unlockWithPinNow(std::string_view(pin, pin_len));
    });
}

int apchat_totp_lock(apchat_totp_vault* vault) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr) return invalidArg("vault is NULL");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        vault->vault->lock();
        return okStatus();
    });
}

int apchat_totp_is_unlocked(const apchat_totp_vault* vault, int* out_unlocked) {
    return guardedCall([&]() -> Status {
        if (out_unlocked != nullptr) *out_unlocked = 0;
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (out_unlocked == nullptr) return invalidArg("out_unlocked is NULL");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        *out_unlocked = vault->vault->isUnlocked() ? 1 : 0;
        return okStatus();
    });
}

int apchat_totp_add_uri(apchat_totp_vault* vault, const char* otpauth_uri, size_t uri_len,
                        ap_buffer* out_entry_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_entry_json);
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (otpauth_uri == nullptr && uri_len > 0) return invalidArg("otpauth_uri is NULL with non-zero length");
        if (otpauth_uri == nullptr || uri_len == 0) return invalidArg("otpauth_uri is empty");

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");

        auto before = vault->vault->listEntries();
        if (!before.ok()) return before.error();

        auto info_res = vault->vault->importUri(std::string_view(otpauth_uri, uri_len));
        if (!info_res.ok()) return info_res.error();
        const TotpEntryInfo& info = info_res.value();

        auto after = vault->vault->listEntries();
        if (!after.ok()) return after.error();

        if (after.value().size() > before.value().size()) {
            if (const Status st = vault->vault->save(); !st.ok()) {
                (void)vault->vault->removeEntry(info.id);
                return st;
            }
        }

        if (out_entry_json != nullptr) {
            Json j{
                {"id", toHexLower(info.id)},
                {"issuer", info.issuer},
                {"account", info.account},
                {"algorithm", totpAlgorithmName(info.algorithm)},
                {"digits", info.digits},
                {"period", info.period},
            };
            return giveJson(out_entry_json, j);
        }
        return okStatus();
    });
}

int apchat_totp_remove_entry(apchat_totp_vault* vault, const char* entry_id_hex) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr) return invalidArg("vault is NULL");
        auto id = parseEntryIdHex(entry_id_hex);
        if (!id.ok()) return id.error();

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");

        auto snapshot = vault->vault->exportEntries();
        if (!snapshot.ok()) return snapshot.error();

        if (const Status st = vault->vault->removeEntry(id.value()); !st.ok()) return st;
        if (const Status st = vault->vault->save(); !st.ok()) {
            for (auto& item : snapshot.value()) {
                if (item.id == id.value()) {
                    (void)vault->vault->addEntry(std::move(item));
                    break;
                }
            }
            return st;
        }
        return okStatus();
    });
}

int apchat_totp_list_codes(const apchat_totp_vault* vault, uint64_t now_sec, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (vault == nullptr) return invalidArg("vault is NULL");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return listCodesAtUnlocked(*vault->vault, now_sec, out_json);
    });
}

int apchat_totp_list_codes_now(const apchat_totp_vault* vault, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (vault == nullptr) return invalidArg("vault is NULL");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return listCodesAtUnlocked(*vault->vault, currentUnixTimeSec(), out_json);
    });
}

int apchat_totp_verify_current_code(const apchat_totp_vault* vault, const char* entry_id_hex,
                                    const char* code6, int* out_matched) {
    return guardedCall([&]() -> Status {
        if (out_matched != nullptr) *out_matched = 0;
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (out_matched == nullptr) return invalidArg("out_matched is NULL");
        if (code6 == nullptr) return invalidArg("code6 is NULL");

        std::optional<TotpEntryId> parsed_id;
        if (entry_id_hex != nullptr && entry_id_hex[0] != '\0') {
            auto id = parseEntryIdHex(entry_id_hex);
            if (!id.ok()) return id.error();
            parsed_id = id.value();
        }

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");

        auto matched = vault->vault->verifyCurrentCode(parsed_id ? &(*parsed_id) : nullptr, std::string_view(code6));
        if (!matched.ok()) return matched.error();
        *out_matched = matched.value() ? 1 : 0;
        return okStatus();
    });
}

int apchat_totp_export_aptotp(const apchat_totp_vault* vault,
                              const char* passphrase, size_t passphrase_len,
                              ap_buffer* out_buf) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_buf);
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (passphrase == nullptr && passphrase_len > 0) return invalidArg("passphrase is NULL with non-zero length");
        if (passphrase == nullptr || passphrase_len == 0) return invalidArg("passphrase is empty");
        if (out_buf == nullptr) return invalidArg("out_buf is NULL");

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");

        auto entries = vault->vault->exportEntries();
        if (!entries.ok()) return entries.error();

        auto blob = exportAptotp(entries.value(), std::string_view(passphrase, passphrase_len));
        if (!blob.ok()) return blob.error();

        return giveBytes(out_buf, blob.value());
    });
}

int apchat_totp_import_aptotp(apchat_totp_vault* vault,
                              const uint8_t* data, size_t data_len,
                              const char* passphrase, size_t passphrase_len,
                              ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (data == nullptr && data_len > 0) return invalidArg("data is NULL with non-zero length");
        if (data == nullptr || data_len == 0) return invalidArg("data is empty");
        if (passphrase == nullptr && passphrase_len > 0) return invalidArg("passphrase is NULL with non-zero length");
        if (passphrase == nullptr || passphrase_len == 0) return invalidArg("passphrase is empty");

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        if (!vault->vault->isUnlocked()) {
            return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
        }

        auto imported = importAptotp(ByteView(data, data_len), std::string_view(passphrase, passphrase_len));
        if (!imported.ok()) return imported.error();

        auto before = vault->vault->listEntries();
        if (!before.ok()) return before.error();

        auto stats = mergeTotpEntries(*vault->vault, imported.value());
        if (!stats.ok()) return stats.error();

        if (stats.value().added > 0) {
            if (const Status st = vault->vault->save(); !st.ok()) {
                rollbackVaultEntries(*vault->vault, before.value());
                return st;
            }
        }

        if (out_json != nullptr) {
            return giveJson(out_json, Json{
                {"added", stats.value().added},
                {"skipped_duplicates", stats.value().skipped_duplicates},
            });
        }
        return okStatus();
    });
}

int apchat_totp_export_multi_qr(const apchat_totp_vault* vault,
                                const char* pin6, size_t pin6_len,
                                ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (pin6 == nullptr && pin6_len > 0) return invalidArg("pin6 is NULL with non-zero length");
        if (pin6 == nullptr || pin6_len == 0) return invalidArg("pin6 is empty");
        if (out_json == nullptr) return invalidArg("out_json is NULL");

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");

        auto entries = vault->vault->exportEntries();
        if (!entries.ok()) return entries.error();

        auto exported = exportMultiQr(entries.value(), std::string_view(pin6, pin6_len));
        if (!exported.ok()) return exported.error();

        constexpr std::string_view kPrefix = "{\"transfer_id\":\"";
        constexpr std::string_view kMid1   = "\",\"qr_key_hex\":\"";
        constexpr std::string_view kMid2   = "\",\"frames\":[";
        constexpr std::string_view kSuffix = "]}";

        const auto& qr_frames = exported.value().qr_frames;
        size_t exact_len = kPrefix.size() + 16 + kMid1.size() + 64 + kMid2.size() + kSuffix.size();
        for (size_t i = 0; i < qr_frames.size(); ++i) {
            if (i > 0) ++exact_len;
            exact_len += 2 + qr_frames[i].size();
        }

        std::string json_buf;
        json_buf.reserve(exact_len);
        json_buf.append(kPrefix);
        appendHexLower(json_buf, exported.value().transfer_id);
        json_buf.append(kMid1);
        appendHexLower(json_buf, exported.value().qr_key.view());
        json_buf.append(kMid2);
        for (size_t i = 0; i < qr_frames.size(); ++i) {
            if (i > 0) json_buf.push_back(',');
            json_buf.push_back('"');
            json_buf.append(qr_frames[i]);
            json_buf.push_back('"');
        }
        json_buf.append(kSuffix);
        assert(json_buf.size() == exact_len);

        const Status st = giveText(out_json, json_buf);
        crypto::secureZero(json_buf.data(), json_buf.size());
        return st;
    });
}

int apchat_totp_import_multi_qr(apchat_totp_vault* vault,
                                const char* const* frames, size_t frame_count,
                                const char* qr_key_hex,
                                const char* pin6, size_t pin6_len,
                                ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (frames == nullptr && frame_count > 0) return invalidArg("frames is NULL with non-zero frame_count");
        if (frames == nullptr || frame_count == 0) return invalidArg("frames is empty");
        if (frame_count > kMaxMultiQrFrames * 4) return invalidArg("frame_count exceeds limit");

        MultiQrAssembler assembler;
        for (size_t i = 0; i < frame_count; ++i) {
            if (frames[i] == nullptr) return invalidArg("frames contains NULL element");
            if (const Status st = assembler.addFrame(std::string_view(frames[i])); !st.ok()) {
                return st;
            }
        }

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return finalizeMultiQrImportUnlocked(assembler, *vault->vault, qr_key_hex, pin6, pin6_len, out_json);
    });
}

int apchat_totp_multi_qr_create(apchat_totp_multi_qr** out) {
    return guardedCall([&]() -> Status {
        if (out == nullptr) return invalidArg("out is NULL");
        *out = nullptr;
        auto handle = std::make_unique<apchat_totp_multi_qr>();
        *out = handle.release();
        return okStatus();
    });
}

void apchat_totp_multi_qr_destroy(apchat_totp_multi_qr* assembler) {
    delete assembler;
}

int apchat_totp_multi_qr_feed(apchat_totp_multi_qr* assembler,
                              const char* frame, size_t frame_len,
                              ap_buffer* out_progress_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_progress_json);
        if (assembler == nullptr) return invalidArg("assembler is NULL");
        if (frame == nullptr && frame_len > 0) return invalidArg("frame is NULL with non-zero length");
        if (frame == nullptr || frame_len == 0) return invalidArg("frame is empty");

        std::lock_guard<std::mutex> lock(assembler->mtx);
        if (const Status st = assembler->assembler.addFrame(std::string_view(frame, frame_len)); !st.ok()) {
            return st;
        }
        if (out_progress_json != nullptr) {
            return giveJson(out_progress_json, Json{
                {"received", assembler->assembler.receivedCount()},
                {"total", assembler->assembler.totalCount()},
                {"complete", assembler->assembler.isComplete()},
            });
        }
        return okStatus();
    });
}

int apchat_totp_multi_qr_finalize_import(apchat_totp_multi_qr* assembler,
                                         apchat_totp_vault* vault,
                                         const char* qr_key_hex,
                                         const char* pin6, size_t pin6_len,
                                         ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (assembler == nullptr) return invalidArg("assembler is NULL");
        if (vault == nullptr) return invalidArg("vault is NULL");

        std::scoped_lock lock(assembler->mtx, vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return finalizeMultiQrImportUnlocked(assembler->assembler, *vault->vault, qr_key_hex, pin6, pin6_len, out_json);
    });
}

int apchat_totp_generate_passphrase(ap_buffer* out_passphrase) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_passphrase);
        if (out_passphrase == nullptr) return invalidArg("out_passphrase is NULL");
        auto pass = generateExportPassphrase();
        if (!pass.ok()) return pass.error();
        const Status st = giveText(out_passphrase, pass.value());
        crypto::secureZero(pass.value().data(), pass.value().size());
        return st;
    });
}

int apchat_totp_export_entry_uri(const apchat_totp_vault* vault,
                                 const char* entry_id_hex,
                                 ap_buffer* out_uri) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_uri);
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (out_uri == nullptr) return invalidArg("out_uri is NULL");
        auto id = parseEntryIdHex(entry_id_hex);
        if (!id.ok()) return id.error();

        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");

        auto uri = vault->vault->exportEntryUri(id.value());
        if (!uri.ok()) return uri.error();
        const Status st = giveText(out_uri, uri.value());
        crypto::secureZero(uri.value().data(), uri.value().size());
        return st;
    });
}

int apchat_totp_backoff_status(const apchat_totp_vault* vault, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (vault == nullptr) return invalidArg("vault is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        std::lock_guard<std::mutex> lock(vault->mtx);
        if (!vault->vault) return invalidArg("vault is NULL");
        return giveJson(out_json, Json{
            {"failed_attempts", vault->vault->failedAttempts()},
            {"lockout_until_ms", vault->vault->lockoutUntilMs()},
        });
    });
}

}  // extern "C"
