// @component apchat_totp_c
// @purpose   Implementace izolovaneho C ABI enklavy TOTP (libapchat_totp): zadna sit, zadny ChatStoreV2, nulovani pameti pres secureZero.
// @depends   core, crypto, ap_c, apchat_totp
// @thread    any
#include <apchat/totp/totp_c.h>

#include <apchat/totp/totp.h>
#include <apchat/totp/totp_export.h>
#include <ithaca/crypto/secret_bytes.h>

#include <nlohmann/json.hpp>

#include <array>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <string>
#include <string_view>

using namespace ::ithaca;
using namespace ::apchat::totp;
using Json = nlohmann::json;

struct apchat_totp_vault {
    std::unique_ptr<TotpVault> vault;
};

struct apchat_totp_multi_qr {
    MultiQrAssembler assembler;
};

namespace {

thread_local std::string t_last_error_totp;

Error invalidArg(const std::string& msg) {
    return makeError(ErrorCode::InvalidArgument, msg);
}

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

std::string toHexLower(ByteView bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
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

Status finalizeMultiQrImportLocked(const MultiQrAssembler& assembler, apchat_totp_vault* vault,
                                   const char* qr_key_hex, const char* pin6, size_t pin6_len,
                                   ap_buffer* out_json) {
    if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
    if (pin6 == nullptr && pin6_len > 0) return invalidArg("pin6 is NULL with non-zero length");
    if (pin6 == nullptr || pin6_len == 0) return invalidArg("pin6 is empty");
    if (!vault->vault->isUnlocked()) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    }

    auto qr_key = parseQrKeyHex(qr_key_hex);
    if (!qr_key.ok()) return qr_key.error();

    auto imported = assembler.finalize(qr_key.value().view(), std::string_view(pin6, pin6_len));
    if (!imported.ok()) return imported.error();

    auto stats = mergeTotpEntries(*vault->vault, imported.value());
    if (!stats.ok()) return stats.error();

    if (const Status st = vault->vault->save(); !st.ok()) return st;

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

int apchat_totp_open(const char* vault_path, uint32_t kdf_iterations, apchat_totp_vault** out) {
    return guardedCall([&]() -> Status {
        if (out == nullptr) return invalidArg("out is NULL");
        *out = nullptr;
        if (vault_path == nullptr || vault_path[0] == '\0') {
            return invalidArg("vault_path is empty");
        }
        VaultOptions opts;
        if (kdf_iterations != 0) {
            if (kdf_iterations < kMinPinKdfIterations) {
                return invalidArg("kdf_iterations below minimum");
            }
            opts.pin_kdf_iterations = kdf_iterations;
        }
        auto handle = std::make_unique<apchat_totp_vault>();
        handle->vault = std::make_unique<TotpVault>(std::string(vault_path), opts);
        *out = handle.release();
        return okStatus();
    });
}

void apchat_totp_free(apchat_totp_vault* vault) {
    if (vault == nullptr) return;
    if (vault->vault) {
        vault->vault->lock();
    }
    delete vault;
}

int apchat_totp_create_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (pin == nullptr && pin_len > 0) return invalidArg("pin is NULL with non-zero length");
        if (pin == nullptr || pin_len == 0) return invalidArg("pin is empty");
        return vault->vault->createWithPin(std::string_view(pin, pin_len));
    });
}

int apchat_totp_unlock_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len, uint64_t now_ms) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (pin == nullptr && pin_len > 0) return invalidArg("pin is NULL with non-zero length");
        if (pin == nullptr || pin_len == 0) return invalidArg("pin is empty");
        return vault->vault->unlockWithPin(std::string_view(pin, pin_len), now_ms);
    });
}

int apchat_totp_lock(apchat_totp_vault* vault) {
    return guardedCall([&]() -> Status {
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        vault->vault->lock();
        return okStatus();
    });
}

int apchat_totp_is_unlocked(const apchat_totp_vault* vault, int* out_unlocked) {
    return guardedCall([&]() -> Status {
        if (out_unlocked != nullptr) *out_unlocked = 0;
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (out_unlocked == nullptr) return invalidArg("out_unlocked is NULL");
        *out_unlocked = vault->vault->isUnlocked() ? 1 : 0;
        return okStatus();
    });
}

int apchat_totp_add_uri(apchat_totp_vault* vault, const char* otpauth_uri, size_t uri_len,
                        ap_buffer* out_entry_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_entry_json);
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (otpauth_uri == nullptr && uri_len > 0) return invalidArg("otpauth_uri is NULL with non-zero length");
        if (otpauth_uri == nullptr || uri_len == 0) return invalidArg("otpauth_uri is empty");

        auto parsed = parseOtpAuthUri(std::string_view(otpauth_uri, uri_len));
        if (!parsed.ok()) return parsed.error();

        TotpEntry entry = parsed.take();
        const TotpEntryInfo info{entry.id, entry.issuer, entry.account,
                                 entry.algorithm, entry.digits, entry.period};

        if (const Status st = vault->vault->addEntry(std::move(entry)); !st.ok()) return st;
        if (const Status st = vault->vault->save(); !st.ok()) return st;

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
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        auto id = parseEntryIdHex(entry_id_hex);
        if (!id.ok()) return id.error();
        if (const Status st = vault->vault->removeEntry(id.value()); !st.ok()) return st;
        return vault->vault->save();
    });
}

int apchat_totp_list_codes(const apchat_totp_vault* vault, uint64_t now_sec, ap_buffer* out_json) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_json);
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");

        auto entries = vault->vault->listEntries();
        if (!entries.ok()) return entries.error();

        Json arr = Json::array();
        for (const auto& info : entries.value()) {
            auto code = vault->vault->generateCode(info.id, now_sec);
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
        return giveJson(out_json, arr);
    });
}

int apchat_totp_export_aptotp(const apchat_totp_vault* vault,
                              const char* passphrase, size_t passphrase_len,
                              ap_buffer* out_buf) {
    return guardedCall([&]() -> Status {
        resetBuffer(out_buf);
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (passphrase == nullptr && passphrase_len > 0) return invalidArg("passphrase is NULL with non-zero length");
        if (passphrase == nullptr || passphrase_len == 0) return invalidArg("passphrase is empty");
        if (out_buf == nullptr) return invalidArg("out_buf is NULL");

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
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (data == nullptr && data_len > 0) return invalidArg("data is NULL with non-zero length");
        if (data == nullptr || data_len == 0) return invalidArg("data is empty");
        if (passphrase == nullptr && passphrase_len > 0) return invalidArg("passphrase is NULL with non-zero length");
        if (passphrase == nullptr || passphrase_len == 0) return invalidArg("passphrase is empty");
        if (!vault->vault->isUnlocked()) {
            return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
        }

        auto imported = importAptotp(ByteView(data, data_len), std::string_view(passphrase, passphrase_len));
        if (!imported.ok()) return imported.error();

        auto stats = mergeTotpEntries(*vault->vault, imported.value());
        if (!stats.ok()) return stats.error();

        if (const Status st = vault->vault->save(); !st.ok()) return st;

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
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (pin6 == nullptr && pin6_len > 0) return invalidArg("pin6 is NULL with non-zero length");
        if (pin6 == nullptr || pin6_len == 0) return invalidArg("pin6 is empty");
        if (out_json == nullptr) return invalidArg("out_json is NULL");

        auto entries = vault->vault->exportEntries();
        if (!entries.ok()) return entries.error();

        auto exported = exportMultiQr(entries.value(), std::string_view(pin6, pin6_len));
        if (!exported.ok()) return exported.error();

        std::string qr_key_hex = toHexLower(exported.value().qr_key.view());
        Json frames = Json::array();
        for (const auto& f : exported.value().qr_frames) {
            frames.push_back(f);
        }
        Json out{
            {"transfer_id", toHexLower(exported.value().transfer_id)},
            {"qr_key_hex", qr_key_hex},
            {"frames", std::move(frames)},
        };
        const Status st = giveJson(out_json, out);
        crypto::secureZero(qr_key_hex.data(), qr_key_hex.size());
        if (out.contains("qr_key_hex") && out["qr_key_hex"].is_string()) {
            auto& s = out["qr_key_hex"].get_ref<std::string&>();
            crypto::secureZero(s.data(), s.size());
        }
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
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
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
        return finalizeMultiQrImportLocked(assembler, vault, qr_key_hex, pin6, pin6_len, out_json);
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
        return finalizeMultiQrImportLocked(assembler->assembler, vault, qr_key_hex, pin6, pin6_len, out_json);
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
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (out_uri == nullptr) return invalidArg("out_uri is NULL");
        auto id = parseEntryIdHex(entry_id_hex);
        if (!id.ok()) return id.error();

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
        if (vault == nullptr || !vault->vault) return invalidArg("vault is NULL");
        if (out_json == nullptr) return invalidArg("out_json is NULL");
        return giveJson(out_json, Json{
            {"failed_attempts", vault->vault->failedAttempts()},
            {"lockout_until_ms", vault->vault->lockoutUntilMs()},
        });
    });
}

}  // extern "C"
