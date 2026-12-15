// @component apchat
// @purpose   Vnitrni: cteni objektu JSON pro C API apchat s kontrolou typu a neznamych klicu (stejna pravidla jako C API knihovny).
// @depends   core, apssh_codec
// @thread    any
#pragma once

#include <ithaca/apssh/codec/text.h>
#include <ithaca/core/result.h>

#include <nlohmann/json.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace apchat::c_json {

using Json = nlohmann::json;
using ithaca::Result;
using ithaca::Status;

inline ithaca::Error invalid(const std::string& message) { return ithaca::makeError(ithaca::ErrorCode::InvalidArgument, message); }

inline std::string hexOf(std::span<const uint8_t> bytes) { return ithaca::apssh::codec::toHexLower(bytes); }

// Text JSON -> objekt. Chyba: InvalidArgument.
inline Result<Json> parseObject(const uint8_t* data, size_t size, const char* what) {
    if (data == nullptr) return invalid(std::string(what) + " is NULL");
    Json value = Json::parse(data, data + size, nullptr, false);
    if (value.is_discarded() || !value.is_object()) return invalid(std::string(what) + " is not a JSON object");
    return value;
}

class ObjectReader {
public:
    ObjectReader(const Json& value, std::string what);
    bool has(const char* key) const;
    std::string text(const char* key);
    std::string textOr(const char* key, std::string fallback);
    uint64_t    number(const char* key);
    uint64_t    numberOr(const char* key, uint64_t fallback);
    bool        booleanOr(const char* key, bool fallback);
    std::vector<uint8_t> bytes(const char* key);
    std::vector<uint8_t> bytesOr(const char* key);
    template <size_t N>
    std::array<uint8_t, N> fixed(const char* key) {
        std::array<uint8_t, N> out{};
        copyFixed(key, out.data(), N, true);
        return out;
    }
    const Json* object(const char* key);
    const Json* array(const char* key);
    void   fail(const std::string& message);
    bool   failed() const noexcept { return !error_.empty(); }
    Status finish();

private:
    const Json* take(const char* key, bool required);
    bool        copyFixed(const char* key, uint8_t* out, size_t size, bool required);

    const Json*           value_ = nullptr;
    std::string           what_;
    std::set<std::string> seen_;
    std::string           error_;
};

inline ObjectReader::ObjectReader(const Json& value, std::string what) : value_(&value), what_(std::move(what)) {
    if (!value.is_object()) fail("is not an object");
}

inline void ObjectReader::fail(const std::string& message) {
    if (error_.empty()) error_ = what_ + ": " + message;
}

inline bool ObjectReader::has(const char* key) const {
    if (!value_->is_object()) return false;
    const auto found = value_->find(key);
    return found != value_->end() && !found->is_null();
}

inline const Json* ObjectReader::take(const char* key, bool required) {
    seen_.insert(key);
    if (failed() || !value_->is_object()) return nullptr;
    const auto found = value_->find(key);
    if (found == value_->end() || found->is_null()) {
        if (required) fail(std::string("missing ") + key);
        return nullptr;
    }
    return &*found;
}

inline std::string ObjectReader::text(const char* key) {
    const Json* value = take(key, true);
    if (value == nullptr) return {};
    if (!value->is_string()) {
        fail(std::string(key) + " is not a text");
        return {};
    }
    return value->get<std::string>();
}

inline std::string ObjectReader::textOr(const char* key, std::string fallback) {
    const Json* value = take(key, false);
    if (value == nullptr) return fallback;
    if (!value->is_string()) {
        fail(std::string(key) + " is not a text");
        return fallback;
    }
    return value->get<std::string>();
}

inline uint64_t ObjectReader::number(const char* key) {
    const Json* value = take(key, true);
    if (value == nullptr) return 0;
    if (!value->is_number_unsigned()) {
        fail(std::string(key) + " is not a non-negative integer");
        return 0;
    }
    return value->get<uint64_t>();
}

inline uint64_t ObjectReader::numberOr(const char* key, uint64_t fallback) {
    const Json* value = take(key, false);
    if (value == nullptr) return fallback;
    if (!value->is_number_unsigned()) {
        fail(std::string(key) + " is not a non-negative integer");
        return fallback;
    }
    return value->get<uint64_t>();
}

inline bool ObjectReader::booleanOr(const char* key, bool fallback) {
    const Json* value = take(key, false);
    if (value == nullptr) return fallback;
    if (!value->is_boolean()) {
        fail(std::string(key) + " is not a boolean");
        return fallback;
    }
    return value->get<bool>();
}

inline std::vector<uint8_t> ObjectReader::bytes(const char* key) {
    const Json* value = take(key, true);
    if (value == nullptr) return {};
    Result<std::vector<uint8_t>> decoded = value->is_string() ? ithaca::apssh::codec::fromHex(value->get<std::string>())
                                                               : Result<std::vector<uint8_t>>(invalid("not a text"));
    if (!decoded.ok()) {
        fail(std::string(key) + " is not a hex text");
        return {};
    }
    return decoded.take();
}

inline std::vector<uint8_t> ObjectReader::bytesOr(const char* key) {
    if (!has(key)) {
        seen_.insert(key);
        return {};
    }
    return bytes(key);
}

inline bool ObjectReader::copyFixed(const char* key, uint8_t* out, size_t size, bool required) {
    if (!required && !has(key)) {
        seen_.insert(key);
        return false;
    }
    const std::vector<uint8_t> value = bytes(key);
    if (failed()) return false;
    if (value.size() != size) {
        fail(std::string(key) + " must have " + std::to_string(size) + " bytes");
        return false;
    }
    std::memcpy(out, value.data(), size);
    return true;
}

inline const Json* ObjectReader::object(const char* key) {
    const Json* value = take(key, false);
    if (value != nullptr && !value->is_object()) {
        fail(std::string(key) + " is not an object");
        return nullptr;
    }
    return value;
}

inline const Json* ObjectReader::array(const char* key) {
    const Json* value = take(key, false);
    if (value != nullptr && !value->is_array()) {
        fail(std::string(key) + " is not an array");
        return nullptr;
    }
    return value;
}

inline Status ObjectReader::finish() {
    if (!failed() && value_->is_object()) {
        for (const auto& [key, unused] : value_->items()) {
            if (seen_.count(key) == 0) {
                fail("unknown key " + key);
                break;
            }
        }
    }
    return failed() ? invalid(error_) : ithaca::okStatus();
}

}  // namespace apchat::c_json
