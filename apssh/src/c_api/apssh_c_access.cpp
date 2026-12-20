// @component apssh_c
// @purpose   C API vzdaleneho pristupu (od 1.4.0): sluzba cile (apssh_access_service_*) a prikaz na jinem zarizeni (apssh_device_exec); bez SSH v sestaveni vse vraci AP_UNSUPPORTED.
// @depends   apssh_access, osauth
// @thread    any
//
// Heslo prichazi jen parametrem `password` (bajty), drzi se v crypto::SecretBytes a po jedinem
// pouziti se nuluje. Do JSON, logu ani textu chyby se nedostane.
#include <apssh/apssh_access_c.h>

#include <ithaca/ap/ap_c_extension.h>

#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>

#if defined(APSSH_WITH_SSH)
#  include <ithaca/apssh/access/remote_access.h>
#  if defined(APSSH_ENABLE_TEST_HOOKS)
#    include <ithaca/osauth/test_password_verifier.h>
#  endif
#endif

using namespace ithaca;
using namespace ithaca::apssh;
namespace ext = ithaca::ap::c_extension;
using ext::Json;
using ext::ObjectReader;
using ext::guardedCall;
using ext::hexOf;

namespace {

Error invalid(const char* message) { return makeError(ErrorCode::InvalidArgument, message); }

#if defined(APSSH_WITH_SSH)
// L-26: Sjednoceni chyby odmitnuti hesla v C API — nikdy nepropustit detailni stavy OS uctu.
Status sanitizeRemoteAuthError(Status status) {
    if (status.code == ErrorCode::VerificationFailed) {
        if (status.message == "account_locked" || status.message == "password_expired" ||
            status.message == "account_restricted") {
            status.message = "bad_password";
        }
    }
    return status;
}
#endif

}  // namespace

#if defined(APSSH_WITH_SSH)

struct apssh_access_service {
    ap_device*                          device = nullptr;
    std::unique_ptr<access::AccessService> service;
};

namespace {

template <typename Body>
int32_t onService(const apssh_access_service* handle, Body&& body) noexcept {
    return guardedCall([&]() -> Status {
        if (handle == nullptr) return invalid("service is NULL");
        return body(*handle);
    });
}

template <size_t N>
Result<std::array<uint8_t, N>> fixedArray(const uint8_t* data, size_t size, const char* what) {
    if (data == nullptr || size != N) return makeError(ErrorCode::InvalidArgument, std::string(what) + " has a wrong length");
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), data, N);
    return out;
}

Status openService(ap_device* device, const uint8_t* options_json, size_t options_size,
                   std::shared_ptr<osauth::PasswordVerifier> verifier, apssh_access_service** out_service) {
    if (out_service == nullptr) return invalid("out_service is NULL");
    *out_service = nullptr;
    if (device == nullptr) return invalid("device is NULL");
    if (options_json == nullptr && options_size != 0) return invalid("options_json is NULL");
    access::AccessService::Options options;
    options.verifier = std::move(verifier);
    if (options_json != nullptr && options_size != 0) {
        const Result<Json> parsed = ext::parseObject(std::span<const uint8_t>(options_json, options_size), "options");
        if (!parsed.ok()) return parsed.error();
        ObjectReader reader(parsed.value(), "options");
        options.allow_exec = reader.booleanOr("allow_exec", false);
        const uint64_t failure_delay_ms = reader.numberOr("failure_delay_ms", 1000);
        const uint64_t max_failures = reader.numberOr("max_failures", 3);
        const uint64_t block_seconds = reader.numberOr("block_seconds", 900);
        const uint64_t max_connections = reader.numberOr("max_connections", 16);
        const Status status = reader.finish();
        if (!status.ok()) return status;
        if (failure_delay_ms > 60000 || max_failures < 1 || max_failures > 100 || block_seconds < 1 ||
            block_seconds > 86400 || max_connections < 1 || max_connections > 256) {
            return invalid("options are out of range");
        }
        options.failure_delay_ms = static_cast<int>(failure_delay_ms);
        options.limits.max_failures = static_cast<int>(max_failures);
        options.limits.block_ms = block_seconds * 1000ull;
        options.max_connections = static_cast<size_t>(max_connections);
    }
    Result<std::unique_ptr<access::AccessService>> opened = access::AccessService::open(*ext::deviceOf(device), std::move(options));
    if (!opened.ok()) return opened.error();
    auto handle = std::make_unique<apssh_access_service>();
    handle->device = device;
    handle->service = opened.take();
    *out_service = handle.release();
    return okStatus();
}

}  // namespace

extern "C" {

int32_t apssh_access_available(void) { return 1; }

int32_t apssh_access_service_open(ap_device* device, const uint8_t* options_json, size_t options_size,
                                  apssh_access_service** out_service) {
    return guardedCall([&]() -> Status { return openService(device, options_json, options_size, nullptr, out_service); });
}

int32_t apssh_access_service_open_for_tests(ap_device* device, const uint8_t* options_json, size_t options_size,
                                            const uint8_t* test_password, size_t test_password_size,
                                            apssh_access_service** out_service) {
#if defined(APSSH_ENABLE_TEST_HOOKS)
    return guardedCall([&]() -> Status {
        if (out_service != nullptr) *out_service = nullptr;
        if (test_password == nullptr || test_password_size < 8) return invalid("test_password must have at least 8 bytes");
        const std::string expected(reinterpret_cast<const char*>(test_password), test_password_size);
        return openService(device, options_json, options_size, std::make_shared<osauth::TestPasswordVerifier>(expected), out_service);
    });
#else
    (void)device;
    (void)options_json;
    (void)options_size;
    (void)test_password;
    (void)test_password_size;
    if (out_service != nullptr) *out_service = nullptr;
    return guardedCall([]() -> Status {
        return makeError(ErrorCode::Unsupported, "test hooks are disabled in production builds");
    });
#endif
}

void apssh_access_service_free(apssh_access_service* service) {
    try {
        delete service;
    } catch (...) {
    }
}

int32_t apssh_access_service_info(const apssh_access_service* service, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onService(service, [&](const apssh_access_service& handle) -> Status {
        const access::AccessService::Info info = handle.service->info();
        return ext::giveJson(out_json, Json{{"account", info.account},
                                              {"host_key_fingerprint", info.host_key_fingerprint},
                                              {"allow_exec", info.allow_exec},
                                              {"verifier", info.verifier},
                                              {"verifier_available", info.verifier_available},
                                              {"verifier_test_only", info.verifier_test_only},
                                              {"connections", info.connections}});
    });
}

int32_t apssh_access_service_set_allow_exec(apssh_access_service* service, int32_t allow) {
    return onService(service, [&](const apssh_access_service& handle) -> Status {
        handle.service->setAllowExec(allow != 0);
        return okStatus();
    });
}

int32_t apssh_access_service_accept(apssh_access_service* service, const uint8_t* session_id, size_t size) {
    return onService(service, [&](const apssh_access_service& handle) -> Status {
        const Result<ap::control::Id16> id = fixedArray<16>(session_id, size, "session_id");
        if (!id.ok()) return id.error();
        // Jina aplikace nez "apssh" se neprijima (a zadost zustava cekat na rozhodnuti volajiciho).
        bool found = false;
        for (const ap::device::IncomingSession& incoming : ext::deviceOf(handle.device)->pendingIncoming()) {
            if (incoming.session_id != id.value()) continue;
            if (incoming.application != access::kApplication) return invalid("the session is not a remote access session");
            found = true;
        }
        if (!found) return makeError(ErrorCode::NotFound, "no such incoming session");
        Result<std::unique_ptr<ap::device::Session>> accepted = ext::deviceOf(handle.device)->acceptIncoming(id.value());
        if (!accepted.ok()) return accepted.error();
        return handle.service->serve(accepted.take());
    });
}

int32_t apssh_access_service_grants(const apssh_access_service* service, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return onService(service, [&](const apssh_access_service& handle) -> Status {
        Json list = Json::array();
        for (const access::AccessService::Grant& grant : handle.service->grants()) {
            list.push_back(Json{{"device_id", hexOf(grant.device_id)},
                                {"granted_at_ms", grant.granted_at_ms},
                                {"last_used_at_ms", grant.last_used_at_ms}});
        }
        return ext::giveJson(out_json, list);
    });
}

int32_t apssh_access_service_revoke(apssh_access_service* service, const uint8_t* device_id, size_t size) {
    return onService(service, [&](const apssh_access_service& handle) -> Status {
        const Result<ap::secure::DeviceId> id = fixedArray<32>(device_id, size, "device_id");
        if (!id.ok()) return id.error();
        if (!handle.service->revoke(id.value())) return makeError(ErrorCode::NotFound, "the device has no access grant");
        return okStatus();
    });
}

int32_t apssh_access_service_revoke_all(apssh_access_service* service, int32_t* out_count) {
    if (out_count != nullptr) *out_count = 0;
    return onService(service, [&](const apssh_access_service& handle) -> Status {
        const size_t count = handle.service->revokeAll();
        if (out_count != nullptr) *out_count = static_cast<int32_t>(count);
        return okStatus();
    });
}

int32_t apssh_device_exec(ap_device* device, const uint8_t* device_id, size_t size, const uint8_t* request_json,
                          size_t request_size, const uint8_t* input, size_t input_size, const uint8_t* password,
                          size_t password_size, ap_buffer* out_result_json, ap_buffer* out_stdout,
                          ap_buffer* out_stderr) {
    ext::resetBuffer(out_result_json);
    ext::resetBuffer(out_stdout);
    ext::resetBuffer(out_stderr);
    return guardedCall([&]() -> Status {
        if (device == nullptr) return invalid("device is NULL");
        if (out_result_json == nullptr || out_stdout == nullptr || out_stderr == nullptr) return invalid("an output buffer is NULL");
        if (request_json == nullptr) return invalid("request_json is NULL");
        if (input == nullptr && input_size != 0) return invalid("input is NULL");
        if (password == nullptr && password_size != 0) return invalid("password is NULL");
        const Result<ap::secure::DeviceId> target = fixedArray<32>(device_id, size, "device_id");
        if (!target.ok()) return target.error();
        const Result<Json> parsed = ext::parseObject(std::span<const uint8_t>(request_json, request_size), "request");
        if (!parsed.ok()) return parsed.error();
        ObjectReader reader(parsed.value(), "request");
        ssh::ExecRequest request;
        access::ConnectOptions options;
        request.command = reader.text("command");
        const uint64_t timeout_ms = reader.numberOr("timeout_ms", 0);
        const uint64_t connect_timeout_ms = reader.numberOr("connect_timeout_ms", 30000);
        const uint64_t max_output_bytes = reader.numberOr("max_output_bytes", static_cast<uint64_t>(ssh::kDefaultMaxOutputBytes));
        const Status read = reader.finish();
        if (!read.ok()) return read;
        if (request.command.empty() || request.command.find('\0') != std::string::npos) return invalid("command is empty or contains a NUL");
        constexpr uint64_t kMaxInt = static_cast<uint64_t>(std::numeric_limits<int>::max());
        if (timeout_ms > kMaxInt || connect_timeout_ms == 0 || connect_timeout_ms > kMaxInt) return invalid("a timeout is out of range");
        if (max_output_bytes > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) return invalid("max_output_bytes is out of range");
        request.timeout_ms = static_cast<int>(timeout_ms);
        options.timeout_ms = static_cast<int>(connect_timeout_ms);
        request.max_output_bytes = static_cast<size_t>(max_output_bytes);
        if (input_size != 0) request.input.assign(input, input + input_size);
        if (password != nullptr) {
            // Jedina kopie hesla; pri prvnim dotazu cile se vyda a zahodi. Jedno volani = jeden pokus.
            auto secret = std::make_shared<std::optional<crypto::SecretBytes>>(crypto::SecretBytes(crypto::ByteView(password, password_size)));
            options.max_password_attempts = 1;
            options.password = [secret](const ssh::PasswordRequest&) -> std::optional<crypto::SecretBytes> {
                std::optional<crypto::SecretBytes> out = std::move(*secret);
                secret->reset();
                return out;
            };
        }
        Result<access::ExecOutcome> done = access::exec(*ext::deviceOf(device), target.value(), request, options);
        if (!done.ok()) return sanitizeRemoteAuthError(done.error());
        const access::ExecOutcome& outcome = done.value();
        Json result = {{"exit_status", nullptr},
                       {"exit_signal", outcome.result.exit_signal},
                       {"used_password", outcome.used_password},
                       {"output_truncated", outcome.result.output_truncated},
                       {"host_key_fingerprint", outcome.host_key_fingerprint}};
        if (outcome.result.exit_status >= 0) result["exit_status"] = outcome.result.exit_status;
        Status given = ext::giveBytes(out_stdout, outcome.result.output.data(), outcome.result.output.size());
        if (given.ok()) given = ext::giveBytes(out_stderr, outcome.result.error_output.data(), outcome.result.error_output.size());
        if (given.ok()) given = ext::giveJson(out_result_json, result);
        return given;
    });
}

int32_t apssh_device_end_access(ap_device* device, const uint8_t* device_id, size_t size, int32_t timeout_ms) {
    return guardedCall([&]() -> Status {
        if (device == nullptr) return invalid("device is NULL");
        if (timeout_ms <= 0) return invalid("timeout_ms must be positive");
        const Result<ap::secure::DeviceId> target = fixedArray<32>(device_id, size, "device_id");
        if (!target.ok()) return target.error();
        return sanitizeRemoteAuthError(access::endAccess(*ext::deviceOf(device), target.value(), timeout_ms));
    });
}

}  // extern "C"

#else  // sestaveni bez SSH

struct apssh_access_service {};

namespace {

int32_t unsupported() noexcept {
    return guardedCall([]() -> Status {
        return makeError(ErrorCode::Unsupported, "this build of the library has no remote access (APSSH_WITH_SSH is off)");
    });
}

}  // namespace

extern "C" {

int32_t apssh_access_available(void) { return 0; }

int32_t apssh_access_service_open(ap_device*, const uint8_t*, size_t, apssh_access_service** out_service) {
    if (out_service != nullptr) *out_service = nullptr;
    return unsupported();
}

int32_t apssh_access_service_open_for_tests(ap_device*, const uint8_t*, size_t, const uint8_t*, size_t,
                                            apssh_access_service** out_service) {
    if (out_service != nullptr) *out_service = nullptr;
    return unsupported();
}

void apssh_access_service_free(apssh_access_service*) {}

int32_t apssh_access_service_info(const apssh_access_service*, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return unsupported();
}

int32_t apssh_access_service_set_allow_exec(apssh_access_service*, int32_t) { return unsupported(); }

int32_t apssh_access_service_accept(apssh_access_service*, const uint8_t*, size_t) { return unsupported(); }

int32_t apssh_access_service_grants(const apssh_access_service*, ap_buffer* out_json) {
    ext::resetBuffer(out_json);
    return unsupported();
}

int32_t apssh_access_service_revoke(apssh_access_service*, const uint8_t*, size_t) { return unsupported(); }

int32_t apssh_access_service_revoke_all(apssh_access_service*, int32_t* out_count) {
    if (out_count != nullptr) *out_count = 0;
    return unsupported();
}

int32_t apssh_device_exec(ap_device*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*,
                          size_t, ap_buffer* out_result_json, ap_buffer* out_stdout, ap_buffer* out_stderr) {
    ext::resetBuffer(out_result_json);
    ext::resetBuffer(out_stdout);
    ext::resetBuffer(out_stderr);
    return unsupported();
}

int32_t apssh_device_end_access(ap_device*, const uint8_t*, size_t, int32_t) { return unsupported(); }

}  // extern "C"

#endif
