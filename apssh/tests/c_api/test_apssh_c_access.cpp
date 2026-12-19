// @component apssh_c-tests
// @purpose   Test C API vzdaleneho pristupu proti sdilene knihovne aplikace apssh: bez SSH v sestaveni vse vraci UNSUPPORTED, jinak se kontroluji argumenty.
// @depends   apssh_c
#include <doctest.h>

#include <apssh/apssh_access_c.h>

#include <cstdint>
#include <filesystem>
#include <string>

TEST_CASE("c_api: vzdaleny pristup - bez SSH v sestaveni vse vraci UNSUPPORTED, jinak se kontroluji argumenty") {
    apssh_access_service* service = reinterpret_cast<apssh_access_service*>(static_cast<uintptr_t>(1));
    ap_buffer first{};
    ap_buffer second{};
    ap_buffer third{};
    const uint8_t device_id[32] = {};
    const std::string request = "{\"command\":\"echo\"}";
    const auto* request_bytes = reinterpret_cast<const uint8_t*>(request.data());
    const int32_t available = apssh_access_available();
    REQUIRE((available == 0 || available == 1));
    const int32_t expected = available == 1 ? AP_INVALID_ARGUMENT : AP_UNSUPPORTED;
    CHECK(apssh_access_service_open(nullptr, nullptr, 0, &service) == expected);
    CHECK(service == nullptr);
    const uint8_t password[] = "zkusebni-heslo";
#if defined(APSSH_ENABLE_TEST_HOOKS)
    const int32_t expected_for_tests = expected;
#else
    const int32_t expected_for_tests = AP_UNSUPPORTED;
#endif
    CHECK(apssh_access_service_open_for_tests(nullptr, nullptr, 0, password, sizeof(password) - 1, &service) == expected_for_tests);
    CHECK(service == nullptr);
    CHECK(apssh_access_service_info(nullptr, &first) == expected);
    CHECK(apssh_access_service_set_allow_exec(nullptr, 1) == expected);
    CHECK(apssh_access_service_accept(nullptr, device_id, 16) == expected);
    CHECK(apssh_access_service_grants(nullptr, &first) == expected);
    CHECK(apssh_access_service_revoke(nullptr, device_id, 32) == expected);
    int32_t count = 7;
    CHECK(apssh_access_service_revoke_all(nullptr, &count) == expected);
    CHECK(count == 0);
    CHECK(apssh_device_exec(nullptr, device_id, 32, request_bytes, request.size(), nullptr, 0, nullptr, 0, &first, &second, &third) == expected);
    CHECK(apssh_device_end_access(nullptr, device_id, 32, 1000) == expected);
    CHECK(first.data == nullptr);
    apssh_access_service_free(nullptr);
    // Text chyby rika, proc to nejde.
    ap_buffer text{};
    REQUIRE(ap_last_error(&text) == AP_OK);
    CHECK(text.size > 0);
    ap_buffer_free(&text);
}

TEST_CASE("c_api: NULL kontrola a meze voleb v apssh_access_service_open a apssh_device_exec") {
    if (apssh_access_available() != 1) return;
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / "apssh_c_access_bounds_test";
    std::error_code ignored;
    std::filesystem::remove_all(dir, ignored);
    std::filesystem::create_directories(dir, ignored);

    const std::string dev_opts = "{\"profile\":\"" + dir.generic_string() + "\"}";
    ap_device* device = nullptr;
    REQUIRE(ap_device_open(reinterpret_cast<const uint8_t*>(dev_opts.data()), dev_opts.size(), &device) == AP_OK);
    REQUIRE(device != nullptr);

    apssh_access_service* service = nullptr;
    // (nullptr, size > 0) pro options_json musi vratit AP_INVALID_ARGUMENT.
    CHECK(apssh_access_service_open(device, nullptr, 10, &service) == AP_INVALID_ARGUMENT);
    CHECK(service == nullptr);
    // block_seconds > 86400 (ochrana proti overflow * 1000).
    const std::string bad_block = "{\"block_seconds\":86401}";
    CHECK(apssh_access_service_open(device, reinterpret_cast<const uint8_t*>(bad_block.data()), bad_block.size(), &service) == AP_INVALID_ARGUMENT);
    // block_seconds obrovsky (overflow 64bit * 1000).
    const std::string huge_block = "{\"block_seconds\":18446744073709551}";
    CHECK(apssh_access_service_open(device, reinterpret_cast<const uint8_t*>(huge_block.data()), huge_block.size(), &service) == AP_INVALID_ARGUMENT);
    // max_connections > 256.
    const std::string bad_conn = "{\"max_connections\":257}";
    CHECK(apssh_access_service_open(device, reinterpret_cast<const uint8_t*>(bad_conn.data()), bad_conn.size(), &service) == AP_INVALID_ARGUMENT);

    // (nullptr, size > 0) pro request_json v apssh_device_exec.
    const uint8_t target[32] = {};
    ap_buffer r{};
    ap_buffer out{};
    ap_buffer err{};
    CHECK(apssh_device_exec(device, target, 32, nullptr, 10, nullptr, 0, nullptr, 0, &r, &out, &err) == AP_INVALID_ARGUMENT);
    // Preteceni int u timeout_ms (napr. 4294967296 by po static_cast<int> bylo 0).
    const std::string overflow_timeout = "{\"command\":\"echo\",\"timeout_ms\":4294967296}";
    CHECK(apssh_device_exec(device, target, 32, reinterpret_cast<const uint8_t*>(overflow_timeout.data()),
                            overflow_timeout.size(), nullptr, 0, nullptr, 0, &r, &out, &err) == AP_INVALID_ARGUMENT);
    const std::string overflow_connect = "{\"command\":\"echo\",\"connect_timeout_ms\":4294967297}";
    CHECK(apssh_device_exec(device, target, 32, reinterpret_cast<const uint8_t*>(overflow_connect.data()),
                            overflow_connect.size(), nullptr, 0, nullptr, 0, &r, &out, &err) == AP_INVALID_ARGUMENT);

    ap_device_free(device);
    std::filesystem::remove_all(dir, ignored);
}
