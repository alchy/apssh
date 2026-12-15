// @component apssh_c-tests
// @purpose   Test C API vzdaleneho pristupu proti sdilene knihovne aplikace apssh: bez SSH v sestaveni vse vraci UNSUPPORTED, jinak se kontroluji argumenty.
// @depends   apssh_c
#include <doctest.h>

#include <apssh/apssh_access_c.h>

#include <cstdint>
#include <string>

TEST_CASE("c_api: vzdaleny pristup - bez SSH v sestaveni vse vraci UNSUPPORTED, jinak se kontroluji argumenty") {
    apssh_access_service* service = reinterpret_cast<apssh_access_service*>(static_cast<uintptr_t>(1));
    apssh_buffer first{};
    apssh_buffer second{};
    apssh_buffer third{};
    const uint8_t device_id[32] = {};
    const std::string request = "{\"command\":\"echo\"}";
    const auto* request_bytes = reinterpret_cast<const uint8_t*>(request.data());
    const int32_t available = apssh_access_available();
    REQUIRE((available == 0 || available == 1));
    const int32_t expected = available == 1 ? APSSH_INVALID_ARGUMENT : APSSH_UNSUPPORTED;
    CHECK(apssh_access_service_open(nullptr, nullptr, 0, &service) == expected);
    CHECK(service == nullptr);
    const uint8_t password[] = "zkusebni-heslo";
    CHECK(apssh_access_service_open_for_tests(nullptr, nullptr, 0, password, sizeof(password) - 1, &service) == expected);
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
    apssh_buffer text{};
    REQUIRE(apssh_last_error(&text) == APSSH_OK);
    CHECK(text.size > 0);
    apssh_buffer_free(&text);
}
