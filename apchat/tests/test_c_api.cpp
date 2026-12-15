// @component apchat-tests
// @purpose   C API apchat proti sdilene knihovne apchat: id konverzaci podle uctu, ramce bez site, NULL argumenty, sluzba nad profilem, apssh_* ve stejne knihovne a vzdaleny pristup jen jako UNSUPPORTED.
// @depends   apchat
#include <doctest.h>

#include <apchat/apchat_c.h>

#include <cstring>
#include <filesystem>
#include <string>

namespace {

std::string take(apssh_buffer& buffer) {
    std::string text(reinterpret_cast<const char*>(buffer.data), buffer.size);
    apssh_buffer_free(&buffer);
    return text;
}

std::string lastError() {
    apssh_buffer buffer{};
    REQUIRE(apssh_last_error(&buffer) == APSSH_OK);
    return take(buffer);
}

const uint8_t* bytes(const std::string& text) { return reinterpret_cast<const uint8_t*>(text.data()); }

std::string hex(const apssh_buffer& buffer) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (size_t index = 0; index < buffer.size; ++index) {
        out += digits[buffer.data[index] >> 4];
        out += digits[buffer.data[index] & 15];
    }
    return out;
}

}  // namespace

TEST_CASE("apchat_c: one library with apssh_* and apchat_*, remote access unsupported") {
    CHECK(apchat_api_version() == APCHAT_API_VERSION);
    CHECK(apssh_api_version() == APSSH_API_VERSION);
    CHECK(apssh_access_available() == 0);   // apchat nema SSH
}

TEST_CASE("apchat_c: chat helpers without a network") {
    apssh_buffer id{};
    REQUIRE(apchat_conversation_id("contact", "u_0123456789abcdef0123456789abcdef", "u_fedcba9876543210fedcba9876543210", &id) == APSSH_OK);
    CHECK(hex(id) == "7fadcd5bb62d31630cee744145ca5dd8");
    apssh_buffer_free(&id);
    REQUIRE(apchat_conversation_id("self", "u_0123456789abcdef0123456789abcdef", nullptr, &id) == APSSH_OK);
    CHECK(hex(id) == "bfc329707a5b10f62001761512647d7c");
    apssh_buffer_free(&id);
    CHECK(apchat_conversation_id("self", "x", nullptr, &id) == APSSH_INVALID_ARGUMENT);
    CHECK(apchat_conversation_id("device", "u_0123456789abcdef0123456789abcdef", nullptr, &id) == APSSH_INVALID_ARGUMENT);
    CHECK(apchat_conversation_id("contact", "u_0123456789abcdef0123456789abcdef", "u_0123456789abcdef0123456789abcdef", &id) == APSSH_INVALID_ARGUMENT);

    const std::string bye = R"({"type":"bye","reason":"idle"})";
    apssh_buffer      body{};
    REQUIRE(apchat_frame_encode(bytes(bye), bye.size(), &body) == APSSH_OK);
    CHECK(hex(body) == "a264747970656362796566726561736f6e6469646c65");
    apssh_buffer json{};
    REQUIRE(apchat_frame_decode(body.data, body.size, &json) == APSSH_OK);
    CHECK(take(json) == R"({"reason":"idle","type":"bye"})");
    apssh_buffer_free(&body);
    const std::string extra = R"({"type":"bye","reason":"idle","command":"ls"})";
    CHECK(apchat_frame_encode(bytes(extra), extra.size(), &body) == APSSH_INVALID_ARGUMENT);
    const std::string sync = R"({"type":"sync","conversation_id":"ece780e5c9a96ed861ed4e8f82a783d1","kind":"contact","have":[{"origin_device_id":")" +
                             std::string(64, '1') + R"(","stream":"a1a1a1a1a1a1a1a1","seq":3}],"more":false})";
    REQUIRE(apchat_frame_encode(bytes(sync), sync.size(), &body) == APSSH_OK);
    REQUIRE(apchat_frame_decode(body.data, body.size, &json) == APSSH_OK);
    CHECK(take(json).find("\"seq\":3") != std::string::npos);
    apssh_buffer_free(&body);
    const uint8_t garbage[2] = {0xff, 0x00};
    CHECK(apchat_frame_decode(garbage, 2, &json) == APSSH_FORMAT);
    CHECK(lastError().find("decode") != std::string::npos);

    CHECK(apchat_open(nullptr, nullptr, 0, nullptr) == APSSH_INVALID_ARGUMENT);
    apchat_free(nullptr);
    int32_t handled = 7;
    const std::string connected = R"({"event":"connected","registered":true})";
    CHECK(apchat_handle_device_event(nullptr, bytes(connected), connected.size(), &handled) == APSSH_INVALID_ARGUMENT);
    CHECK(handled == 0);
}

TEST_CASE("apchat_c: chat service over a device profile") {
    const std::filesystem::path profile = std::filesystem::temp_directory_path() / "apchat-c-test";
    std::error_code             ec;
    std::filesystem::remove_all(profile, ec);
    const std::string options = R"({"profile":")" + profile.generic_string() + R"(","log":false})";
    apssh_device*     device = nullptr;
    REQUIRE(apssh_device_open(bytes(options), options.size(), &device) == APSSH_OK);
    apchat_service* chat = nullptr;
    const std::string bad = R"({"poll":1})";
    CHECK(apchat_open(device, bytes(bad), bad.size(), &chat) == APSSH_INVALID_ARGUMENT);
    REQUIRE(apchat_open(device, nullptr, 0, &chat) == APSSH_OK);
    apssh_buffer json{};
    REQUIRE(apchat_settings(chat, &json) == APSSH_OK);
    CHECK(take(json).find("\"store_open\":false") != std::string::npos);
    int32_t           handled = 7;
    const std::string connected = R"({"event":"connected","registered":true})";
    REQUIRE(apchat_handle_device_event(chat, bytes(connected), connected.size(), &handled) == APSSH_OK);
    CHECK(handled == 0);
    const std::string other = R"({"event":"account_lost"})";
    REQUIRE(apchat_handle_device_event(chat, bytes(other), other.size(), &handled) == APSSH_OK);
    CHECK(handled == 0);
    REQUIRE(apchat_set_enabled(chat, 1) == APSSH_OK);
    CHECK(std::filesystem::exists(profile / "apchat.store"));
    CHECK(apchat_set_visibility(chat, "friends") == APSSH_INVALID_ARGUMENT);
    REQUIRE(apchat_set_presence(chat, "away", nullptr) == APSSH_OK);
    REQUIRE(apchat_conversations(chat, &json) == APSSH_OK);
    CHECK(take(json) == "[]");
    REQUIRE(apchat_close(chat) == APSSH_OK);
    CHECK(apchat_wait_events(chat, 0, &json) == APSSH_IO);
    apchat_free(chat);
    apssh_device_free(device);
    std::filesystem::remove_all(profile, ec);
}
