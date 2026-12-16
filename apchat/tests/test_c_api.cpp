// @component apchat-tests
// @purpose   C API apchat proti sdilene knihovne apchat: id konverzaci podle uctu, ramce bez site, NULL argumenty, sluzba nad profilem, ap_* ve stejne knihovne.
// @depends   apchat
#include <doctest.h>

#include <apchat/apchat_c.h>

#include <cstring>
#include <filesystem>
#include <string>

namespace {

std::string take(ap_buffer& buffer) {
    std::string text(reinterpret_cast<const char*>(buffer.data), buffer.size);
    ap_buffer_free(&buffer);
    return text;
}

std::string lastError() {
    ap_buffer buffer{};
    REQUIRE(ap_last_error(&buffer) == AP_OK);
    return take(buffer);
}

const uint8_t* bytes(const std::string& text) { return reinterpret_cast<const uint8_t*>(text.data()); }

std::string hex(const ap_buffer& buffer) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (size_t index = 0; index < buffer.size; ++index) {
        out += digits[buffer.data[index] >> 4];
        out += digits[buffer.data[index] & 15];
    }
    return out;
}

}  // namespace

TEST_CASE("apchat_c: one library with ap_* and apchat_*") {
    CHECK(apchat_api_version() == APCHAT_API_VERSION);
    CHECK(ap_api_version() == AP_API_VERSION);
}

TEST_CASE("apchat_c: chat helpers without a network") {
    ap_buffer id{};
    REQUIRE(apchat_conversation_id("contact", "8573f886509fb3dfa795f6fc4c2ae9904fcd5f65490e0b5666293143c32ddb18", "6c06251b8d4f6b38e0978c6e4ebe2352238de7b3f5c590b968c9b485f5a8dcb5", &id) == AP_OK);
    CHECK(hex(id) == "a91d74f7febd24e2a87bf10ef0c232fc");
    ap_buffer_free(&id);
    REQUIRE(apchat_conversation_id("self", "u_0123456789abcdef0123456789abcdef", nullptr, &id) == AP_OK);
    CHECK(hex(id) == "bfc329707a5b10f62001761512647d7c");
    ap_buffer_free(&id);
    CHECK(apchat_conversation_id("self", "x", nullptr, &id) == AP_INVALID_ARGUMENT);
    CHECK(apchat_conversation_id("device", "u_0123456789abcdef0123456789abcdef", nullptr, &id) == AP_INVALID_ARGUMENT);
    CHECK(apchat_conversation_id("contact", "u_0123456789abcdef0123456789abcdef", "u_fedcba9876543210fedcba9876543210", &id) == AP_INVALID_ARGUMENT);   // user_id neni otisk
    CHECK(apchat_conversation_id("contact", "8573f886509fb3dfa795f6fc4c2ae9904fcd5f65490e0b5666293143c32ddb18", "8573f886509fb3dfa795f6fc4c2ae9904fcd5f65490e0b5666293143c32ddb18", &id) == AP_INVALID_ARGUMENT);

    const std::string bye = R"({"type":"bye","reason":"idle"})";
    ap_buffer      body{};
    REQUIRE(apchat_frame_encode(bytes(bye), bye.size(), &body) == AP_OK);
    CHECK(hex(body) == "a264747970656362796566726561736f6e6469646c65");
    ap_buffer json{};
    REQUIRE(apchat_frame_decode(body.data, body.size, &json) == AP_OK);
    CHECK(take(json) == R"({"reason":"idle","type":"bye"})");
    ap_buffer_free(&body);
    const std::string extra = R"({"type":"bye","reason":"idle","command":"ls"})";
    CHECK(apchat_frame_encode(bytes(extra), extra.size(), &body) == AP_INVALID_ARGUMENT);
    const std::string sync = R"({"type":"sync","conversation_id":"ece780e5c9a96ed861ed4e8f82a783d1","kind":"contact","have":[{"origin_device_id":")" +
                             std::string(64, '1') + R"(","stream":"a1a1a1a1a1a1a1a1","seq":3}],"more":false})";
    REQUIRE(apchat_frame_encode(bytes(sync), sync.size(), &body) == AP_OK);
    REQUIRE(apchat_frame_decode(body.data, body.size, &json) == AP_OK);
    CHECK(take(json).find("\"seq\":3") != std::string::npos);
    ap_buffer_free(&body);
    const uint8_t garbage[2] = {0xff, 0x00};
    CHECK(apchat_frame_decode(garbage, 2, &json) == AP_FORMAT);
    CHECK(lastError().find("decode") != std::string::npos);

    CHECK(apchat_open(nullptr, nullptr, 0, nullptr) == AP_INVALID_ARGUMENT);
    apchat_free(nullptr);
    int32_t handled = 7;
    const std::string connected = R"({"event":"connected","registered":true})";
    CHECK(apchat_handle_device_event(nullptr, bytes(connected), connected.size(), &handled) == AP_INVALID_ARGUMENT);
    CHECK(handled == 0);
}

TEST_CASE("apchat_c: chat service over a device profile") {
    const std::filesystem::path profile = std::filesystem::temp_directory_path() / "apchat-c-test";
    std::error_code             ec;
    std::filesystem::remove_all(profile, ec);
    const std::string options = R"({"profile":")" + profile.generic_string() + R"(","log":false})";
    ap_device*     device = nullptr;
    REQUIRE(ap_device_open(bytes(options), options.size(), &device) == AP_OK);
    apchat_service* chat = nullptr;
    const std::string bad = R"({"poll":1})";
    CHECK(apchat_open(device, bytes(bad), bad.size(), &chat) == AP_INVALID_ARGUMENT);
    REQUIRE(apchat_open(device, nullptr, 0, &chat) == AP_OK);
    ap_buffer json{};
    REQUIRE(apchat_settings(chat, &json) == AP_OK);
    CHECK(take(json).find("\"store_open\":false") != std::string::npos);
    int32_t           handled = 7;
    const std::string connected = R"({"event":"connected","registered":true})";
    REQUIRE(apchat_handle_device_event(chat, bytes(connected), connected.size(), &handled) == AP_OK);
    CHECK(handled == 0);
    const std::string other = R"({"event":"account_lost"})";
    REQUIRE(apchat_handle_device_event(chat, bytes(other), other.size(), &handled) == AP_OK);
    CHECK(handled == 0);
    REQUIRE(apchat_set_enabled(chat, 1) == AP_OK);
    CHECK(std::filesystem::exists(profile / "apchat.store"));
    CHECK(apchat_set_visibility(chat, "friends") == AP_INVALID_ARGUMENT);
    REQUIRE(apchat_set_presence(chat, "away", nullptr) == AP_OK);
    REQUIRE(apchat_conversations(chat, &json) == AP_OK);
    CHECK(take(json) == "[]");
    REQUIRE(apchat_close(chat) == AP_OK);
    CHECK(apchat_wait_events(chat, 0, &json) == AP_IO);
    apchat_free(chat);
    ap_device_free(device);
    std::filesystem::remove_all(profile, ec);
}

TEST_CASE("apchat_c: contact functions refuse a NULL service and the message catalog is complete") {
    ap_buffer out{};
    CHECK(apchat_invitation_create(nullptr) == AP_INVALID_ARGUMENT);
    CHECK(apchat_invitation_approve(nullptr, "Bob", 1, 0) == AP_INVALID_ARGUMENT);
    CHECK(apchat_invite_enter(nullptr, "x") == AP_INVALID_ARGUMENT);
    CHECK(apchat_contacts(nullptr, &out) == AP_INVALID_ARGUMENT);
    CHECK(apchat_contact_remove(nullptr, "x") == AP_INVALID_ARGUMENT);
    CHECK(apchat_wipe_notes(nullptr) == AP_INVALID_ARGUMENT);
    CHECK(apchat_replacement(nullptr, &out) == AP_INVALID_ARGUMENT);
    REQUIRE(apchat_message_catalog(&out) == AP_OK);
    const std::string catalog = take(out);
    for (const char* code : {"code_typo", "invite_invalid", "peer_offline", "invite_rejected", "five_minutes", "approval_expired", "corrupted",
                             "blocked_requester", "already_contact", "own_account", "device_overlap", "foreign_realm", "key_changed", "contact_limit",
                             "replacement_locked"}) {
        CAPTURE(code);
        CHECK(catalog.find(std::string("\"code\":\"") + code + "\"") != std::string::npos);
    }
    CHECK(catalog.find("\"cs\":\"") != std::string::npos);
}
