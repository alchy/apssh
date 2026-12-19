// @component apchat_totp-tests
// @purpose   Unit testy fyzicky oddeleneho C ABI enklavy TOTP (totp_c.h): vytvoreni PINem, odemceni, add_uri, list_codes, remove_entry, lock a NULL kontroly.
// @depends   ap_c, apchat_totp_c
// @thread    test
#include <apchat/totp/totp_c.h>

#include <doctest.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;
using Json = nlohmann::json;

namespace {

std::atomic<uint64_t> g_totp_capi_seq{1};

struct TempDir {
    fs::path path;
    TempDir() {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const uint64_t id = g_totp_capi_seq.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() / ("apchat_totp_capi_test_" + std::to_string(now) + "_" + std::to_string(id));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

Json parseBuf(const ap_buffer& buf) {
    REQUIRE(buf.data != nullptr);
    REQUIRE(buf.size > 0);
    return Json::parse(reinterpret_cast<const char*>(buf.data),
                       reinterpret_cast<const char*>(buf.data) + buf.size);
}

}  // namespace

TEST_CASE("totp_c_api: izolovany zivotni cyklus trezoru, add_uri, list_codes, remove_entry, lock a NULL kontroly") {
    CHECK(apchat_totp_api_version() == APCHAT_TOTP_API_VERSION);
    CHECK(APCHAT_TOTP_API_VERSION == 20000);

    TempDir tmp;
    const std::string vault_path = (tmp.path / "apchat.totp.vault").string();

    apchat_totp_vault* vault = nullptr;
    // Pro rychlost unit testu 2000 PBKDF2 iteraci (v produkci 0 -> 600 000).
    REQUIRE(apchat_totp_open(vault_path.c_str(), 2000, &vault) == AP_OK);
    REQUIRE(vault != nullptr);

    // NULL kontroly (NULL, size > 0) -> AP_INVALID_ARGUMENT.
    CHECK(apchat_totp_create_pin(vault, nullptr, 6) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_unlock_pin(vault, nullptr, 6, 1000) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_add_uri(vault, nullptr, 10, nullptr) == AP_INVALID_ARGUMENT);

    // Vytvoreni trezoru PINem.
    const std::string pin = "246810";
    REQUIRE(apchat_totp_create_pin(vault, pin.data(), pin.size()) == AP_OK);

    int unlocked = 0;
    REQUIRE(apchat_totp_is_unlocked(vault, &unlocked) == AP_OK);
    CHECK(unlocked == 1);

    // Zamceni a overeni, ze zamceny trezor vraci chybu.
    REQUIRE(apchat_totp_lock(vault) == AP_OK);
    REQUIRE(apchat_totp_is_unlocked(vault, &unlocked) == AP_OK);
    CHECK(unlocked == 0);

    ap_buffer buf{nullptr, 0};
    CHECK(apchat_totp_list_codes(vault, 59, &buf) == AP_VERIFICATION_FAILED);
    CHECK(buf.data == nullptr);

    // Odemceni spravnym PINem.
    REQUIRE(apchat_totp_unlock_pin(vault, pin.data(), pin.size(), 10000) == AP_OK);
    REQUIRE(apchat_totp_is_unlocked(vault, &unlocked) == AP_OK);
    CHECK(unlocked == 1);

    // Pridani RFC 6238 SHA-1 polozky (secret = "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ).
    const std::string uri =
        "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=8&period=30";
    REQUIRE(apchat_totp_add_uri(vault, uri.data(), uri.size(), &buf) == AP_OK);
    const Json added = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    CHECK(added["issuer"].get<std::string>() == "Example");
    CHECK(added["account"].get<std::string>() == "alice@example.com");
    const std::string entry_id = added["id"].get<std::string>();
    CHECK(entry_id.size() == 32);

    // Vypis kodu pro cas 59 s -> RFC 6238 ocekava "94287082", remaining_sec = 1.
    REQUIRE(apchat_totp_list_codes(vault, 59, &buf) == AP_OK);
    const Json codes = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    REQUIRE(codes.is_array());
    REQUIRE(codes.size() == 1);
    CHECK(codes[0]["id"].get<std::string>() == entry_id);
    CHECK(codes[0]["code"].get<std::string>() == "94287082");
    CHECK(codes[0]["remaining_sec"].get<uint32_t>() == 1);

    // Odebrani polozky.
    REQUIRE(apchat_totp_remove_entry(vault, entry_id.c_str()) == AP_OK);
    REQUIRE(apchat_totp_list_codes(vault, 59, &buf) == AP_OK);
    const Json empty_codes = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    REQUIRE(empty_codes.is_array());
    CHECK(empty_codes.empty());

    // Zamceni -> list_codes musi znovu selhat.
    REQUIRE(apchat_totp_lock(vault) == AP_OK);
    CHECK(apchat_totp_list_codes(vault, 59, &buf) == AP_VERIFICATION_FAILED);

    apchat_totp_free(vault);
}
