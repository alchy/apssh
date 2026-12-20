// @component apchat_totp-tests
// @purpose   Unit testy fyzicky oddeleneho C ABI enklavy TOTP (totp_c.h): PlatformVaultKeyPort, M-11/M-12, L-23/L-25, thread-safety.
// @depends   ap_c, apchat_totp_c
// @thread    test
#include <apchat/totp/totp_c.h>

#include <doctest.h>
#include <nlohmann/json.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using Json = nlohmann::json;

namespace {

std::atomic<uint64_t> g_totp_capi_seq{1};

struct TempDir {
    fs::path                 path;
    std::vector<std::string> tracked_vaults;

    TempDir() {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const uint64_t id = g_totp_capi_seq.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() / ("apchat_totp_capi_test_" + std::to_string(now) + "_" + std::to_string(id));
        fs::create_directories(path);
    }

    std::string vaultPath(std::string_view filename) {
        std::string full = (path / filename).string();
        tracked_vaults.push_back(full);
        return full;
    }

    ~TempDir() {
        // Garantuje NULA zanechanych polozek v macOS Keychain / DPAPI / Linux keyring po dobehu testu.
        for (const auto& vp : tracked_vaults) {
            apchat_totp_vault* cleanup_v = nullptr;
            if (apchat_totp_open(vp.c_str(), 0, &cleanup_v) == AP_OK && cleanup_v != nullptr) {
                (void)apchat_totp_reset_vault(cleanup_v);
                apchat_totp_free(cleanup_v);
            }
        }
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

std::vector<uint8_t> readRawFile(const fs::path& p) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    REQUIRE(in.is_open());
    const auto sz = in.tellg();
    in.seekg(0);
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    if (sz > 0) in.read(reinterpret_cast<char*>(raw.data()), sz);
    return raw;
}

void writeRawFile(const fs::path& p, const std::vector<uint8_t>& raw) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    REQUIRE(out.is_open());
    out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    out.close();
}

struct MockCKeyPortState {
    std::array<uint8_t, 32> mask{};
    uint64_t                epoch             = 0;
    int                     destroy_count     = 0;
    int                     destroy_key_count = 0;
    int                     wrap_count        = 0;
    int                     unwrap_count      = 0;

    MockCKeyPortState() {
        for (size_t i = 0; i < 32; ++i) mask[i] = static_cast<uint8_t>(0xA5u ^ (i * 13u));
    }
};

int32_t mockWrapKey(void* user_data, const uint8_t* plain_key, size_t plain_len,
                    uint8_t* out_wrapped, size_t out_capacity, size_t* out_wrapped_len) {
    auto* st = static_cast<MockCKeyPortState*>(user_data);
    if (st == nullptr || plain_key == nullptr || plain_len != 32 || out_wrapped == nullptr ||
        out_wrapped_len == nullptr || out_capacity < 36) {
        return AP_INVALID_ARGUMENT;
    }
    ++st->wrap_count;
    out_wrapped[0] = 'M';
    out_wrapped[1] = 'K';
    out_wrapped[2] = 'P';
    uint8_t chk = 0x7Eu;
    for (size_t i = 0; i < 32; ++i) {
        out_wrapped[4 + i] = static_cast<uint8_t>(plain_key[i] ^ st->mask[i]);
        chk ^= plain_key[i];
    }
    out_wrapped[3] = chk;
    *out_wrapped_len = 36;
    return AP_OK;
}

int32_t mockUnwrapKey(void* user_data, const uint8_t* wrapped_key, size_t wrapped_len,
                      uint8_t* out_plain, size_t out_capacity) {
    auto* st = static_cast<MockCKeyPortState*>(user_data);
    if (st == nullptr || wrapped_key == nullptr || wrapped_len != 36 || out_plain == nullptr || out_capacity != 32) {
        return AP_VERIFICATION_FAILED;
    }
    if (wrapped_key[0] != 'M' || wrapped_key[1] != 'K' || wrapped_key[2] != 'P') {
        return AP_VERIFICATION_FAILED;
    }
    ++st->unwrap_count;
    uint8_t chk = 0x7Eu;
    for (size_t i = 0; i < 32; ++i) {
        out_plain[i] = static_cast<uint8_t>(wrapped_key[4 + i] ^ st->mask[i]);
        chk ^= out_plain[i];
    }
    if (chk != wrapped_key[3]) {
        std::memset(out_plain, 0, 32);
        return AP_VERIFICATION_FAILED;
    }
    return AP_OK;
}

int32_t mockReadEpoch(void* user_data, uint64_t* out_epoch) {
    auto* st = static_cast<MockCKeyPortState*>(user_data);
    if (st == nullptr || out_epoch == nullptr) return AP_INVALID_ARGUMENT;
    *out_epoch = st->epoch;
    return AP_OK;
}

int32_t mockWriteEpoch(void* user_data, uint64_t epoch) {
    auto* st = static_cast<MockCKeyPortState*>(user_data);
    if (st == nullptr || epoch < st->epoch) return AP_VERIFICATION_FAILED;
    st->epoch = epoch;
    return AP_OK;
}

int32_t mockDestroyKey(void* user_data) {
    auto* st = static_cast<MockCKeyPortState*>(user_data);
    if (st == nullptr) return AP_INVALID_ARGUMENT;
    ++st->destroy_key_count;
    for (size_t i = 0; i < 32; ++i) st->mask[i] ^= 0x5Au;
    ++st->epoch;
    return AP_OK;
}

void mockDestroy(void* user_data) {
    auto* st = static_cast<MockCKeyPortState*>(user_data);
    if (st != nullptr) ++st->destroy_count;
}

}  // namespace

TEST_CASE("totp_c_api: izolovany zivotni cyklus trezoru, C-08 (0 .keyport souboru), KDF limity, deduplikace add_uri a lock") {
    CHECK(apchat_totp_api_version() == APCHAT_TOTP_API_VERSION);
    CHECK(APCHAT_TOTP_API_VERSION == 20000);

    TempDir tmp;
    const std::string vault_path = tmp.vaultPath("apchat.totp.vault");

    apchat_totp_vault* vault = nullptr;
    CHECK(apchat_totp_open(vault_path.c_str(), 2000, &vault) == AP_INVALID_ARGUMENT);
    CHECK(vault == nullptr);
    CHECK(apchat_totp_open(vault_path.c_str(), 599999, &vault) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_open(vault_path.c_str(), 2000001, &vault) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_open(vault_path.c_str(), 0xFFFFFFFFu, &vault) == AP_INVALID_ARGUMENT);

    REQUIRE(apchat_totp_open(vault_path.c_str(), 0, &vault) == AP_OK);
    REQUIRE(vault != nullptr);

    CHECK(apchat_totp_create_pin(vault, nullptr, 6) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_unlock_pin(vault, nullptr, 6, 1000) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_unlock_pin_now(vault, nullptr, 6) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_add_uri(vault, nullptr, 10, nullptr) == AP_INVALID_ARGUMENT);

    // C-08: Vytvoreni trezoru pouziva PlatformVaultKeyPort (OS Keychain/DPAPI/Keyring) - NULA .keyport souboru!
    const std::string pin = "246810";
    REQUIRE(apchat_totp_create_pin(vault, pin.data(), pin.size()) == AP_OK);
    CHECK(fs::exists(vault_path));
    CHECK(!fs::exists(vault_path + ".keyport"));

    CHECK(apchat_totp_create_pin(vault, pin.data(), pin.size()) == AP_BUSY);

    int unlocked = 0;
    REQUIRE(apchat_totp_is_unlocked(vault, &unlocked) == AP_OK);
    CHECK(unlocked == 1);

    REQUIRE(apchat_totp_lock(vault) == AP_OK);
    REQUIRE(apchat_totp_is_unlocked(vault, &unlocked) == AP_OK);
    CHECK(unlocked == 0);

    ap_buffer buf{nullptr, 0};
    CHECK(apchat_totp_list_codes(vault, 59, &buf) == AP_VERIFICATION_FAILED);
    CHECK(buf.data == nullptr);

    REQUIRE(apchat_totp_unlock_pin(vault, pin.data(), pin.size(), 10000) == AP_OK);
    REQUIRE(apchat_totp_is_unlocked(vault, &unlocked) == AP_OK);
    CHECK(unlocked == 1);

    // Pridani RFC 6238 SHA-1 polozky + L-25 deduplikace pri dvojitem skenu identickeho URI!
    const std::string uri =
        "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=8&period=30";
    REQUIRE(apchat_totp_add_uri(vault, uri.data(), uri.size(), &buf) == AP_OK);
    const Json added = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    CHECK(added["issuer"].get<std::string>() == "Example");
    CHECK(added["account"].get<std::string>() == "alice@example.com");
    const std::string entry_id = added["id"].get<std::string>();
    CHECK(entry_id.size() == 32);

    REQUIRE(apchat_totp_add_uri(vault, uri.data(), uri.size(), &buf) == AP_OK);
    const Json dup_added = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    CHECK(dup_added["id"].get<std::string>() == entry_id);

    REQUIRE(apchat_totp_list_codes(vault, 59, &buf) == AP_OK);
    const Json codes = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    REQUIRE(codes.is_array());
    REQUIRE(codes.size() == 1);
    CHECK(codes[0]["id"].get<std::string>() == entry_id);
    CHECK(codes[0]["code"].get<std::string>() == "94287082");
    CHECK(codes[0]["remaining_sec"].get<uint32_t>() == 1);

    REQUIRE(apchat_totp_remove_entry(vault, entry_id.c_str()) == AP_OK);
    REQUIRE(apchat_totp_list_codes(vault, 59, &buf) == AP_OK);
    const Json empty_codes = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    REQUIRE(empty_codes.is_array());
    CHECK(empty_codes.empty());

    REQUIRE(apchat_totp_reset_vault(vault) == AP_OK);
    apchat_totp_free(vault);
}

TEST_CASE("totp_c_api: open_with_key_port vtable, destroy_key callback (L-23), rollback, M-12 rate-limit a verify_current_code") {
    TempDir tmp;
    const fs::path vault_file = tmp.path / "keyport_capi.totp";
    const std::string vault_path = vault_file.string();

    MockCKeyPortState state;
    apchat_totp_key_port_callbacks cbs{};
    cbs.wrap_key    = &mockWrapKey;
    cbs.unwrap_key  = &mockUnwrapKey;
    cbs.read_epoch  = &mockReadEpoch;
    cbs.write_epoch = &mockWriteEpoch;
    cbs.user_data   = &state;
    cbs.destroy     = &mockDestroy;

    apchat_totp_vault* v = nullptr;
    CHECK(apchat_totp_open_with_key_port(vault_path.c_str(), 0, &cbs, nullptr) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_open_with_key_port("", 0, &cbs, &v) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_open_with_key_port(vault_path.c_str(), 1000, &cbs, &v) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_open_with_key_port(vault_path.c_str(), 2500000, &cbs, &v) == AP_INVALID_ARGUMENT);

    apchat_totp_key_port_callbacks bad_cbs = cbs;
    bad_cbs.wrap_key = nullptr;
    CHECK(apchat_totp_open_with_key_port(vault_path.c_str(), 0, &bad_cbs, &v) == AP_INVALID_ARGUMENT);

    apchat_totp_key_port_callbacks half_epoch = cbs;
    half_epoch.write_epoch = nullptr;
    CHECK(apchat_totp_open_with_key_port(vault_path.c_str(), 0, &half_epoch, &v) == AP_INVALID_ARGUMENT);
    CHECK(state.destroy_count == 0);

    REQUIRE(apchat_totp_open_with_key_port(vault_path.c_str(), 600000, &cbs, &v) == AP_OK);
    REQUIRE(v != nullptr);
    REQUIRE(apchat_totp_set_destroy_key_callback(v, &mockDestroyKey) == AP_OK);
    CHECK(state.destroy_count == 0);

    const std::string pin = "314159";
    REQUIRE(apchat_totp_create_pin(v, pin.data(), pin.size()) == AP_OK);
    CHECK(state.wrap_count == 1);
    CHECK(state.epoch == 1);

    const std::string uri6 =
        "otpauth://totp/Auth:jan@apchat.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Auth&digits=6&period=30";
    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_totp_add_uri(v, uri6.data(), uri6.size(), &buf) == AP_OK);
    const Json meta = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    const std::string entry_id = meta["id"].get<std::string>();
    CHECK(state.epoch == 2);

    for (int retry = 0; retry < 3; ++retry) {
        REQUIRE(apchat_totp_list_codes_now(v, &buf) == AP_OK);
        const Json codes = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        REQUIRE(codes.size() == 1);
        if (codes[0]["remaining_sec"].get<uint32_t>() >= 2) {
            const std::string cur_code = codes[0]["code"].get<std::string>();
            REQUIRE(cur_code.size() == 6);

            int matched = 0;
            REQUIRE(apchat_totp_verify_current_code(v, entry_id.c_str(), cur_code.c_str(), &matched) == AP_OK);
            CHECK(matched == 1);

            matched = 0;
            REQUIRE(apchat_totp_verify_current_code(v, nullptr, cur_code.c_str(), &matched) == AP_OK);
            CHECK(matched == 1);

            matched = 0;
            REQUIRE(apchat_totp_verify_current_code(v, "", cur_code.c_str(), &matched) == AP_OK);
            CHECK(matched == 1);

            // M-12: 5 chybnych pokusu -> 6. pokus v 30s okne vrati AP_BUSY!
            const std::string wrong_code = (cur_code == "000000") ? "999999" : "000000";
            for (int k = 0; k < 5; ++k) {
                matched = 1;
                REQUIRE(apchat_totp_verify_current_code(v, entry_id.c_str(), wrong_code.c_str(), &matched) == AP_OK);
                CHECK(matched == 0);
            }
            CHECK(apchat_totp_verify_current_code(v, entry_id.c_str(), cur_code.c_str(), &matched) == AP_BUSY);
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    }

    int matched = 1;
    CHECK(apchat_totp_verify_current_code(v, entry_id.c_str(), "12345", &matched) == AP_INVALID_ARGUMENT);
    CHECK(matched == 0);
    CHECK(apchat_totp_verify_current_code(v, entry_id.c_str(), nullptr, &matched) == AP_INVALID_ARGUMENT);
    CHECK(apchat_totp_verify_current_code(v, "00000000000000000000000000000000", "123456", &matched) == AP_NOT_FOUND);

    // Ochrana proti rollbacku souboru trezoru pres C key_port epochu + unlock_pin_now.
    const std::vector<uint8_t> backup_before_wrong = readRawFile(vault_file);
    REQUIRE(apchat_totp_lock(v) == AP_OK);
    CHECK(apchat_totp_verify_current_code(v, nullptr, "123456", &matched) == AP_VERIFICATION_FAILED);

    const std::string bad_pin = "000000";
    CHECK(apchat_totp_unlock_pin_now(v, bad_pin.data(), bad_pin.size()) == AP_VERIFICATION_FAILED);
    CHECK(state.epoch == 3);
    const std::vector<uint8_t> after_wrong = readRawFile(vault_file);

    writeRawFile(vault_file, backup_before_wrong);
    CHECK(apchat_totp_unlock_pin_now(v, pin.data(), pin.size()) == AP_VERIFICATION_FAILED);

    writeRawFile(vault_file, after_wrong);
    std::this_thread::sleep_for(std::chrono::milliseconds(1050));
    REQUIRE(apchat_totp_unlock_pin_now(v, pin.data(), pin.size()) == AP_OK);

    // L-23: reset_vault zavola destroy_key callback -> kopie souboru po resetu nelze odemknout ani se spravnym PINem!
    const std::vector<uint8_t> pre_reset_copy = readRawFile(vault_file);
    REQUIRE(apchat_totp_reset_vault(v) == AP_OK);
    CHECK(state.destroy_key_count == 1);
    CHECK(!fs::exists(vault_file));

    writeRawFile(vault_file, pre_reset_copy);
    CHECK(apchat_totp_unlock_pin_now(v, pin.data(), pin.size()) == AP_VERIFICATION_FAILED);

    REQUIRE(apchat_totp_reset_vault(v) == AP_OK);
    const std::string new_pin = "987654";
    REQUIRE(apchat_totp_create_pin(v, new_pin.data(), new_pin.size()) == AP_OK);
    CHECK(state.epoch > 3);

    REQUIRE(apchat_totp_reset_vault(v) == AP_OK);
    apchat_totp_free(v);
    CHECK(state.destroy_count == 1);
}

TEST_CASE("totp_c_api: M-11 monotonni clamp now_ms v C ABI, export/import .aptotp, export_multi_qr a backoff_status") {
    TempDir tmp;
    const std::string vault1_path = tmp.vaultPath("vault1.totp");
    const std::string vault2_path = tmp.vaultPath("vault2.totp");

    apchat_totp_vault* v1 = nullptr;
    REQUIRE(apchat_totp_open(vault1_path.c_str(), 0, &v1) == AP_OK);
    const std::string pin = "654321";
    REQUIRE(apchat_totp_create_pin(v1, pin.data(), pin.size()) == AP_OK);

    const std::string uri =
        "otpauth://totp/Acme:bob@acme.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&digits=8&period=30";
    REQUIRE(apchat_totp_add_uri(v1, uri.data(), uri.size(), nullptr) == AP_OK);

    // M-11: Predani now_ms = 0, zamrzleho now_ms = 10000 nebo umelého posunu 50000 NEMUZE obejit realny 1s backoff!
    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_totp_lock(v1) == AP_OK);
    const std::string wrong_pin = "000000";
    CHECK(apchat_totp_unlock_pin(v1, wrong_pin.data(), wrong_pin.size(), 0) == AP_VERIFICATION_FAILED);
    REQUIRE(apchat_totp_backoff_status(v1, &buf) == AP_OK);
    {
        const Json bo = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(bo["failed_attempts"].get<uint32_t>() == 1);
        CHECK(bo["lockout_until_ms"].get<uint64_t>() > 1700000000000ull);
    }

    // Okamzite volani s now_ms = 0, 50000 i UINT64_MAX - 1 je zablokovano (AP_BUSY), dokud neuplyne realna 1s!
    CHECK(apchat_totp_unlock_pin(v1, pin.data(), pin.size(), 0) == AP_BUSY);
    CHECK(apchat_totp_unlock_pin(v1, pin.data(), pin.size(), 50000) == AP_BUSY);
    CHECK(apchat_totp_unlock_pin(v1, pin.data(), pin.size(), 999999999999999ull) == AP_BUSY);

    std::this_thread::sleep_for(std::chrono::milliseconds(1050));
    REQUIRE(apchat_totp_unlock_pin(v1, pin.data(), pin.size(), 0) == AP_OK);
    REQUIRE(apchat_totp_backoff_status(v1, &buf) == AP_OK);
    {
        const Json bo = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(bo["failed_attempts"].get<uint32_t>() == 0);
        CHECK(bo["lockout_until_ms"].get<uint64_t>() == 0);
    }

    const std::string qr_pin = "135790";
    REQUIRE(apchat_totp_export_multi_qr(v1, qr_pin.data(), qr_pin.size(), &buf) == AP_OK);
    {
        const Json qr = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(qr["transfer_id"].get<std::string>().size() == 16);
        CHECK(qr["qr_key_hex"].get<std::string>().size() == 64);
        REQUIRE(qr["frames"].is_array());
        CHECK(!qr["frames"].empty());
    }

    const std::string pass = "SilnaFrazeProExport1234";
    ap_buffer aptotp_buf{nullptr, 0};
    REQUIRE(apchat_totp_export_aptotp(v1, pass.data(), pass.size(), &aptotp_buf) == AP_OK);
    REQUIRE(aptotp_buf.data != nullptr);
    REQUIRE(aptotp_buf.size > 50);

    apchat_totp_vault* v2 = nullptr;
    REQUIRE(apchat_totp_open(vault2_path.c_str(), 0, &v2) == AP_OK);
    REQUIRE(apchat_totp_create_pin(v2, pin.data(), pin.size()) == AP_OK);

    REQUIRE(apchat_totp_import_aptotp(v2, aptotp_buf.data, aptotp_buf.size,
                                      pass.data(), pass.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 1);
        CHECK(st["skipped_duplicates"].get<size_t>() == 0);
    }

    REQUIRE(apchat_totp_import_aptotp(v2, aptotp_buf.data, aptotp_buf.size,
                                      pass.data(), pass.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 0);
        CHECK(st["skipped_duplicates"].get<size_t>() == 1);
    }

    REQUIRE(apchat_totp_list_codes(v2, 59, &buf) == AP_OK);
    {
        const Json codes = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        REQUIRE(codes.size() == 1);
        CHECK(codes[0]["issuer"].get<std::string>() == "Acme");
        CHECK(codes[0]["code"].get<std::string>() == "94287082");
    }

    apchat_totp_buffer_free(&aptotp_buf);
    REQUIRE(apchat_totp_reset_vault(v2) == AP_OK);
    REQUIRE(apchat_totp_reset_vault(v1) == AP_OK);
    apchat_totp_free(v2);
    apchat_totp_free(v1);
}

TEST_CASE("totp_c_api: Vlna 2a - import_multi_qr (Argon2id, prehazene poradi, poskozeny chunk, inkrementalni API)") {
    TempDir tmp;
    const std::string v1_path = tmp.vaultPath("mqr_v1.totp");
    const std::string v2_path = tmp.vaultPath("mqr_v2.totp");
    const std::string v3_path = tmp.vaultPath("mqr_v3.totp");

    apchat_totp_vault* v1 = nullptr;
    REQUIRE(apchat_totp_open(v1_path.c_str(), 0, &v1) == AP_OK);
    const std::string pin = "246810";
    REQUIRE(apchat_totp_create_pin(v1, pin.data(), pin.size()) == AP_OK);

    for (int i = 0; i < 8; ++i) {
        const std::string uri =
            "otpauth://totp/Service" + std::to_string(i) + ":user" + std::to_string(i) +
            "@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Service" + std::to_string(i) +
            "&digits=8&period=30";
        REQUIRE(apchat_totp_add_uri(v1, uri.data(), uri.size(), nullptr) == AP_OK);
    }

    const std::string qr_pin = "739104";
    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_totp_export_multi_qr(v1, qr_pin.data(), qr_pin.size(), &buf) == AP_OK);
    const Json exported = parseBuf(buf);
    apchat_totp_buffer_free(&buf);

    const std::string qr_key_hex = exported["qr_key_hex"].get<std::string>();
    REQUIRE(qr_key_hex.size() == 64);
    REQUIRE(exported["frames"].is_array());
    const size_t nframes = exported["frames"].size();
    REQUIRE(nframes >= 2);

    std::vector<std::string> frames;
    frames.reserve(nframes);
    for (const auto& f : exported["frames"]) frames.push_back(f.get<std::string>());

    std::vector<const char*> shuffled_ptrs;
    for (size_t i = nframes; i > 0; --i) shuffled_ptrs.push_back(frames[i - 1].c_str());
    shuffled_ptrs.push_back(frames[0].c_str());

    apchat_totp_vault* v2 = nullptr;
    REQUIRE(apchat_totp_open(v2_path.c_str(), 0, &v2) == AP_OK);
    REQUIRE(apchat_totp_create_pin(v2, pin.data(), pin.size()) == AP_OK);

    REQUIRE(apchat_totp_lock(v2) == AP_OK);
    CHECK(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                      qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_VERIFICATION_FAILED);
    REQUIRE(apchat_totp_unlock_pin(v2, pin.data(), pin.size(), 1000) == AP_OK);

    std::vector<std::string> corrupted = frames;
    corrupted[0][corrupted[0].size() / 2] = (corrupted[0][corrupted[0].size() / 2] == 'A') ? 'B' : 'A';
    std::vector<const char*> corrupted_ptrs;
    for (const auto& s : corrupted) corrupted_ptrs.push_back(s.c_str());
    CHECK(apchat_totp_import_multi_qr(v2, corrupted_ptrs.data(), corrupted_ptrs.size(),
                                      qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_FORMAT);

    const std::string bad_pin = "739105";
    CHECK(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                      qr_key_hex.c_str(), bad_pin.data(), bad_pin.size(), &buf) == AP_VERIFICATION_FAILED);

    REQUIRE(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                        qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 8);
        CHECK(st["skipped_duplicates"].get<size_t>() == 0);
    }

    REQUIRE(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                        qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 0);
        CHECK(st["skipped_duplicates"].get<size_t>() == 8);
    }

    apchat_totp_vault* v3 = nullptr;
    REQUIRE(apchat_totp_open(v3_path.c_str(), 0, &v3) == AP_OK);
    REQUIRE(apchat_totp_create_pin(v3, pin.data(), pin.size()) == AP_OK);

    apchat_totp_multi_qr* mqr = nullptr;
    REQUIRE(apchat_totp_multi_qr_create(&mqr) == AP_OK);
    REQUIRE(mqr != nullptr);

    for (size_t i = nframes; i > 0; --i) {
        const std::string& f = frames[i - 1];
        REQUIRE(apchat_totp_multi_qr_feed(mqr, f.data(), f.size(), &buf) == AP_OK);
        const Json prog = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(prog["total"].get<size_t>() == nframes);
        CHECK(prog["received"].get<size_t>() == (nframes - i + 1));
        CHECK(prog["complete"].get<bool>() == (i == 1));
    }

    REQUIRE(apchat_totp_multi_qr_finalize_import(mqr, v3, qr_key_hex.c_str(),
                                                 qr_pin.data(), qr_pin.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 8);
        CHECK(st["skipped_duplicates"].get<size_t>() == 0);
    }

    apchat_totp_multi_qr_destroy(mqr);
    REQUIRE(apchat_totp_reset_vault(v3) == AP_OK);
    REQUIRE(apchat_totp_reset_vault(v2) == AP_OK);
    REQUIRE(apchat_totp_reset_vault(v1) == AP_OK);
    apchat_totp_free(v3);
    apchat_totp_free(v2);
    apchat_totp_free(v1);
}

TEST_CASE("totp_c_api: Vlna 2a - generate_passphrase (entropie a rozdilnost)") {
    CHECK(apchat_totp_generate_passphrase(nullptr) == AP_INVALID_ARGUMENT);

    const std::string allowed = "0123456789ABCDEFGHJKMNPQRSTVWXYZ-";
    std::set<std::string> unique_phrases;
    for (int i = 0; i < 32; ++i) {
        ap_buffer buf{nullptr, 0};
        REQUIRE(apchat_totp_generate_passphrase(&buf) == AP_OK);
        REQUIRE(buf.data != nullptr);
        REQUIRE(buf.size == 29);
        const std::string phrase(reinterpret_cast<const char*>(buf.data), buf.size);
        apchat_totp_buffer_free(&buf);

        for (size_t pos = 0; pos < phrase.size(); ++pos) {
            if ((pos + 1) % 5 == 0) {
                CHECK(phrase[pos] == '-');
            } else {
                CHECK(allowed.find(phrase[pos]) != std::string::npos);
                CHECK(phrase[pos] != '-');
            }
        }
        unique_phrases.insert(phrase);
    }
    CHECK(unique_phrases.size() == 32);
}

TEST_CASE("totp_c_api: Vlna 2a - export_entry_uri (zamceny odmitne, odemceny vrati validni otpauth:// URI)") {
    TempDir tmp;
    const std::string v1_path = tmp.vaultPath("uri_v1.totp");
    const std::string v2_path = tmp.vaultPath("uri_v2.totp");

    apchat_totp_vault* v1 = nullptr;
    REQUIRE(apchat_totp_open(v1_path.c_str(), 0, &v1) == AP_OK);
    const std::string pin = "112233";
    REQUIRE(apchat_totp_create_pin(v1, pin.data(), pin.size()) == AP_OK);

    const std::string orig_uri =
        "otpauth://totp/My%20Corp%20%26%20Co:alice%2Btotp@example.com"
        "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=My%20Corp%20%26%20Co&algorithm=SHA256&digits=8&period=60";
    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_totp_add_uri(v1, orig_uri.data(), orig_uri.size(), &buf) == AP_OK);
    const Json meta = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    const std::string entry_id = meta["id"].get<std::string>();

    REQUIRE(apchat_totp_lock(v1) == AP_OK);
    CHECK(apchat_totp_export_entry_uri(v1, entry_id.c_str(), &buf) == AP_VERIFICATION_FAILED);
    CHECK(buf.data == nullptr);

    REQUIRE(apchat_totp_unlock_pin(v1, pin.data(), pin.size(), 1000) == AP_OK);
    CHECK(apchat_totp_export_entry_uri(v1, "00000000000000000000000000000000", &buf) == AP_NOT_FOUND);
    REQUIRE(apchat_totp_export_entry_uri(v1, entry_id.c_str(), &buf) == AP_OK);
    REQUIRE(buf.data != nullptr);
    const std::string exported_uri(reinterpret_cast<const char*>(buf.data), buf.size);
    apchat_totp_buffer_free(&buf);

    CHECK(exported_uri.starts_with("otpauth://totp/"));
    CHECK(exported_uri.find("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") != std::string::npos);
    CHECK(exported_uri.find("algorithm=SHA256") != std::string::npos);
    CHECK(exported_uri.find("digits=8") != std::string::npos);
    CHECK(exported_uri.find("period=60") != std::string::npos);
    CHECK(exported_uri.find("My%20Corp%20%26%20Co") != std::string::npos);

    apchat_totp_vault* v2 = nullptr;
    REQUIRE(apchat_totp_open(v2_path.c_str(), 0, &v2) == AP_OK);
    REQUIRE(apchat_totp_create_pin(v2, pin.data(), pin.size()) == AP_OK);
    REQUIRE(apchat_totp_add_uri(v2, exported_uri.data(), exported_uri.size(), &buf) == AP_OK);
    const Json meta2 = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    CHECK(meta2["issuer"].get<std::string>() == "My Corp & Co");
    CHECK(meta2["account"].get<std::string>() == "alice+totp@example.com");

    REQUIRE(apchat_totp_list_codes(v1, 1234567890, &buf) == AP_OK);
    const Json codes1 = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    REQUIRE(apchat_totp_list_codes(v2, 1234567890, &buf) == AP_OK);
    const Json codes2 = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    REQUIRE(codes1.size() == 1);
    REQUIRE(codes2.size() == 1);
    CHECK(codes1[0]["code"].get<std::string>() == codes2[0]["code"].get<std::string>());

    REQUIRE(apchat_totp_reset_vault(v2) == AP_OK);
    REQUIRE(apchat_totp_reset_vault(v1) == AP_OK);
    apchat_totp_free(v2);
    apchat_totp_free(v1);
}

TEST_CASE("totp_c_api: L-25 - konkurentni thread-safe operace nad sdilenym apchat_totp_vault* a apchat_totp_last_error") {
    TempDir tmp;
    const std::string v_path = tmp.vaultPath("concurrent_v.totp");

    apchat_totp_vault* shared_v = nullptr;
    REQUIRE(apchat_totp_open(v_path.c_str(), 0, &shared_v) == AP_OK);
    const std::string pin = "753951";
    REQUIRE(apchat_totp_create_pin(shared_v, pin.data(), pin.size()) == AP_OK);

    // 8 vlaken soubezne zapisuje prekryvajici se otpauth:// URI (4 unikatni ucty), cte kody a stav backoffu.
    std::atomic<bool> all_ok{true};
    std::vector<std::thread> workers;
    workers.reserve(8);
    for (int tid = 0; tid < 8; ++tid) {
        workers.emplace_back([&, tid] {
            const int acct_idx = tid % 4;   // 2 vlakna na kazde identicke URI -> test konkurentni deduplikace!
            const std::string uri =
                "otpauth://totp/ThreadSvc" + std::to_string(acct_idx) + ":u" + std::to_string(acct_idx) +
                "@test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ThreadSvc" + std::to_string(acct_idx) +
                "&digits=6&period=30";

            for (int iter = 0; iter < 6; ++iter) {
                ap_buffer meta_buf{nullptr, 0};
                if (apchat_totp_add_uri(shared_v, uri.data(), uri.size(), &meta_buf) != AP_OK) {
                    all_ok.store(false);
                    return;
                }
                apchat_totp_buffer_free(&meta_buf);

                ap_buffer list_buf{nullptr, 0};
                if (apchat_totp_list_codes(shared_v, 59, &list_buf) != AP_OK) {
                    all_ok.store(false);
                    return;
                }
                apchat_totp_buffer_free(&list_buf);

                int unlocked = 0;
                if (apchat_totp_is_unlocked(shared_v, &unlocked) != AP_OK || unlocked != 1) {
                    all_ok.store(false);
                    return;
                }

                ap_buffer bo_buf{nullptr, 0};
                if (apchat_totp_backoff_status(shared_v, &bo_buf) != AP_OK) {
                    all_ok.store(false);
                    return;
                }
                apchat_totp_buffer_free(&bo_buf);
            }
        });
    }
    for (auto& th : workers) th.join();
    CHECK(all_ok.load());

    // Po dobehu 8x6 = 48 soubeznych add_uri musi byt v trezoru presne 4 deduplikovane ucty!
    ap_buffer final_buf{nullptr, 0};
    REQUIRE(apchat_totp_list_codes(shared_v, 59, &final_buf) == AP_OK);
    const Json final_codes = parseBuf(final_buf);
    apchat_totp_buffer_free(&final_buf);
    CHECK(final_codes.size() == 4);

    // M-12: Pri 4 polozkach v trezoru musi verify_current_code s NULL entry_id_hex vratit AP_INVALID_ARGUMENT!
    int matched = 0;
    CHECK(apchat_totp_verify_current_code(shared_v, nullptr, "123456", &matched) == AP_INVALID_ARGUMENT);

    REQUIRE(apchat_totp_reset_vault(shared_v) == AP_OK);
    apchat_totp_free(shared_v);

    // Thread-local apchat_totp_last_error izolace mezi vlakny.
    std::atomic<bool> ok_a{true};
    std::atomic<bool> ok_b{true};

    std::thread ta([&] {
        for (int i = 0; i < 50; ++i) {
            if (apchat_totp_generate_passphrase(nullptr) != AP_INVALID_ARGUMENT) {
                ok_a.store(false);
                return;
            }
            ap_buffer err{nullptr, 0};
            if (apchat_totp_last_error(&err) != AP_OK || err.data == nullptr) {
                ok_a.store(false);
                return;
            }
            const std::string msg(reinterpret_cast<const char*>(err.data), err.size);
            apchat_totp_buffer_free(&err);
            if (msg.find("out_passphrase") == std::string::npos) {
                ok_a.store(false);
                return;
            }
        }
    });

    std::thread tb([&] {
        for (int i = 0; i < 50; ++i) {
            if (apchat_totp_open("", 0, nullptr) != AP_INVALID_ARGUMENT) {
                ok_b.store(false);
                return;
            }
            ap_buffer err{nullptr, 0};
            if (apchat_totp_last_error(&err) != AP_OK || err.data == nullptr) {
                ok_b.store(false);
                return;
            }
            const std::string msg(reinterpret_cast<const char*>(err.data), err.size);
            apchat_totp_buffer_free(&err);
            if (msg.find("out is NULL") == std::string::npos) {
                ok_b.store(false);
                return;
            }
        }
    });

    ta.join();
    tb.join();
    CHECK(ok_a.load());
    CHECK(ok_b.load());
}
