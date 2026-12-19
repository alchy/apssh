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
#include <set>
#include <string>
#include <thread>
#include <vector>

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

TEST_CASE("totp_c_api: Faze A3 - export/import .aptotp, export_multi_qr a backoff_status") {
    TempDir tmp;
    const std::string vault1_path = (tmp.path / "vault1.totp").string();
    const std::string vault2_path = (tmp.path / "vault2.totp").string();

    apchat_totp_vault* v1 = nullptr;
    REQUIRE(apchat_totp_open(vault1_path.c_str(), 2000, &v1) == AP_OK);
    const std::string pin = "654321";
    REQUIRE(apchat_totp_create_pin(v1, pin.data(), pin.size()) == AP_OK);

    // Pridani polozky do vault1.
    const std::string uri =
        "otpauth://totp/Acme:bob@acme.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&digits=8&period=30";
    REQUIRE(apchat_totp_add_uri(v1, uri.data(), uri.size(), nullptr) == AP_OK);

    // 1. backoff_status: po chybnem PINu musi hlasit failed_attempts >= 1 a lockout_until_ms > now_ms.
    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_totp_lock(v1) == AP_OK);
    const std::string wrong_pin = "000000";
    CHECK(apchat_totp_unlock_pin(v1, wrong_pin.data(), wrong_pin.size(), 10000) == AP_VERIFICATION_FAILED);
    REQUIRE(apchat_totp_backoff_status(v1, &buf) == AP_OK);
    {
        const Json bo = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(bo["failed_attempts"].get<uint32_t>() == 1);
        CHECK(bo["lockout_until_ms"].get<uint64_t>() > 10000);
    }

    // Odemceni po uplynuti backoffu resetuje pocitadlo.
    REQUIRE(apchat_totp_unlock_pin(v1, pin.data(), pin.size(), 50000) == AP_OK);
    REQUIRE(apchat_totp_backoff_status(v1, &buf) == AP_OK);
    {
        const Json bo = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(bo["failed_attempts"].get<uint32_t>() == 0);
        CHECK(bo["lockout_until_ms"].get<uint64_t>() == 0);
    }

    // 2. export_multi_qr s 6mistnym PINem.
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

    // 3. export_aptotp -> import_aptotp do noveho vault2 + deduplikace pri opakovanem importu.
    const std::string pass = "SilnaFrazeProExport1234";
    ap_buffer aptotp_buf{nullptr, 0};
    REQUIRE(apchat_totp_export_aptotp(v1, pass.data(), pass.size(), &aptotp_buf) == AP_OK);
    REQUIRE(aptotp_buf.data != nullptr);
    REQUIRE(aptotp_buf.size > 50);

    apchat_totp_vault* v2 = nullptr;
    REQUIRE(apchat_totp_open(vault2_path.c_str(), 2000, &v2) == AP_OK);
    REQUIRE(apchat_totp_create_pin(v2, pin.data(), pin.size()) == AP_OK);

    REQUIRE(apchat_totp_import_aptotp(v2, aptotp_buf.data, aptotp_buf.size,
                                      pass.data(), pass.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 1);
        CHECK(st["skipped_duplicates"].get<size_t>() == 0);
    }

    // Opakovany import musi polozku deduplikovat.
    REQUIRE(apchat_totp_import_aptotp(v2, aptotp_buf.data, aptotp_buf.size,
                                      pass.data(), pass.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 0);
        CHECK(st["skipped_duplicates"].get<size_t>() == 1);
    }

    // Overeni, ze importovana polozka generuje identicky RFC 6238 kod.
    REQUIRE(apchat_totp_list_codes(v2, 59, &buf) == AP_OK);
    {
        const Json codes = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        REQUIRE(codes.size() == 1);
        CHECK(codes[0]["issuer"].get<std::string>() == "Acme");
        CHECK(codes[0]["code"].get<std::string>() == "94287082");
    }

    apchat_totp_buffer_free(&aptotp_buf);
    apchat_totp_free(v2);
    apchat_totp_free(v1);
}

TEST_CASE("totp_c_api: Vlna 2a - import_multi_qr (prehazene poradi, poskozeny chunk, inkrementalni API)") {
    TempDir tmp;
    const std::string v1_path = (tmp.path / "mqr_v1.totp").string();
    const std::string v2_path = (tmp.path / "mqr_v2.totp").string();
    const std::string v3_path = (tmp.path / "mqr_v3.totp").string();

    apchat_totp_vault* v1 = nullptr;
    REQUIRE(apchat_totp_open(v1_path.c_str(), 2000, &v1) == AP_OK);
    const std::string pin = "246810";
    REQUIRE(apchat_totp_create_pin(v1, pin.data(), pin.size()) == AP_OK);

    // Pridame 8 polozek, aby multi-QR urcite vytvorilo vice ramcu (frames.size() >= 2).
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

    // Prehazene poradi + duplikat prvniho ramce.
    std::vector<const char*> shuffled_ptrs;
    for (size_t i = nframes; i > 0; --i) shuffled_ptrs.push_back(frames[i - 1].c_str());
    shuffled_ptrs.push_back(frames[0].c_str());

    apchat_totp_vault* v2 = nullptr;
    REQUIRE(apchat_totp_open(v2_path.c_str(), 2000, &v2) == AP_OK);
    REQUIRE(apchat_totp_create_pin(v2, pin.data(), pin.size()) == AP_OK);

    // 1. Zamceny trezor musi import odmitnout.
    REQUIRE(apchat_totp_lock(v2) == AP_OK);
    CHECK(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                      qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_VERIFICATION_FAILED);
    REQUIRE(apchat_totp_unlock_pin(v2, pin.data(), pin.size(), 1000) == AP_OK);

    // 2. Poskozeny chunk musi selhat (CRC-16 / Base45) a nesmi zmenit trezor.
    std::vector<std::string> corrupted = frames;
    corrupted[0][corrupted[0].size() / 2] = (corrupted[0][corrupted[0].size() / 2] == 'A') ? 'B' : 'A';
    std::vector<const char*> corrupted_ptrs;
    for (const auto& s : corrupted) corrupted_ptrs.push_back(s.c_str());
    CHECK(apchat_totp_import_multi_qr(v2, corrupted_ptrs.data(), corrupted_ptrs.size(),
                                      qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_FORMAT);

    // 3. Spatny 6mistny PIN musi selhat AEAD overenim.
    const std::string bad_pin = "739105";
    CHECK(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                      qr_key_hex.c_str(), bad_pin.data(), bad_pin.size(), &buf) == AP_VERIFICATION_FAILED);

    // 4. Spravny import v prehazene poradi -> prida vsech 8 uctu.
    REQUIRE(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                        qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 8);
        CHECK(st["skipped_duplicates"].get<size_t>() == 0);
    }

    // 5. Opakovany import vse deduplikuje.
    REQUIRE(apchat_totp_import_multi_qr(v2, shuffled_ptrs.data(), shuffled_ptrs.size(),
                                        qr_key_hex.c_str(), qr_pin.data(), qr_pin.size(), &buf) == AP_OK);
    {
        const Json st = parseBuf(buf);
        apchat_totp_buffer_free(&buf);
        CHECK(st["added"].get<size_t>() == 0);
        CHECK(st["skipped_duplicates"].get<size_t>() == 8);
    }

    // 6. Inkrementalni API (create / feed / finalize_import / destroy) do tretiho trezoru.
    apchat_totp_vault* v3 = nullptr;
    REQUIRE(apchat_totp_open(v3_path.c_str(), 2000, &v3) == AP_OK);
    REQUIRE(apchat_totp_create_pin(v3, pin.data(), pin.size()) == AP_OK);

    apchat_totp_multi_qr* mqr = nullptr;
    REQUIRE(apchat_totp_multi_qr_create(&mqr) == AP_OK);
    REQUIRE(mqr != nullptr);

    // Feed v obracenem poradi.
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
        // 24 znaku Crockford Base32 (120 bitu entropie) + 5 pomlcek = 29 znaku.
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
    const std::string v1_path = (tmp.path / "uri_v1.totp").string();
    const std::string v2_path = (tmp.path / "uri_v2.totp").string();

    apchat_totp_vault* v1 = nullptr;
    REQUIRE(apchat_totp_open(v1_path.c_str(), 2000, &v1) == AP_OK);
    const std::string pin = "112233";
    REQUIRE(apchat_totp_create_pin(v1, pin.data(), pin.size()) == AP_OK);

    // Polozka se specialnimi znaky v issuer/account (mezera, &, =, @).
    const std::string orig_uri =
        "otpauth://totp/My%20Corp%20%26%20Co:alice%2Btotp@example.com"
        "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=My%20Corp%20%26%20Co&algorithm=SHA256&digits=8&period=60";
    ap_buffer buf{nullptr, 0};
    REQUIRE(apchat_totp_add_uri(v1, orig_uri.data(), orig_uri.size(), &buf) == AP_OK);
    const Json meta = parseBuf(buf);
    apchat_totp_buffer_free(&buf);
    const std::string entry_id = meta["id"].get<std::string>();

    // 1. Zamceny trezor musi export odmitnout.
    REQUIRE(apchat_totp_lock(v1) == AP_OK);
    CHECK(apchat_totp_export_entry_uri(v1, entry_id.c_str(), &buf) == AP_VERIFICATION_FAILED);
    CHECK(buf.data == nullptr);

    // 2. Odemceny trezor vrati validni otpauth://totp/... URI.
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

    // 3. Re-import exportovaneho URI do druheho trezoru musi generovat stejny TOTP kod.
    apchat_totp_vault* v2 = nullptr;
    REQUIRE(apchat_totp_open(v2_path.c_str(), 2000, &v2) == AP_OK);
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

    apchat_totp_free(v2);
    apchat_totp_free(v1);
}

TEST_CASE("totp_c_api: thread-safe cteni posledni chyby (apchat_totp_last_error)") {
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
