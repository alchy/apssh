// @component apchat_totp-tests
// @purpose   Unit testy izolovaneho exportu TOTP: RFC 9106 Argon2id vektor, .aptotp, DoS limity, NFC kana/singletons a multi-QR.
// @depends   core, crypto, io, apchat_totp
// @thread    test
#include <apchat/totp/totp_export.h>

#include <doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

using namespace apchat::totp;

namespace {

TotpEntry makeEntry(uint8_t idx, TotpAlgorithm alg = TotpAlgorithm::Sha1) {
    TotpEntry e;
    e.id.fill(0);
    e.id[0]     = 0xA0;
    e.id[15]    = idx;
    e.issuer    = "Issuer-" + std::to_string(idx);
    e.account   = "user" + std::to_string(idx) + "@example.com";
    e.algorithm = alg;
    e.digits    = (idx % 2 == 0) ? 6 : 8;
    e.period    = (idx % 3 == 0) ? 60 : 30;
    std::array<uint8_t, 20> raw{};
    for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>(idx * 7 + i);
    e.secret = crypto::SecretBytes(raw);
    return e;
}

std::string asString(const crypto::SecretBytes& sb) {
    return std::string(reinterpret_cast<const char*>(sb.data()), sb.size());
}

}  // namespace

TEST_CASE("totp_export: oficialni RFC 9106 sekce 5.3 Argon2id testovaci vektor") {
    // RFC 9106 Section 5.3:
    //   p=4, T=32, m=32 KiB, t=3, v=0x13, y=2 (Argon2id)
    //   P = 32x 0x01, S = 16x 0x02, K = 8x 0x03, X = 12x 0x04
    std::array<uint8_t, 32> password{};
    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, 8>  secret{};
    std::array<uint8_t, 12> assoc{};
    password.fill(0x01);
    salt.fill(0x02);
    secret.fill(0x03);
    assoc.fill(0x04);

    Argon2idParams params;
    params.mem_kib     = 32;
    params.iterations  = 3;
    params.parallelism = 4;

    auto tag = argon2idDerive(password, salt, params, 32, secret, assoc);
    REQUIRE(tag.ok());
    REQUIRE(tag.value().size() == 32);

    const std::array<uint8_t, 32> expected = {
        0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c,
        0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
        0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e,
        0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59,
    };
    CHECK(std::memcmp(tag.value().data(), expected.data(), 32) == 0);
}

TEST_CASE("totp_export: .aptotp round-trip, 4 KiB padding, AAD tamper, slabe heslo a deduplikace") {
    std::vector<TotpEntry> entries;
    entries.push_back(makeEntry(1, TotpAlgorithm::Sha1));
    entries.push_back(makeEntry(2, TotpAlgorithm::Sha256));
    entries.push_back(makeEntry(3, TotpAlgorithm::Sha512));

    // Bez allow_small_mem_for_tests musi mem_kib < 16384 selhat!
    {
        AptotpExportOptions bad_mem;
        bad_mem.kdf.mem_kib = 16383;
        auto rejected = exportAptotp(entries, "StrongPassphrase1234", bad_mem);
        CHECK(!rejected.ok());
        CHECK(rejected.error().code == ErrorCode::InvalidArgument);
    }

    // Rychle testovaci KDF parametry s explicitnim testovacim priznakem.
    AptotpExportOptions opts;
    opts.kdf.mem_kib               = 64;
    opts.kdf.iterations            = 2;
    opts.kdf.parallelism           = 1;
    opts.pad_to_4k                 = true;
    opts.allow_small_mem_for_tests = true;

    // 1. Zamitnuti slabeho hesla (< 12 slozenych Unicode codepointu, i kdyz ma >= 12 UTF-8 bajtu!).
    CHECK(exportAptotp(entries, "short123456", opts).error().code == ErrorCode::InvalidArgument);
    // "🔑🔑🔑" = 3 codepointy, 12 UTF-8 bajtu -> MUSI selhat!
    const std::string three_keys = "\xF0\x9F\x94\x91\xF0\x9F\x94\x91\xF0\x9F\x94\x91";
    REQUIRE(three_keys.size() == 12);
    CHECK(exportAptotp(entries, three_keys, opts).error().code == ErrorCode::InvalidArgument);
    // "áéíóúý" v NFC (6 codepointu, 12 UTF-8 B) i v NFD (12 raw codepointu, 18 UTF-8 B -> 6 po NFC) -> MUSI selhat!
    const std::string six_accents_nfc = "\xC3\xA1\xC3\xA9\xC3\xAD\xC3\xB3\xC3\xBA\xC3\xBD";
    const std::string six_accents_nfd = "a\xCC\x81""e\xCC\x81""i\xCC\x81""o\xCC\x81""u\xCC\x81""y\xCC\x81";
    REQUIRE(six_accents_nfc.size() == 12);
    REQUIRE(six_accents_nfd.size() == 18);
    CHECK(exportAptotp(entries, six_accents_nfc, opts).error().code == ErrorCode::InvalidArgument);
    CHECK(exportAptotp(entries, six_accents_nfd, opts).error().code == ErrorCode::InvalidArgument);

    // 2. Generovana silna fraze (24 znaku Base32 + 5 pomlcek = 29 znaku >= 12).
    auto gen_pass = generateExportPassphrase();
    REQUIRE(gen_pass.ok());
    CHECK(gen_pass.value().size() == 29);

    auto exported = exportAptotp(entries, gen_pass.value(), opts);
    REQUIRE(exported.ok());

    // Kontrola delky v codepointech plati i pri importAptotp!
    CHECK(importAptotp(exported.value(), three_keys).error().code == ErrorCode::InvalidArgument);
    CHECK(importAptotp(exported.value(), six_accents_nfc).error().code == ErrorCode::InvalidArgument);
    CHECK(importAptotp(exported.value(), six_accents_nfd).error().code == ErrorCode::InvalidArgument);

    // 3. Overeni 4 KiB paddingu: velikost = 50 B hlavicka + N*4096 B plaintext + 16 B GCM tag.
    REQUIRE(exported.value().size() >= kAptotpHeaderSize + kAptotpPaddingBlock + 16);
    const size_t pt_len = exported.value().size() - kAptotpHeaderSize - 16;
    CHECK((pt_len % kAptotpPaddingBlock) == 0);

    // 4. Round-trip import.
    auto imported = importAptotp(exported.value(), gen_pass.value());
    REQUIRE(imported.ok());
    REQUIRE(imported.value().size() == entries.size());
    for (size_t i = 0; i < entries.size(); ++i) {
        CHECK(imported.value()[i].id == entries[i].id);
        CHECK(imported.value()[i].issuer == entries[i].issuer);
        CHECK(imported.value()[i].account == entries[i].account);
        CHECK(imported.value()[i].algorithm == entries[i].algorithm);
        CHECK(imported.value()[i].digits == entries[i].digits);
        CHECK(imported.value()[i].period == entries[i].period);
        CHECK(crypto::constantTimeEqual(imported.value()[i].secret.view(), entries[i].secret.view()));
    }

    // 5. Tamper v 50 B hlavicce (AAD) musi selhat overenim AEAD nebo formatu.
    std::vector<uint8_t> tampered_hdr = exported.value();
    tampered_hdr[19] ^= 0x01;   // zmena priznaku paddingu v AAD
    auto bad_aad = importAptotp(tampered_hdr, gen_pass.value());
    CHECK(!bad_aad.ok());

    std::vector<uint8_t> tampered_salt = exported.value();
    tampered_salt[25] ^= 0xFF;   // zmena soli v AAD
    auto bad_salt = importAptotp(tampered_salt, gen_pass.value());
    CHECK(!bad_salt.ok());
    CHECK(bad_salt.error().code == ErrorCode::VerificationFailed);

    // 6. Deduplikace pri slouceni do TotpVault.
    const auto tmp_path = (std::filesystem::temp_directory_path() / "apchat_test_totp_export_dedup.vault").string();
    std::error_code ec;
    std::filesystem::remove(tmp_path, ec);
    std::filesystem::remove(tmp_path + ".keyport", ec);

    VaultOptions vopts;
    vopts.pin_kdf_iterations       = 1000;
    vopts.allow_fast_kdf_for_tests = true;
    TotpVault vault(tmp_path, vopts);
    REQUIRE(vault.createWithPin("123456").ok());

    auto stats1 = mergeTotpEntries(vault, imported.value());
    REQUIRE(stats1.ok());
    CHECK(stats1.value().added == 3);
    CHECK(stats1.value().skipped_duplicates == 0);

    auto stats2 = mergeTotpEntries(vault, imported.value());
    REQUIRE(stats2.ok());
    CHECK(stats2.value().added == 0);
    CHECK(stats2.value().skipped_duplicates == 3);

    REQUIRE(vault.resetVault().ok());
}

TEST_CASE("totp_export: REV-MED-11 DoS stropy AptotpImportOptions, normalizePassphraseNfc (>1024 B) a MultiQrAssembler (>8192)") {
    const AptotpImportOptions defaults;
    CHECK(defaults.max_mem_kib == 262144);
    CHECK(defaults.max_iterations == 16);
    CHECK(defaults.max_parallelism == 4);

    // 1. normalizePassphraseNfc musi okamzite odmitnout > 1024 B.
    const std::string ok_1024(1024, 'A');
    const std::string bad_1025(1025, 'A');
    CHECK(normalizePassphraseNfc(ok_1024).ok());
    const auto over_pass = normalizePassphraseNfc(bad_1025);
    CHECK(!over_pass.ok());
    CHECK(over_pass.error().code == ErrorCode::InvalidArgument);

    // 2. MultiQrAssembler::addFrame musi okamzite odmitnout > 8192 znaku pred decodeBase45.
    MultiQrAssembler assembler;
    const std::string huge_frame(8193, 'A');
    const Status qr_st = assembler.addFrame(huge_frame);
    CHECK(!qr_st.ok());
    CHECK(qr_st.code == ErrorCode::Format);

    // 3. Podvrzena hlavicka .aptotp prekračujici max_mem_kib / max_iterations / max_parallelism selze okamzite s Format.
    std::vector<TotpEntry> entries;
    entries.push_back(makeEntry(1));
    AptotpExportOptions opts;
    opts.kdf.mem_kib               = 64;
    opts.kdf.iterations            = 2;
    opts.kdf.parallelism           = 1;
    opts.allow_small_mem_for_tests = true;
    const std::string pass = "ValidPassphrase12345";
    auto base_blob = exportAptotp(entries, pass, opts);
    REQUIRE(base_blob.ok());

    const auto t0 = std::chrono::steady_clock::now();
    // mem_kib = 262145 (offset 10..13)
    {
        auto b = base_blob.value();
        const uint32_t m = 262145;
        b[10] = static_cast<uint8_t>((m >> 24) & 0xFF);
        b[11] = static_cast<uint8_t>((m >> 16) & 0xFF);
        b[12] = static_cast<uint8_t>((m >> 8) & 0xFF);
        b[13] = static_cast<uint8_t>(m & 0xFF);
        CHECK(importAptotp(b, pass).error().code == ErrorCode::Format);
    }
    // iterations = 17 (offset 14..17)
    {
        auto b = base_blob.value();
        b[14] = 0; b[15] = 0; b[16] = 0; b[17] = 17;
        CHECK(importAptotp(b, pass).error().code == ErrorCode::Format);
    }
    // parallelism = 5 (offset 18)
    {
        auto b = base_blob.value();
        b[18] = 5;
        CHECK(importAptotp(b, pass).error().code == ErrorCode::Format);
    }
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(elapsed_ms < 25);
}

TEST_CASE("totp_export: Base45 RFC 9285 vektory a multi-QR 25 uctu v prehazene poradi + spatny PIN") {
    auto checkB45 = [](std::string_view raw_str, std::string_view expected_b45) {
        const ByteView raw(reinterpret_cast<const uint8_t*>(raw_str.data()), raw_str.size());
        CHECK(encodeBase45(raw) == expected_b45);
        auto dec = decodeBase45(expected_b45);
        REQUIRE(dec.ok());
        CHECK(dec.value().size() == raw.size());
        CHECK(std::memcmp(dec.value().data(), raw.data(), raw.size()) == 0);
    };
    checkB45("AB", "BB8");
    checkB45("Hello!!", "%69 VD92EX0");
    checkB45("base-45", "UJCLQE7W581");
    checkB45("ietf!", "QED8WEX0");

    std::vector<TotpEntry> entries;
    entries.reserve(25);
    for (uint8_t i = 1; i <= 25; ++i) {
        const TotpAlgorithm alg = (i % 3 == 0) ? TotpAlgorithm::Sha512
                                : (i % 2 == 0) ? TotpAlgorithm::Sha256
                                               : TotpAlgorithm::Sha1;
        entries.push_back(makeEntry(i, alg));
    }

    auto exp = exportMultiQr(entries, "482913", 180);
    REQUIRE(exp.ok());
    REQUIRE(exp.value().qr_frames.size() >= 5);

    std::vector<std::string> shuffled;
    const size_t n = exp.value().qr_frames.size();
    for (size_t i = 0; i < n; ++i) {
        const size_t pick = (i % 2 == 0) ? (n - 1 - i / 2) : (i / 2);
        shuffled.push_back(exp.value().qr_frames[pick]);
    }
    shuffled.push_back(exp.value().qr_frames[0]);

    MultiQrAssembler assembler;
    for (const auto& frame : shuffled) {
        REQUIRE(assembler.addFrame(frame).ok());
    }
    REQUIRE(assembler.isComplete());
    CHECK(assembler.receivedCount() == n);
    CHECK(assembler.totalCount() == n);

    auto wrong_pin = assembler.finalize(exp.value().qr_key.view(), "482914");
    CHECK(!wrong_pin.ok());
    CHECK(wrong_pin.error().code == ErrorCode::VerificationFailed);

    auto decoded = assembler.finalize(exp.value().qr_key.view(), "482913");
    REQUIRE(decoded.ok());
    REQUIRE(decoded.value().size() == 25);
    for (size_t i = 0; i < 25; ++i) {
        CHECK(decoded.value()[i].id == entries[i].id);
        CHECK(decoded.value()[i].issuer == entries[i].issuer);
        CHECK(decoded.value()[i].account == entries[i].account);
        CHECK(decoded.value()[i].algorithm == entries[i].algorithm);
        CHECK(decoded.value()[i].digits == entries[i].digits);
        CHECK(decoded.value()[i].period == entries[i].period);
        CHECK(crypto::constantTimeEqual(decoded.value()[i].secret.view(), entries[i].secret.view()));
    }
}

TEST_CASE("totp_export: UTF-8 NFC normalizace passphrase (macOS NFD == NFC, japonska Hiragana/Katakana a Unicode singletons)") {
    const std::string czech_nfc =
        "P\xC5\x99\xC3\xADli\xC5\xA1 \xC5\xBElu\xC5\xA5ou\xC4\x8Dk\xC3\xBD "
        "k\xC5\xAF\xC5\x88 \xC3\xBAp\xC4\x9Bl \xC4\x8F\xC3\xA1""belsk\xC3\xA9 \xC3\xB3""dy";

    const std::string czech_nfd =
        "Pr\xCC\x8C""i\xCC\x81""lis\xCC\x8C z\xCC\x8C""lut\xCC\x8C""ouc\xCC\x8C""ky\xCC\x81 "
        "ku\xCC\x8A""n\xCC\x8C u\xCC\x81""pe\xCC\x8C""l d\xCC\x8C""a\xCC\x81""belske\xCC\x81 o\xCC\x81""dy";

    REQUIRE(czech_nfc != czech_nfd);

    auto norm_nfc = normalizePassphraseNfc(czech_nfc);
    auto norm_nfd = normalizePassphraseNfc(czech_nfd);
    REQUIRE(norm_nfc.ok());
    REQUIRE(norm_nfd.ok());
    CHECK(norm_nfc.value().size() == czech_nfc.size());
    CHECK(crypto::constantTimeEqual(norm_nfc.value().view(), norm_nfd.value().view()));

    // Vice kombinujicich znaku v opacnem poradi (CCC 230 vs CCC 220): e + circumflex + dot-below == ệ (U+1EC7).
    const std::string multi_a   = "e\xCC\x82\xCC\xA3";
    const std::string multi_b   = "e\xCC\xA3\xCC\x82";
    const std::string multi_nfc = "\xE1\xBB\x87";
    auto nm_a = normalizePassphraseNfc(multi_a);
    auto nm_b = normalizePassphraseNfc(multi_b);
    REQUIRE(nm_a.ok());
    REQUIRE(nm_b.ok());
    CHECK(asString(nm_a.value()) == multi_nfc);
    CHECK(crypto::constantTimeEqual(nm_a.value().view(), nm_b.value().view()));

    // Cyrillic Й (U+0419) a Hangul 한 (U+D55C).
    auto nm_cyr = normalizePassphraseNfc("\xD0\x98\xCC\x86");
    REQUIRE(nm_cyr.ok());
    CHECK(asString(nm_cyr.value()) == "\xD0\x99");

    auto nm_han = normalizePassphraseNfc("\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB");
    REQUIRE(nm_han.ok());
    CHECK(asString(nm_han.value()) == "\xED\x95\x9C");

    // Regrese REV-LOW-06: Japonska Hiragana a Katakana s dakuten (U+3099, CCC=8) a handakuten (U+309A, CCC=8).
    // NFC: がぎぐげごぱぴぷぺぽガギグゲゴパピプペポヴヷヺ (23 slozenych kana znaku):
    //   が=U+304C, ぎ=U+304E, ぐ=U+3050, げ=U+3052, ご=U+3054,
    //   ぱ=U+3071, ぴ=U+3074, ぷ=U+3077, ぺ=U+307A, ぽ=U+307D,
    //   ガ=U+30AC, ギ=U+30AE, グ=U+30B0, ゲ=U+30B2, ゴ=U+30B4,
    //   パ=U+30D1, ピ=U+30D4, プ=U+30D7, ペ=U+30DA, ポ=U+30DD,
    //   ヴ=U+30F4, ヷ=U+30F7, ヺ=U+30FA
    const std::string kana_nfc =
        "\xE3\x81\x8C\xE3\x81\x8E\xE3\x81\x90\xE3\x81\x92\xE3\x81\x94"
        "\xE3\x81\xB1\xE3\x81\xB4\xE3\x81\xB7\xE3\x81\xBA\xE3\x81\xBD"
        "\xE3\x82\xAC\xE3\x82\xAE\xE3\x82\xB0\xE3\x82\xB2\xE3\x82\xB4"
        "\xE3\x83\x91\xE3\x83\x94\xE3\x83\x97\xE3\x83\x9A\xE3\x83\x9D"
        "\xE3\x83\xB4\xE3\x83\xB7\xE3\x83\xBA";
    // macOS NFD rozklad (zakladni kana + U+3099=\xE3\x82\x99 nebo U+309A=\xE3\x82\x9A):
    const std::string kana_nfd =
        "\xE3\x81\x8B\xE3\x82\x99\xE3\x81\x8D\xE3\x82\x99\xE3\x81\x8F\xE3\x82\x99\xE3\x81\x91\xE3\x82\x99\xE3\x81\x93\xE3\x82\x99"
        "\xE3\x81\xAF\xE3\x82\x9A\xE3\x81\xB2\xE3\x82\x9A\xE3\x81\xB5\xE3\x82\x9A\xE3\x81\xB8\xE3\x82\x9A\xE3\x81\xBB\xE3\x82\x9A"
        "\xE3\x82\xAB\xE3\x82\x99\xE3\x82\xAD\xE3\x82\x99\xE3\x82\xAF\xE3\x82\x99\xE3\x82\xB1\xE3\x82\x99\xE3\x82\xB3\xE3\x82\x99"
        "\xE3\x83\x8F\xE3\x82\x9A\xE3\x83\x92\xE3\x82\x9A\xE3\x83\x95\xE3\x82\x9A\xE3\x83\x98\xE3\x82\x9A\xE3\x83\x9B\xE3\x82\x9A"
        "\xE3\x82\xA6\xE3\x82\x99\xE3\x83\xAF\xE3\x82\x99\xE3\x83\xB2\xE3\x82\x99";
    REQUIRE(kana_nfc != kana_nfd);
    auto nk_nfc = normalizePassphraseNfc(kana_nfc);
    auto nk_nfd = normalizePassphraseNfc(kana_nfd);
    REQUIRE(nk_nfc.ok());
    REQUIRE(nk_nfd.ok());
    CHECK(asString(nk_nfc.value()) == kana_nfc);
    CHECK(crypto::constantTimeEqual(nk_nfc.value().view(), nk_nfd.value().view()));

    // Kanonicke razeni CCC=8 (U+3099) pred CCC=230 (U+0301): か + U+0301 + U+3099 -> が + U+0301!
    const std::string kana_reorder = "\xE3\x81\x8B\xCC\x81\xE3\x82\x99";
    auto nk_reord = normalizePassphraseNfc(kana_reorder);
    REQUIRE(nk_reord.ok());
    CHECK(asString(nk_reord.value()) == "\xE3\x81\x8C\xCC\x81");

    // Unicode singletons a non-starter exclusions (U+0340, U+0341, U+0344, U+2126, U+212A, U+212B):
    //   a + U+0340 -> à (U+00E0 = \xC3\xA0)
    //   e + U+0341 -> é (U+00E9 = \xC3\xA9)
    //   ι (U+03B9 = \xCE\xB9) + U+0344 (\xCD\x84) -> ΐ (U+0390 = \xCE\x90)
    //   U+2126 (OHM SIGN = \xE2\x84\xA6) -> Ω (U+03A9 = \xCE\xA9)
    //   U+212A (KELVIN SIGN = \xE2\x84\xAA) -> K (U+004B = "K")
    //   U+212B (ANGSTROM SIGN = \xE2\x84\xAB) -> Å (U+00C5 = \xC3\x85)
    const std::string singletons_in  = "a\xCD\x80""e\xCD\x81\xCE\xB9\xCD\x84\xE2\x84\xA6\xE2\x84\xAA\xE2\x84\xAB";
    const std::string singletons_exp = "\xC3\xA0\xC3\xA9\xCE\x90\xCE\xA9""K\xC3\x85";
    auto ns = normalizePassphraseNfc(singletons_in);
    REQUIRE(ns.ok());
    CHECK(asString(ns.value()) == singletons_exp);

    // Neplatna UTF-8 sekvence musi byt odmitnuta.
    const std::string bad_utf8("\xFF\xFE\xC0\xAF", 4);
    auto nm_bad = normalizePassphraseNfc(bad_utf8);
    CHECK(!nm_bad.ok());
    CHECK(nm_bad.error().code == ErrorCode::InvalidArgument);

    // End-to-end .aptotp: export s macOS NFD japonskou kana frazi -> import s NFC japonskou kana frazi.
    std::vector<TotpEntry> entries;
    entries.push_back(makeEntry(1, TotpAlgorithm::Sha256));
    AptotpExportOptions opts;
    opts.kdf.mem_kib               = 64;
    opts.kdf.iterations            = 2;
    opts.kdf.parallelism           = 1;
    opts.allow_small_mem_for_tests = true;

    auto exp_kana = exportAptotp(entries, kana_nfd, opts);
    REQUIRE(exp_kana.ok());
    auto imp_kana = importAptotp(exp_kana.value(), kana_nfc);
    REQUIRE(imp_kana.ok());
    REQUIRE(imp_kana.value().size() == 1);
    CHECK(crypto::constantTimeEqual(imp_kana.value()[0].secret.view(), entries[0].secret.view()));
}
