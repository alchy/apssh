// @component apchat_totp-tests
// @purpose   Unit testy izolovaneho exportu TOTP: RFC 9106 Argon2id, .aptotp, M-13 Multi-QR Argon2id, L-24 Arabic/Hangul NFC, L-25 transakcni import.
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

TotpEntry makeEntry(uint16_t idx, TotpAlgorithm alg = TotpAlgorithm::Sha1) {
    TotpEntry e;
    e.id.fill(0);
    e.id[0]     = 0xA0;
    e.id[14]    = static_cast<uint8_t>((idx >> 8) & 0xFFu);
    e.id[15]    = static_cast<uint8_t>(idx & 0xFFu);
    e.issuer    = "Issuer-" + std::to_string(idx);
    e.account   = "user" + std::to_string(idx) + "@example.com";
    e.algorithm = alg;
    e.digits    = (idx % 2 == 0) ? 6 : 8;
    e.period    = (idx % 3 == 0) ? 60 : 30;
    std::array<uint8_t, 20> raw{};
    for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>((idx * 7u + i) & 0xFFu);
    e.secret = crypto::SecretBytes(raw);
    return e;
}

std::string asString(const crypto::SecretBytes& sb) {
    return std::string(reinterpret_cast<const char*>(sb.data()), sb.size());
}

}  // namespace

TEST_CASE("totp_export: oficialni RFC 9106 sekce 5.3 Argon2id testovaci vektor") {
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

TEST_CASE("totp_export: .aptotp round-trip, 4 KiB padding, AAD tamper, slabe heslo a L-25 transakcni deduplikace") {
    std::vector<TotpEntry> entries;
    entries.push_back(makeEntry(1, TotpAlgorithm::Sha1));
    entries.push_back(makeEntry(2, TotpAlgorithm::Sha256));
    entries.push_back(makeEntry(3, TotpAlgorithm::Sha512));

    {
        AptotpExportOptions bad_mem;
        bad_mem.kdf.mem_kib = 16383;
        auto rejected = exportAptotp(entries, "StrongPassphrase1234", bad_mem);
        CHECK(!rejected.ok());
        CHECK(rejected.error().code == ErrorCode::InvalidArgument);
    }

    AptotpExportOptions opts;
    opts.kdf.mem_kib               = 64;
    opts.kdf.iterations            = 2;
    opts.kdf.parallelism           = 1;
    opts.pad_to_4k                 = true;
    opts.allow_small_mem_for_tests = true;

    CHECK(exportAptotp(entries, "short123456", opts).error().code == ErrorCode::InvalidArgument);
    const std::string three_keys = "\xF0\x9F\x94\x91\xF0\x9F\x94\x91\xF0\x9F\x94\x91";
    REQUIRE(three_keys.size() == 12);
    CHECK(exportAptotp(entries, three_keys, opts).error().code == ErrorCode::InvalidArgument);
    const std::string six_accents_nfc = "\xC3\xA1\xC3\xA9\xC3\xAD\xC3\xB3\xC3\xBA\xC3\xBD";
    const std::string six_accents_nfd = "a\xCC\x81""e\xCC\x81""i\xCC\x81""o\xCC\x81""u\xCC\x81""y\xCC\x81";
    REQUIRE(six_accents_nfc.size() == 12);
    REQUIRE(six_accents_nfd.size() == 18);
    CHECK(exportAptotp(entries, six_accents_nfc, opts).error().code == ErrorCode::InvalidArgument);
    CHECK(exportAptotp(entries, six_accents_nfd, opts).error().code == ErrorCode::InvalidArgument);

    auto gen_pass = generateExportPassphrase();
    REQUIRE(gen_pass.ok());
    CHECK(gen_pass.value().size() == 29);

    auto exported = exportAptotp(entries, gen_pass.value(), opts);
    REQUIRE(exported.ok());

    CHECK(importAptotp(exported.value(), three_keys).error().code == ErrorCode::InvalidArgument);
    CHECK(importAptotp(exported.value(), six_accents_nfc).error().code == ErrorCode::InvalidArgument);
    CHECK(importAptotp(exported.value(), six_accents_nfd).error().code == ErrorCode::InvalidArgument);

    REQUIRE(exported.value().size() >= kAptotpHeaderSize + kAptotpPaddingBlock + 16);
    const size_t pt_len = exported.value().size() - kAptotpHeaderSize - 16;
    CHECK((pt_len % kAptotpPaddingBlock) == 0);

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

    std::vector<uint8_t> tampered_hdr = exported.value();
    tampered_hdr[19] ^= 0x01;
    CHECK(!importAptotp(tampered_hdr, gen_pass.value()).ok());

    std::vector<uint8_t> tampered_salt = exported.value();
    tampered_salt[25] ^= 0xFF;
    CHECK(importAptotp(tampered_salt, gen_pass.value()).error().code == ErrorCode::VerificationFailed);

    // L-25: Transakcni mergeTotpEntries + deduplikace podle (issuer, account, algorithm, digits, period, secret) i s odlisnym id!
    const auto tmp_path = (std::filesystem::temp_directory_path() / "apchat_test_totp_export_dedup.vault").string();
    PlatformVaultKeyPort(tmp_path).destroyKey();
    std::error_code ec;
    std::filesystem::remove(tmp_path, ec);

    VaultOptions vopts;
    vopts.pin_kdf_iterations       = 1000;
    vopts.allow_fast_kdf_for_tests = true;
    vopts.allow_pin_only_for_tests = true;
    TotpVault vault(tmp_path, vopts);
    REQUIRE(vault.createWithPin("123456").ok());

    auto stats1 = mergeTotpEntries(vault, imported.value());
    REQUIRE(stats1.ok());
    CHECK(stats1.value().added == 3);
    CHECK(stats1.value().skipped_duplicates == 0);

    // Druhy import stejnych polozek SE ZMENENYM ID (napr. po rucnim QR skenu) musi deduplikovat podle obsahu!
    std::vector<TotpEntry> different_ids_same_seeds;
    for (size_t i = 0; i < imported.value().size(); ++i) {
        TotpEntry clone = makeEntry(static_cast<uint16_t>(i + 1), imported.value()[i].algorithm);
        clone.id[0] = 0xFE;   // jine ID, identicky (issuer, account, alg, digits, period, secret)!
        different_ids_same_seeds.push_back(std::move(clone));
    }
    // Pridame i duplikat uvnitr samotne davky + 1 novou polozku (#4).
    TotpEntry fresh_A = makeEntry(4, TotpAlgorithm::Sha256);
    TotpEntry fresh_B = makeEntry(4, TotpAlgorithm::Sha256);
    fresh_B.id[0] = 0xEE;   // duplikat fresh_A uvnitr davky!
    different_ids_same_seeds.push_back(std::move(fresh_A));
    different_ids_same_seeds.push_back(std::move(fresh_B));

    auto stats2 = mergeTotpEntries(vault, different_ids_same_seeds);
    REQUIRE(stats2.ok());
    CHECK(stats2.value().added == 1);
    CHECK(stats2.value().skipped_duplicates == 4);
    CHECK(vault.listEntries().value().size() == 4);

    // L-25 transakcnost pri neplatne polozce uprostred davky: NULA zmen v RAM!
    {
        std::vector<TotpEntry> bad_batch;
        bad_batch.push_back(makeEntry(10));
        TotpEntry invalid_entry = makeEntry(11);
        invalid_entry.digits = 9;   // neplatne digits!
        bad_batch.push_back(std::move(invalid_entry));

        auto failed_merge = mergeTotpEntries(vault, bad_batch);
        CHECK(!failed_merge.ok());
        CHECK(failed_merge.error().code == ErrorCode::InvalidArgument);
        CHECK(vault.listEntries().value().size() == 4);   // NULA polozek pridano!
    }

    // L-25 transakcnost pri prekroceni kMaxVaultEntries (1024): NULA zmen v RAM!
    {
        std::vector<TotpEntry> fill_to_1022;
        for (uint16_t idx = 5; idx <= 1022; ++idx) {
            fill_to_1022.push_back(makeEntry(idx));
        }
        REQUIRE(mergeTotpEntries(vault, fill_to_1022).ok());
        REQUIRE(vault.listEntries().value().size() == 1022);

        // Pokus pridat 3 nove polozky (1022 + 3 = 1025 > 1024) MUSI selhat bez mutace entries_!
        std::vector<TotpEntry> overflow_batch;
        overflow_batch.push_back(makeEntry(2001));
        overflow_batch.push_back(makeEntry(2002));
        overflow_batch.push_back(makeEntry(2003));
        auto over_res = mergeTotpEntries(vault, overflow_batch);
        CHECK(!over_res.ok());
        CHECK(over_res.error().code == ErrorCode::InvalidArgument);
        CHECK(vault.listEntries().value().size() == 1022);

        // Davka 4 polozek, z nichz 2 jsou duplikaty a 2 nove (1022 + 2 = 1024 <= 1024), projde atomicky!
        std::vector<TotpEntry> exact_fit_batch;
        exact_fit_batch.push_back(makeEntry(1));      // existujici duplikat
        exact_fit_batch.push_back(makeEntry(2001));   // nova #1023
        exact_fit_batch.push_back(makeEntry(2001));   // duplikat v davce
        exact_fit_batch.push_back(makeEntry(2002));   // nova #1024
        auto fit_res = mergeTotpEntries(vault, exact_fit_batch);
        REQUIRE(fit_res.ok());
        CHECK(fit_res.value().added == 2);
        CHECK(fit_res.value().skipped_duplicates == 2);
        CHECK(vault.listEntries().value().size() == kMaxVaultEntries);
    }

    REQUIRE(vault.resetVault().ok());
}

TEST_CASE("totp_export: DoS stropy AptotpImportOptions, normalizePassphraseNfc (>1024 B) a MultiQrAssembler (>8192)") {
    const AptotpImportOptions defaults;
    CHECK(defaults.max_mem_kib == 262144);
    CHECK(defaults.max_iterations == 16);
    CHECK(defaults.max_parallelism == 4);

    const std::string ok_1024(1024, 'A');
    const std::string bad_1025(1025, 'A');
    CHECK(normalizePassphraseNfc(ok_1024).ok());
    const auto over_pass = normalizePassphraseNfc(bad_1025);
    CHECK(!over_pass.ok());
    CHECK(over_pass.error().code == ErrorCode::InvalidArgument);

    MultiQrAssembler assembler;
    const std::string huge_frame(8193, 'A');
    const Status qr_st = assembler.addFrame(huge_frame);
    CHECK(!qr_st.ok());
    CHECK(qr_st.code == ErrorCode::Format);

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
    {
        auto b = base_blob.value();
        const uint32_t m = 262145;
        b[10] = static_cast<uint8_t>((m >> 24) & 0xFF);
        b[11] = static_cast<uint8_t>((m >> 16) & 0xFF);
        b[12] = static_cast<uint8_t>((m >> 8) & 0xFF);
        b[13] = static_cast<uint8_t>(m & 0xFF);
        CHECK(importAptotp(b, pass).error().code == ErrorCode::Format);
    }
    {
        auto b = base_blob.value();
        b[14] = 0; b[15] = 0; b[16] = 0; b[17] = 17;
        CHECK(importAptotp(b, pass).error().code == ErrorCode::Format);
    }
    {
        auto b = base_blob.value();
        b[18] = 5;
        CHECK(importAptotp(b, pass).error().code == ErrorCode::Format);
    }
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(elapsed_ms < 25);
}

TEST_CASE("totp_export: M-13 - Base45 RFC 9285 a Multi-QR s Argon2id KDF (produkcni i fast-test limity, prehazene poradi)") {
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

    // M-13: V produkcnim rezimu (allow_fast_kdf_for_tests == false) musi slabe Argon2id parametry (< 16384 KiB) selhat!
    {
        MultiQrExportOptions weak_opts;
        weak_opts.kdf.mem_kib               = 1024;
        weak_opts.allow_fast_kdf_for_tests  = false;
        CHECK(exportMultiQr(entries, "482913", weak_opts).error().code == ErrorCode::InvalidArgument);
    }

    // M-13: Fast-test Multi-QR export nesmi byt prijat produkcnim finalize() bez allow_fast_kdf_for_tests!
    {
        std::vector<TotpEntry> single_entry;
        single_entry.push_back(makeEntry(1, TotpAlgorithm::Sha1));
        MultiQrExportOptions fast_qr;
        fast_qr.allow_fast_kdf_for_tests = true;
        auto fast_exp = exportMultiQr(single_entry, "482913", fast_qr);
        REQUIRE(fast_exp.ok());

        MultiQrAssembler fast_asm;
        for (const auto& f : fast_exp.value().qr_frames) {
            REQUIRE(fast_asm.addFrame(f).ok());
        }
        CHECK(fast_asm.finalize(fast_exp.value().qr_key.view(), "482913").error().code == ErrorCode::Format);

        MultiQrImportOptions fast_imp;
        fast_imp.allow_fast_kdf_for_tests = true;
        auto ok_fast = fast_asm.finalize(fast_exp.value().qr_key.view(), "482913", fast_imp);
        REQUIRE(ok_fast.ok());
        REQUIRE(ok_fast.value().size() == 1);
    }

    // Produkcni Multi-QR Argon2id round-trip s 25 ucty v prehazenem poradi.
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

TEST_CASE("totp_export: L-24 - UTF-8 NFC normalizace (Latin, Kana, Hangul, Arabic U+0622..U+0626 a odmitnuti nepokrytych kombinujicich znaku)") {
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

    const std::string multi_a   = "e\xCC\x82\xCC\xA3";
    const std::string multi_b   = "e\xCC\xA3\xCC\x82";
    const std::string multi_nfc = "\xE1\xBB\x87";
    auto nm_a = normalizePassphraseNfc(multi_a);
    auto nm_b = normalizePassphraseNfc(multi_b);
    REQUIRE(nm_a.ok());
    REQUIRE(nm_b.ok());
    CHECK(asString(nm_a.value()) == multi_nfc);
    CHECK(crypto::constantTimeEqual(nm_a.value().view(), nm_b.value().view()));

    // Cyrillic Й (U+0419) a Hangul 한글보안암호열두글자이상 (NFC <-> rozlozene Jamo U+1100..U+11FF).
    auto nm_cyr = normalizePassphraseNfc("\xD0\x98\xCC\x86");
    REQUIRE(nm_cyr.ok());
    CHECK(asString(nm_cyr.value()) == "\xD0\x99");

    const std::string hangul_nfc = "\xED\x95\x9C\xEA\xB8\x80";   // 한글 (U+D55C U+AE00)
    const std::string hangul_nfd = "\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB\xE1\x84\x80\xE1\x85\xB3\xE1\x86\xAF";
    auto nm_han_nfc = normalizePassphraseNfc(hangul_nfc);
    auto nm_han_nfd = normalizePassphraseNfc(hangul_nfd);
    REQUIRE(nm_han_nfc.ok());
    REQUIRE(nm_han_nfd.ok());
    CHECK(asString(nm_han_nfd.value()) == hangul_nfc);
    CHECK(crypto::constantTimeEqual(nm_han_nfc.value().view(), nm_han_nfd.value().view()));

    // L-24: Arabsky kanonicky rozklad a slozeni:
    //   U+0622 (آ = \xD8\xA2) <-> U+0627 + U+0653 (ا + maddah = \xD8\xA7\xD9\x93)
    //   U+0623 (أ = \xD8\xA3) <-> U+0627 + U+0654 (ا + hamza above = \xD8\xA7\xD9\x94)
    //   U+0624 (ؤ = \xD8\xA4) <-> U+0648 + U+0654 (و + hamza above = \xD9\x88\xD9\x94)
    //   U+0625 (إ = \xD8\xA5) <-> U+0627 + U+0655 (ا + hamza below = \xD8\xA7\xD9\x95)
    //   U+0626 (ئ = \xD8\xA6) <-> U+064A + U+0654 (ي + hamza above = \xD9\x8A\xD9\x94)
    const std::string arabic_composed =
        "\xD8\xA2\xD8\xA3\xD8\xA4\xD8\xA5\xD8\xA6-Arabic-Passphrase-2026";
    const std::string arabic_decomposed =
        "\xD8\xA7\xD9\x93\xD8\xA7\xD9\x94\xD9\x88\xD9\x94\xD8\xA7\xD9\x95\xD9\x8A\xD9\x94-Arabic-Passphrase-2026";
    REQUIRE(arabic_composed != arabic_decomposed);

    auto ar_nfc = normalizePassphraseNfc(arabic_composed);
    auto ar_nfd = normalizePassphraseNfc(arabic_decomposed);
    REQUIRE(ar_nfc.ok());
    REQUIRE(ar_nfd.ok());
    CHECK(asString(ar_nfc.value()) == arabic_composed);
    CHECK(crypto::constantTimeEqual(ar_nfc.value().view(), ar_nfd.value().view()));

    // Kanonicke razeni arabskeho Fatha (U+064E, CCC=30) a Maddah Above (U+0653, CCC=230):
    //   Alef (\xD8\xA7) + Fatha (\xD9\x8E) + Maddah (\xD9\x93) == آ (\xD8\xA2) + Fatha (\xD9\x8E)!
    auto ar_harakat = normalizePassphraseNfc("\xD8\xA7\xD9\x8E\xD9\x93");
    REQUIRE(ar_harakat.ok());
    CHECK(asString(ar_harakat.value()) == "\xD8\xA2\xD9\x8E");

    // Explicitni test: shodny odvozeny Argon2id klic a .aptotp round-trip pro slozeny vs rozlozeny U+0622 (آ vs آ)!
    {
        const std::string pass_u0622_nfc = "\xD8\xA2\xD8\xA2\xD8\xA2-KeyCheck-12345";
        const std::string pass_u0622_nfd = "\xD8\xA7\xD9\x93\xD8\xA7\xD9\x93\xD8\xA7\xD9\x93-KeyCheck-12345";
        REQUIRE(pass_u0622_nfc != pass_u0622_nfd);

        auto n1 = normalizePassphraseNfc(pass_u0622_nfc);
        auto n2 = normalizePassphraseNfc(pass_u0622_nfd);
        REQUIRE(n1.ok());
        REQUIRE(n2.ok());

        std::array<uint8_t, 16> salt{};
        salt.fill(0x42);
        const Argon2idParams fast_p{64, 2, 1};
        auto k1 = argon2idDerive(n1.value().view(), salt, fast_p, 32);
        auto k2 = argon2idDerive(n2.value().view(), salt, fast_p, 32);
        REQUIRE(k1.ok());
        REQUIRE(k2.ok());
        CHECK(crypto::constantTimeEqual(k1.value().view(), k2.value().view()));

        std::vector<TotpEntry> entries;
        entries.push_back(makeEntry(7, TotpAlgorithm::Sha256));
        AptotpExportOptions opts;
        opts.kdf                       = fast_p;
        opts.allow_small_mem_for_tests = true;

        auto blob = exportAptotp(entries, pass_u0622_nfc, opts);
        REQUIRE(blob.ok());
        auto dec = importAptotp(blob.value(), pass_u0622_nfd);
        REQUIRE(dec.ok());
        REQUIRE(dec.value().size() == 1);
        CHECK(crypto::constantTimeEqual(dec.value()[0].secret.view(), entries[0].secret.view()));
    }

    // Japonska Hiragana / Katakana a Unicode singletons.
    const std::string kana_nfc =
        "\xE3\x81\x8C\xE3\x81\x8E\xE3\x81\x90\xE3\x81\x92\xE3\x81\x94"
        "\xE3\x81\xB1\xE3\x81\xB4\xE3\x81\xB7\xE3\x81\xBA\xE3\x81\xBD"
        "\xE3\x82\xAC\xE3\x82\xAE\xE3\x82\xB0\xE3\x82\xB2\xE3\x82\xB4"
        "\xE3\x83\x91\xE3\x83\x94\xE3\x83\x97\xE3\x83\x9A\xE3\x83\x9D"
        "\xE3\x83\xB4\xE3\x83\xB7\xE3\x83\xBA";
    const std::string kana_nfd =
        "\xE3\x81\x8B\xE3\x82\x99\xE3\x81\x8D\xE3\x82\x99\xE3\x81\x8F\xE3\x82\x99\xE3\x81\x91\xE3\x82\x99\xE3\x81\x93\xE3\x82\x99"
        "\xE3\x81\xAF\xE3\x82\x9A\xE3\x81\xB2\xE3\x82\x9A\xE3\x81\xB5\xE3\x82\x9A\xE3\x81\xB8\xE3\x82\x9A\xE3\x81\xBB\xE3\x82\x9A"
        "\xE3\x82\xAB\xE3\x82\x99\xE3\x82\xAD\xE3\x82\x99\xE3\x82\xAF\xE3\x82\x99\xE3\x82\xB1\xE3\x82\x99\xE3\x82\xB3\xE3\x82\x99"
        "\xE3\x83\x8F\xE3\x82\x9A\xE3\x83\x92\xE3\x82\x9A\xE3\x83\x95\xE3\x82\x9A\xE3\x83\x98\xE3\x82\x9A\xE3\x83\x9B\xE3\x82\x9A"
        "\xE3\x82\xA6\xE3\x82\x99\xE3\x83\xAF\xE3\x82\x99\xE3\x83\xB2\xE3\x82\x99";
    auto nk_nfc = normalizePassphraseNfc(kana_nfc);
    auto nk_nfd = normalizePassphraseNfc(kana_nfd);
    REQUIRE(nk_nfc.ok());
    REQUIRE(nk_nfd.ok());
    CHECK(crypto::constantTimeEqual(nk_nfc.value().view(), nk_nfd.value().view()));

    const std::string kana_reorder = "\xE3\x81\x8B\xCC\x81\xE3\x82\x99";
    auto nk_reord = normalizePassphraseNfc(kana_reorder);
    REQUIRE(nk_reord.ok());
    CHECK(asString(nk_reord.value()) == "\xE3\x81\x8C\xCC\x81");

    const std::string singletons_in  = "a\xCD\x80""e\xCD\x81\xCE\xB9\xCD\x84\xE2\x84\xA6\xE2\x84\xAA\xE2\x84\xAB";
    const std::string singletons_exp = "\xC3\xA0\xC3\xA9\xCE\x90\xCE\xA9""K\xC3\x85";
    auto ns = normalizePassphraseNfc(singletons_in);
    REQUIRE(ns.ok());
    CHECK(asString(ns.value()) == singletons_exp);

    // L-24: Striktni odmitnuti nepokrytych kombinujicich sekvenci (InvalidArgument), aby dve platformy
    // NIKDY nemohly tise odvodit dva odlisne klice!
    //   - Hebrew Sheva U+05B0 (\xD6\xB0)
    //   - Devanagari Virama U+094D (\xE0\xA5\x8D)
    //   - Combining Diacritical Marks Supplement U+1DC0 (\xE1\xB7\x80)
    //   - Combining Half Marks U+FE20 (\xEF\xB8\xA0)
    //   - CJK Compatibility Ideograph U+F900 (\xEF\xA4\x80)
    //   - Defektivni kombinujici znak na zacatku retezce bez bazoveho znaku ("\xCC\x81...")
    CHECK(normalizePassphraseNfc("Passphrase123\xD7\x90\xD6\xB0").error().code == ErrorCode::InvalidArgument);
    CHECK(normalizePassphraseNfc("Passphrase123\xE0\xA4\x95\xE0\xA5\x8D").error().code == ErrorCode::InvalidArgument);
    CHECK(normalizePassphraseNfc("Passphrase123a\xE1\xB7\x80").error().code == ErrorCode::InvalidArgument);
    CHECK(normalizePassphraseNfc("Passphrase123a\xEF\xB8\xA0").error().code == ErrorCode::InvalidArgument);
    CHECK(normalizePassphraseNfc("Passphrase123\xEF\xA4\x80").error().code == ErrorCode::InvalidArgument);
    CHECK(normalizePassphraseNfc("\xCC\x81Passphrase12345").error().code == ErrorCode::InvalidArgument);

    const std::string bad_utf8("\xFF\xFE\xC0\xAF", 4);
    CHECK(normalizePassphraseNfc(bad_utf8).error().code == ErrorCode::InvalidArgument);
}
