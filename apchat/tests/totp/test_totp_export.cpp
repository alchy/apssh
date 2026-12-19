// @component apchat_totp-tests
// @purpose   Unit testy izolovaneho exportu TOTP: RFC 9106 Argon2id vektor, .aptotp (4 KiB padding, AAD tamper, slabe heslo) a multi-QR.
// @depends   core, crypto, io, apchat_totp
// @thread    test
#include <apchat/totp/totp_export.h>

#include <doctest.h>

#include <algorithm>
#include <array>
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

    // Rychle testovaci KDF parametry.
    AptotpExportOptions opts;
    opts.kdf.mem_kib     = 64;
    opts.kdf.iterations  = 2;
    opts.kdf.parallelism = 1;
    opts.pad_to_4k       = true;

    // 1. Zamitnuti slabeho hesla (< 12 znaku).
    auto weak = exportAptotp(entries, "short123456", opts);   // 11 znaku
    CHECK(!weak.ok());
    CHECK(weak.error().code == ErrorCode::InvalidArgument);

    // 2. Generovana silna fraze (24 znaku Base32 + 5 pomlcek = 29 znaku >= 12).
    auto gen_pass = generateExportPassphrase();
    REQUIRE(gen_pass.ok());
    CHECK(gen_pass.value().size() == 29);

    auto exported = exportAptotp(entries, gen_pass.value(), opts);
    REQUIRE(exported.ok());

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
    std::filesystem::remove(tmp_path);

    VaultOptions vopts;
    vopts.pin_kdf_iterations = kMinPinKdfIterations;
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

    vault.lock();
    std::filesystem::remove(tmp_path);
}

TEST_CASE("totp_export: Base45 RFC 9285 vektory a multi-QR 25 uctu v prehazene poradi + spatny PIN") {
    // RFC 9285 oficialni vektory pro Base45.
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

    // 25 TOTP uctu -> multi-QR s PINem "482913".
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

    // Prehazene poradi snimku (reverzni + prolozene + duplikat).
    std::vector<std::string> shuffled;
    const size_t n = exp.value().qr_frames.size();
    for (size_t i = 0; i < n; ++i) {
        const size_t pick = (i % 2 == 0) ? (n - 1 - i / 2) : (i / 2);
        shuffled.push_back(exp.value().qr_frames[pick]);
    }
    shuffled.push_back(exp.value().qr_frames[0]);   // duplicitni ramec musi byt idempotentni

    MultiQrAssembler assembler;
    for (const auto& frame : shuffled) {
        REQUIRE(assembler.addFrame(frame).ok());
    }
    REQUIRE(assembler.isComplete());
    CHECK(assembler.receivedCount() == n);
    CHECK(assembler.totalCount() == n);

    // Zamitnuti spatneho 6mistneho PINu.
    auto wrong_pin = assembler.finalize(exp.value().qr_key.view(), "482914");
    CHECK(!wrong_pin.ok());
    CHECK(wrong_pin.error().code == ErrorCode::VerificationFailed);

    // Spravny PIN obnovi vsech 25 uctu.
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

TEST_CASE("totp_export: UTF-8 NFC normalizace passphrase (macOS NFD == Android/Windows NFC)") {
    // Ceska veta v NFC: "Příliš žluťoučký kůň úpěl ďábelské ódy"
    const std::string czech_nfc =
        "P\xC5\x99\xC3\xADli\xC5\xA1 \xC5\xBElu\xC5\xA5ou\xC4\x8Dk\xC3\xBD "
        "k\xC5\xAF\xC5\x88 \xC3\xBAp\xC4\x9Bl \xC4\x8F\xC3\xA1""belsk\xC3\xA9 \xC3\xB3""dy";

    // Identicka ceska veta v macOS NFD (zakladni znak + kombinujici diakritika U+0301/U+030C/U+030A):
    // ř = r + U+030C (\xCC\x8C), í = i + U+0301 (\xCC\x81), š = s + U+030C,
    // ž = z + U+030C, ť = t + U+030C, č = c + U+030C, ý = y + U+0301,
    // ů = u + U+030A (\xCC\x8A), ň = n + U+030C, ú = u + U+0301, ě = e + U+030C,
    // ď = d + U+030C, á = a + U+0301, é = e + U+0301, ó = o + U+0301.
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
    const std::string multi_a = "e\xCC\x82\xCC\xA3";   // e + U+0302 (230) + U+0323 (220)
    const std::string multi_b = "e\xCC\xA3\xCC\x82";   // e + U+0323 (220) + U+0302 (230)
    const std::string multi_nfc = "\xE1\xBB\x87";      // U+1EC7 (ệ)
    auto nm_a = normalizePassphraseNfc(multi_a);
    auto nm_b = normalizePassphraseNfc(multi_b);
    REQUIRE(nm_a.ok());
    REQUIRE(nm_b.ok());
    CHECK(std::string_view(reinterpret_cast<const char*>(nm_a.value().data()), nm_a.value().size()) == multi_nfc);
    CHECK(crypto::constantTimeEqual(nm_a.value().view(), nm_b.value().view()));

    // Cyrillic Й (U+0419) a Hangul 한 (U+D55C = U+1112 + U+1161 + U+11AB).
    const std::string cyr_nfd = "\xD0\x98\xCC\x86";            // И + U+0306
    const std::string cyr_nfc = "\xD0\x99";                    // Й
    auto nm_cyr = normalizePassphraseNfc(cyr_nfd);
    REQUIRE(nm_cyr.ok());
    CHECK(std::string_view(reinterpret_cast<const char*>(nm_cyr.value().data()), nm_cyr.value().size()) == cyr_nfc);

    const std::string han_nfd = "\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB";   // U+1112 U+1161 U+11AB
    const std::string han_nfc = "\xED\x95\x9C";                           // U+D55C
    auto nm_han = normalizePassphraseNfc(han_nfd);
    REQUIRE(nm_han.ok());
    CHECK(std::string_view(reinterpret_cast<const char*>(nm_han.value().data()), nm_han.value().size()) == han_nfc);

    // Neplatna UTF-8 sekvence musi byt odmitnuta.
    const std::string bad_utf8("\xFF\xFE\xC0\xAF", 4);
    auto nm_bad = normalizePassphraseNfc(bad_utf8);
    CHECK(!nm_bad.ok());
    CHECK(nm_bad.error().code == ErrorCode::InvalidArgument);

    // End-to-end .aptotp: export s macOS NFD heslem -> import s Android/Windows NFC heslem a naopak.
    std::vector<TotpEntry> entries;
    entries.push_back(makeEntry(1, TotpAlgorithm::Sha256));
    AptotpExportOptions opts;
    opts.kdf.mem_kib     = 64;
    opts.kdf.iterations  = 2;
    opts.kdf.parallelism = 1;

    auto exp_nfd = exportAptotp(entries, czech_nfd, opts);
    REQUIRE(exp_nfd.ok());
    auto imp_nfc = importAptotp(exp_nfd.value(), czech_nfc);
    REQUIRE(imp_nfc.ok());
    REQUIRE(imp_nfc.value().size() == 1);
    CHECK(crypto::constantTimeEqual(imp_nfc.value()[0].secret.view(), entries[0].secret.view()));

    auto exp_nfc = exportAptotp(entries, czech_nfc, opts);
    REQUIRE(exp_nfc.ok());
    auto imp_nfd = importAptotp(exp_nfc.value(), czech_nfd);
    REQUIRE(imp_nfd.ok());
    REQUIRE(imp_nfd.value().size() == 1);
    CHECK(crypto::constantTimeEqual(imp_nfd.value()[0].secret.view(), entries[0].secret.view()));
}
