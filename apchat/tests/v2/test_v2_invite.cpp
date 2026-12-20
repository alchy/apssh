// @component apchat-tests
// @purpose   Unit testy QR pozvanek (Crockford Base32, CRC-10, 3 bity paddingu, box_a/box_b, vymena box_a) a kodu bezpecnosti.
// @depends   core, crypto, apchat_modules
// @thread    test
#include <apchat/v2/invite.h>

#include <ithaca/crypto/p256.h>

#include <doctest.h>

#include <algorithm>
#include <cctype>
#include <string>

using namespace apchat::v2;

namespace {

InviteBundle makeBundle(std::string name, uint8_t sdl_byte) {
    auto kp = crypto::p256GenerateKeyPair();
    REQUIRE(kp.ok());
    InviteBundle b;
    b.version            = 1;
    b.user_public_key    = kp.value().public_key;
    b.signed_device_list = std::vector<uint8_t>(32, sdl_byte);
    b.name               = std::move(name);
    return b;
}

}  // namespace

TEST_CASE("invite: generovani, formatovani, case-insensitive parsovani a CRC-10 detekce preklepu") {
    auto gen = generateInviteCode();
    REQUIRE(gen.ok());

    auto formatted = formatInviteCode(gen.value().handle, gen.value().secret_k.view());
    REQUIRE(formatted.ok());

    // 41 znaku + 10 pomlcek (po 4 znacich: 10*4 + 1).
    CHECK(formatted.value().size() == 51);

    // Zadne I, L, O, U.
    for (const char ch : formatted.value()) {
        CHECK(ch != 'I');
        CHECK(ch != 'L');
        CHECK(ch != 'O');
        CHECK(ch != 'U');
    }

    // Round-trip s malymi pismeny a mezerami.
    std::string messy = "  " + formatted.value() + "\n";
    for (char& ch : messy) {
        if (ch == '-') ch = ' ';
        else ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    auto parsed = parseInviteCode(messy);
    REQUIRE(parsed.ok());
    CHECK(parsed.value().handle == gen.value().handle);
    CHECK(crypto::constantTimeEqual(parsed.value().secret_k.view(), gen.value().secret_k.view()));

    // 1znakovy preklep na kazde ze 41 pozic musi byt zachycen (bud CRC-10 nebo nenulove padding bity).
    constexpr std::string_view kAlpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    std::string compact;
    for (const char ch : formatted.value()) {
        if (ch != '-') compact.push_back(ch);
    }
    REQUIRE(compact.size() == 41);

    for (size_t pos = 0; pos < compact.size(); ++pos) {
        std::string typo = compact;
        const size_t idx = kAlpha.find(typo[pos]);
        REQUIRE(idx != std::string_view::npos);
        typo[pos] = kAlpha[(idx + 1) % kAlpha.size()];
        auto bad = parseInviteCode(typo);
        CHECK(!bad.ok());
        CHECK(bad.error().code == ErrorCode::Format);
    }

    // Zakazane znaky I/L/O/U musi selhat.
    for (const char forbidden : {'I', 'L', 'O', 'U', 'i', 'l', 'o', 'u'}) {
        std::string bad_char = compact;
        bad_char[0] = forbidden;
        auto res = parseInviteCode(bad_char);
        CHECK(!res.ok());
        CHECK(res.error().code == ErrorCode::Format);
    }
}

TEST_CASE("invite: odmitnuti nenulovych 3 prebytecnych bitu") {
    auto gen = generateInviteCode();
    REQUIRE(gen.ok());
    auto formatted = formatInviteCode(gen.value().handle, gen.value().secret_k.view());
    REQUIRE(formatted.ok());

    // Posledni 41. znak nese 2 spodni bity CRC-10 (horni 2 bity symbolu) a 3 padding bity (spodni 3 bity symbolu).
    // Zmena spodniho bitu posledniho znaku o +1 nastavi nenulovy padding bit pri zachovani CRC-10.
    constexpr std::string_view kAlpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    std::string tampered = formatted.value();
    const size_t last_idx = kAlpha.find(tampered.back());
    REQUIRE(last_idx != std::string_view::npos);
    REQUIRE((last_idx & 0x07u) == 0u);   // puvodne jsou 3 spodni bity nulove

    for (size_t pad = 1; pad <= 7; ++pad) {
        tampered.back() = kAlpha[last_idx | pad];
        auto res = parseInviteCode(tampered);
        CHECK(!res.ok());
        CHECK(res.error().code == ErrorCode::Format);
    }
}

TEST_CASE("invite: kompletni tok sealBoxA -> openBoxA -> sealBoxB -> openBoxB a utok vymenou box_a") {
    auto code = generateInviteCode();
    REQUIRE(code.ok());

    const InviteBundle bundle_a = makeBundle("Alice", 0xA1);
    const InviteBundle bundle_b = makeBundle("Bob", 0xB2);

    // 1. Alice zasifruje box_a.
    auto box_a = sealInviteBoxA(code.value().handle, code.value().secret_k.view(), bundle_a);
    REQUIRE(box_a.ok());

    // 2. Bob rozsifruje box_a.
    auto opened_a = openInviteBoxA(code.value().handle, code.value().secret_k.view(), box_a.value());
    REQUIRE(opened_a.ok());
    CHECK(opened_a.value() == bundle_a);

    // 3. Bob zasifruje box_b (vazany na SHA-256(box_a)).
    auto box_b = sealInviteBoxB(code.value().handle, code.value().secret_k.view(), box_a.value(), bundle_b);
    REQUIRE(box_b.ok());

    // 4. Alice rozsifruje box_b s puvodnim box_a.
    auto opened_b = openInviteBoxB(code.value().handle, code.value().secret_k.view(), box_a.value(), box_b.value());
    REQUIRE(opened_b.ok());
    CHECK(opened_b.value() == bundle_b);

    // 5. Utok vymenou box_a: nepratelsky relay podstrcil Bobovi jiny box_a_fake -> K_b je jiny, AEAD na box_b MUSI selhat!
    auto box_a_fake = sealInviteBoxA(code.value().handle, code.value().secret_k.view(), bundle_a);
    REQUIRE(box_a_fake.ok());
    REQUIRE(box_a_fake.value() != box_a.value());   // jiny nahodny nonce

    auto box_b_from_fake = sealInviteBoxB(code.value().handle, code.value().secret_k.view(),
                                          box_a_fake.value(), bundle_b);
    REQUIRE(box_b_from_fake.ok());

    auto tampered_open = openInviteBoxB(code.value().handle, code.value().secret_k.view(),
                                        box_a.value(), box_b_from_fake.value());
    CHECK(!tampered_open.ok());
    CHECK(tampered_open.error().code == ErrorCode::VerificationFailed);

    // 6. Spatne tajemstvi k -> AEAD selze.
    auto other_code = generateInviteCode();
    REQUIRE(other_code.ok());
    auto wrong_k = openInviteBoxA(code.value().handle, other_code.value().secret_k.view(), box_a.value());
    CHECK(!wrong_k.ok());
    CHECK(wrong_k.error().code == ErrorCode::VerificationFailed);

    // 7. Strop velikosti: signed_device_list <= 12288 B, box_a/box_b <= 16384 B (REV-HIGH-07).
    CHECK(kMaxInviteDeviceListBytes == 12288);
    CHECK(kMaxControlInviteBoxBytes == 16384);
    InviteBundle max_b = bundle_a;
    max_b.signed_device_list.assign(kMaxInviteDeviceListBytes, 0x42);
    auto max_box_a = sealInviteBoxA(code.value().handle, code.value().secret_k.view(), max_b);
    REQUIRE(max_box_a.ok());
    CHECK(max_box_a.value().size() <= kMaxControlInviteBoxBytes);

    InviteBundle over_b = bundle_a;
    over_b.signed_device_list.assign(kMaxInviteDeviceListBytes + 1, 0x42);
    CHECK(!sealInviteBoxA(code.value().handle, code.value().secret_k.view(), over_b).ok());

    std::vector<uint8_t> oversized_wire(kMaxControlInviteBoxBytes + 1, 0xAA);
    CHECK(!openInviteBoxA(code.value().handle, code.value().secret_k.view(), oversized_wire).ok());
}

TEST_CASE("invite: symetrie a formatovani kodu bezpecnosti") {
    UserFp fp_a{};
    UserFp fp_b{};
    for (size_t i = 0; i < 32; ++i) {
        fp_a[i] = static_cast<uint8_t>(0x10 + i);
        fp_b[i] = static_cast<uint8_t>(0x80 + i);
    }

    const SafetyCode ab = safetyCode(fp_a, fp_b);
    const SafetyCode ba = safetyCode(fp_b, fp_a);
    CHECK(ab == ba);

    // Prvnich 16 B = min(fp_a, fp_b)[0..16], druhych 16 B = max(fp_a, fp_b)[0..16].
    for (size_t i = 0; i < 16; ++i) {
        CHECK(ab[i] == fp_a[i]);
        CHECK(ab[16 + i] == fp_b[i]);
    }

    const std::string fmt_ab = formatSafetyCode(fp_a, fp_b);
    const std::string fmt_ba = formatSafetyCode(fp_b, fp_a);
    CHECK(fmt_ab == fmt_ba);
    // 64 hex znaku + 15 mezer (16 skupin po 4) = 79 znaku.
    CHECK(fmt_ab.size() == 79);
    for (size_t i = 0; i < fmt_ab.size(); ++i) {
        if ((i % 5) == 4) {
            CHECK(fmt_ab[i] == ' ');
        } else {
            const char c = fmt_ab[i];
            CHECK(((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')));
        }
    }
}

TEST_CASE("invite: C-03 kanonicke URI apchat://invite/v2/<41-char-crockford-base32> a normalizeInviteUri") {
    auto gen = generateInviteCode();
    REQUIRE(gen.ok());

    auto compact = formatCompactInviteCode(gen.value().handle, gen.value().secret_k.view());
    REQUIRE(compact.ok());
    CHECK(compact.value().size() == kInviteCodeChars);

    auto uri = formatInviteUri(gen.value().handle, gen.value().secret_k.view());
    REQUIRE(uri.ok());
    CHECK(uri.value() == std::string(kInviteUriPrefixV2) + compact.value());
    CHECK(uri.value().size() == kInviteUriPrefixV2.size() + 41);

    // Kanonicke URI i case-insensitive prefix s okolnimi mezerami se zparsuje na stejny (handle, secret_k).
    auto parsed_uri = parseInviteCode(uri.value());
    REQUIRE(parsed_uri.ok());
    CHECK(parsed_uri.value().handle == gen.value().handle);
    CHECK(crypto::constantTimeEqual(parsed_uri.value().secret_k.view(), gen.value().secret_k.view()));

    std::string mixed_uri = "  APCHAT://Invite/V2/" + compact.value() + "\r\n";
    auto parsed_mixed = parseInviteCode(mixed_uri);
    REQUIRE(parsed_mixed.ok());
    CHECK(parsed_mixed.value().handle == gen.value().handle);

    // normalizeInviteUri prevede jak pomlckovy token, tak mixed-case URI na identicke kanonicke URI.
    auto hyphenated = formatInviteCode(gen.value().handle, gen.value().secret_k.view());
    REQUIRE(hyphenated.ok());
    auto norm_from_token = normalizeInviteUri(hyphenated.value());
    REQUIRE(norm_from_token.ok());
    CHECK(norm_from_token.value() == uri.value());

    auto norm_from_mixed = normalizeInviteUri(mixed_uri);
    REQUIRE(norm_from_mixed.ok());
    CHECK(norm_from_mixed.value() == uri.value());

    // Cizi URI schemata, verze nebo nadbytecne segmenty cesty musi selhat s ErrorCode::Format.
    const std::vector<std::string> bad_uris = {
        "https://autumnpartials.com/invite/" + compact.value(),
        "apchat://invite/v1/" + compact.value(),
        "apchat://other/v2/" + compact.value(),
        "apchat://invite/v2/" + compact.value() + "/extra",
        "apchat://invite/v2/",
    };
    for (const std::string& bad : bad_uris) {
        auto res = parseInviteCode(bad);
        CHECK(!res.ok());
        CHECK(res.error().code == ErrorCode::Format);
        CHECK(!normalizeInviteUri(bad).ok());
    }
}
