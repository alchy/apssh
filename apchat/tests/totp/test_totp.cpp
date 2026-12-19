// @component apchat_totp-tests
// @purpose   Unit testy izolovane enklavy apchat_totp: zlate RFC 6238 vektory (SHA1/256/512), otpauth:// parser, TotpVault + backoff.
// @depends   core, crypto, io, apchat_totp
// @thread    test
#include <apchat/totp/totp.h>

#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/random.h>

#include <doctest.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>

using namespace apchat::totp;

namespace {

ByteView asBytes(std::string_view s) {
    return ByteView(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

// Softwarova testovaci implementace HW VaultKeyPort (XOR wrap s pevnym testovacim klicem).
class MockHardwareKeyPort final : public VaultKeyPort {
public:
    MockHardwareKeyPort() {
        kek_.fill(0x5C);
    }

    Result<std::vector<uint8_t>> wrapKey(ByteView raw_master_key) override {
        std::array<uint8_t, 12> nonce{};
        if (const Status st = ithaca::crypto::randomBytes(nonce); !st.ok()) return st;
        auto ct = ithaca::crypto::aeadSeal(ithaca::crypto::AeadAlgorithm::Aes256Gcm, kek_, nonce, {}, raw_master_key);
        if (!ct.ok()) return ct.error();
        std::vector<uint8_t> out(nonce.begin(), nonce.end());
        out.insert(out.end(), ct.value().begin(), ct.value().end());
        return out;
    }

    Result<ithaca::crypto::SecretBytes> unwrapKey(ByteView wrapped_key) override {
        if (wrapped_key.size() <= 12) return makeError(ErrorCode::Format, "mock: short wrapped key");
        return ithaca::crypto::aeadOpen(ithaca::crypto::AeadAlgorithm::Aes256Gcm, kek_,
                                        wrapped_key.subspan(0, 12), {}, wrapped_key.subspan(12));
    }

private:
    std::array<uint8_t, 32> kek_{};
};

}  // namespace

TEST_CASE("totp: zlate RFC 6238 testovaci vektory pro SHA1, SHA256 a SHA512") {
    // RFC 6238 Appendix B:
    constexpr std::string_view kSeedSha1   = "12345678901234567890";
    constexpr std::string_view kSeedSha256 = "12345678901234567890123456789012";
    constexpr std::string_view kSeedSha512 = "1234567890123456789012345678901234567890123456789012345678901234";

    struct Vector {
        uint64_t    time_sec;
        const char* sha1;
        const char* sha256;
        const char* sha512;
    };
    const Vector vectors[] = {
        {59ull,          "94287082", "46119246", "90693936"},
        {1111111109ull,  "07081804", "68084774", "25091201"},
        {1111111111ull,  "14050471", "67062674", "99943326"},
        {1234567890ull,  "89005924", "91819424", "93441116"},
        {2000000000ull,  "69279037", "90698825", "38618901"},
        {20000000000ull, "65353130", "77737706", "47863826"},
    };

    for (const auto& v : vectors) {
        auto r1 = generateTotpRaw(asBytes(kSeedSha1), TotpAlgorithm::Sha1, 8, 30, v.time_sec);
        REQUIRE(r1.ok());
        CHECK(r1.value() == v.sha1);

        auto r256 = generateTotpRaw(asBytes(kSeedSha256), TotpAlgorithm::Sha256, 8, 30, v.time_sec);
        REQUIRE(r256.ok());
        CHECK(r256.value() == v.sha256);

        auto r512 = generateTotpRaw(asBytes(kSeedSha512), TotpAlgorithm::Sha512, 8, 30, v.time_sec);
        REQUIRE(r512.ok());
        CHECK(r512.value() == v.sha512);
    }
}

TEST_CASE("totp: prisny parser otpauth://totp/ URI") {
    // Base32("12345678901234567890") = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    const std::string uri =
        "otpauth://totp/ApChat:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ApChat&algorithm=SHA1&digits=8&period=30";
    auto parsed = parseOtpAuthUri(uri);
    REQUIRE(parsed.ok());
    CHECK(parsed.value().issuer == "ApChat");
    CHECK(parsed.value().account == "alice@example.com");
    CHECK(parsed.value().algorithm == TotpAlgorithm::Sha1);
    CHECK(parsed.value().digits == 8);
    CHECK(parsed.value().period == 30);

    auto code = generateTotp(parsed.value(), 59ull);
    REQUIRE(code.ok());
    CHECK(code.value() == "94287082");

    // Odmitnuti neplatnych / nebezpecnych URI:
    CHECK(!parseOtpAuthUri("otpauth://hotp/Test?secret=GEZDGNBV").ok());
    CHECK(!parseOtpAuthUri("javascript:alert(1)").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?issuer=NoSecret").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?secret=NOT_BASE32!!!").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?secret=GEZDGNBV&digits=5").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?secret=GEZDGNBV&period=15").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Bad%00Name?secret=GEZDGNBV").ok());
}

TEST_CASE("totp: TotpVault PIN, zamceni/odemceni, backoff, manipulace a limity") {
    CHECK(kDefaultPinKdfIterations == 600000);

    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_pin.vault";
    std::error_code ec;
    std::filesystem::remove(tmp, ec);

    MockHardwareKeyPort backoff_hw;
    const VaultOptions fast_opts{1000, &backoff_hw};

    auto entry = parseOtpAuthUri("otpauth://totp/Relay:jan?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30");
    REQUIRE(entry.ok());
    const TotpEntryId eid = entry.value().id;

    {
        TotpVault vault(tmp.string(), fast_opts);
        // Prilis kratky nebo neciselny PIN musi selhat.
        CHECK(!vault.createWithPin("12345").ok());
        CHECK(!vault.createWithPin("12345a").ok());

        REQUIRE(vault.createWithPin("123456").ok());
        CHECK(vault.isUnlocked());
        REQUIRE(vault.addEntry(std::move(entry.value())).ok());

        // Overeni stropu delky poli v addEntry (> 65535 B).
        TotpEntry oversized;
        oversized.issuer.assign(70000, 'x');
        oversized.secret = ithaca::crypto::SecretBytes(asBytes("12345678901234567890"));
        CHECK(!vault.addEntry(std::move(oversized)).ok());

        REQUIRE(vault.save().ok());

        auto code = vault.generateCode(eid, 59ull);
        REQUIRE(code.ok());
        CHECK(code.value() == "94287082");

        // Po lock() nesmi vratit zadny kod ani seznam.
        vault.lock();
        CHECK(!vault.isUnlocked());
        CHECK(!vault.generateCode(eid, 59ull).ok());
        CHECK(!vault.listEntries().ok());
    }

    // Znovu otevreme ze souboru: chybny PIN -> exponencialni backoff.
    {
        TotpVault vault(tmp.string(), fast_opts);
        const uint64_t t0 = 100000ull;
        auto wrong1 = vault.unlockWithPin("000000", t0);
        CHECK(!wrong1.ok());
        CHECK(vault.failedAttempts() == 1);
        CHECK(vault.lockoutUntilMs() == t0 + 1000ull);   // 1s backoff

        // Behem backoffu je i spravny PIN zablokovan (Busy).
        auto blocked = vault.unlockWithPin("123456", t0 + 500ull);
        CHECK(!blocked.ok());
        CHECK(blocked.code == ErrorCode::Busy);

        // Druha chyba po uplynuti 1s -> 2s backoff.
        auto wrong2 = vault.unlockWithPin("999999", t0 + 1000ull);
        CHECK(!wrong2.ok());
        CHECK(vault.failedAttempts() == 2);
        CHECK(vault.lockoutUntilMs() == t0 + 1000ull + 2000ull);

        // Rucni vynulovani backoff poli v souboru musi byt odhaleno jako VerificationFailed!
        {
            std::ifstream in(tmp, std::ios::binary | std::ios::ate);
            REQUIRE(in.is_open());
            const auto sz = in.tellg();
            in.seekg(0);
            std::vector<uint8_t> raw(static_cast<size_t>(sz));
            in.read(reinterpret_cast<char*>(raw.data()), sz);
            in.close();

            // Zaloha originalu + manipulace bajtu failed_attempts (offset 13..16) a lockout_until_ms (17..24).
            const std::vector<uint8_t> backup = raw;
            std::memset(raw.data() + 13, 0, 12);
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
            out.close();

            auto tampered = vault.unlockWithPin("123456", t0 + 3000ull);
            CHECK(!tampered.ok());
            CHECK(tampered.code == ErrorCode::VerificationFailed);

            // Obnovime neporuseny soubor pro dalsi krok testu.
            std::ofstream restore(tmp, std::ios::binary | std::ios::trunc);
            restore.write(reinterpret_cast<const char*>(backup.data()), static_cast<std::streamsize>(backup.size()));
            restore.close();
        }

        // Saturace pri preteceni now_ms + backoff (UINT64_MAX - 10).
        auto wrong_sat = vault.unlockWithPin("888888", std::numeric_limits<uint64_t>::max() - 10ull);
        CHECK(!wrong_sat.ok());
        CHECK(vault.lockoutUntilMs() == std::numeric_limits<uint64_t>::max());

        // Po odemceni s casem == UINT64_MAX (vynulujeme testem pres novy trezor nebo rovnou UINT64_MAX).
        REQUIRE(vault.unlockWithPin("123456", std::numeric_limits<uint64_t>::max()).ok());
        CHECK(vault.isUnlocked());
        CHECK(vault.failedAttempts() == 0);
        auto code = vault.generateCode(eid, 59ull);
        REQUIRE(code.ok());
        CHECK(code.value() == "94287082");
    }

    // Overeni I/O chyby v createWithPin -> trezor musi zustat zamceny.
    {
        TotpVault bad_path("/nonexistent_dir_xyz_999/sub/vault.bin", fast_opts);
        CHECK(!bad_path.createWithPin("123456").ok());
        CHECK(!bad_path.isUnlocked());
    }

    std::filesystem::remove(tmp, ec);
}

TEST_CASE("totp: TotpVault s HW-wrapped klicem pres VaultKeyPort") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_hw.vault";
    std::error_code ec;
    std::filesystem::remove(tmp, ec);

    MockHardwareKeyPort hw_port;
    auto entry = parseOtpAuthUri("otpauth://totp/HW:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30");
    REQUIRE(entry.ok());
    const TotpEntryId eid = entry.value().id;

    {
        TotpVault vault(tmp.string());
        REQUIRE(vault.createWithHardwareKey(hw_port).ok());
        REQUIRE(vault.addEntry(std::move(entry.value())).ok());
        REQUIRE(vault.save().ok());
        vault.lock();
    }
    {
        TotpVault vault(tmp.string());
        REQUIRE(vault.unlockWithHardwareKey(hw_port).ok());
        auto list = vault.listEntries();
        REQUIRE(list.ok());
        REQUIRE(list.value().size() == 1);
        CHECK(list.value()[0].issuer == "HW");
        CHECK(vault.generateCode(eid, 59ull).ok());
    }

    std::filesystem::remove(tmp, ec);
}
