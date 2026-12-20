// @component apchat_totp-tests
// @purpose   Unit testy izolovane enklavy apchat_totp: zlate RFC 6238 vektory, otpauth:// parser, TotpVault, backoff, rollback a KDF limity.
// @depends   core, crypto, io, apchat_totp
// @thread    test
#include <apchat/totp/totp.h>

#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/random.h>
#include <ithaca/io/private_file.h>

#include <doctest.h>

#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <vector>

using namespace apchat::totp;

namespace {

ByteView asBytes(std::string_view s) {
    return ByteView(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::vector<uint8_t> slurpFile(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    REQUIRE(in.is_open());
    const auto sz = in.tellg();
    in.seekg(0);
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    if (sz > 0) {
        in.read(reinterpret_cast<char*>(raw.data()), sz);
    }
    return raw;
}

void overwriteRawFile(const std::filesystem::path& p, const std::vector<uint8_t>& raw) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    REQUIRE(out.is_open());
    out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    out.close();
}

void cleanupVaultFiles(const std::filesystem::path& p) {
    std::error_code ec;
    std::filesystem::remove(p, ec);
    std::filesystem::remove(std::filesystem::path(p.string() + ".keyport"), ec);
}

// Softwarova testovaci implementace HW VaultKeyPort bez epochy (vychozi Unsupported).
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

// Testovaci HW VaultKeyPort s monotonni epochou proti rollbacku.
class EpochMockKeyPort final : public VaultKeyPort {
public:
    EpochMockKeyPort() {
        kek_.fill(0xA3);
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
        if (wrapped_key.size() <= 12) return makeError(ErrorCode::Format, "epoch_mock: short wrapped key");
        return ithaca::crypto::aeadOpen(ithaca::crypto::AeadAlgorithm::Aes256Gcm, kek_,
                                        wrapped_key.subspan(0, 12), {}, wrapped_key.subspan(12));
    }

    Result<uint64_t> readEpoch() override { return epoch_; }

    Status writeEpoch(uint64_t epoch) override {
        if (epoch < epoch_) return makeError(ErrorCode::VerificationFailed, "epoch_mock: rollback");
        epoch_ = epoch;
        return okStatus();
    }

    uint64_t currentEpoch() const noexcept { return epoch_; }

private:
    std::array<uint8_t, 32> kek_{};
    uint64_t                epoch_ = 0;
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

TEST_CASE("totp: prisny parser otpauth://totp/ URI vcetne prazdneho account a &issuer=") {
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

    // Regrese REV-LOW-06: prazdny account a prazdny query parametr &issuer= musi selhat!
    CHECK(!parseOtpAuthUri("otpauth://totp/:?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/ApChat:?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/ApChat:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/alice?issuer=&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").ok());
}

TEST_CASE("totp: TotpVault PIN, zamceni/odemceni, backoff, manipulace a limity") {
    CHECK(kDefaultPinKdfIterations == 600000);
    CHECK(kMinPinKdfIterations == 600000);
    CHECK(kMaxPinKdfIterations == 2000000);

    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_pin.vault";
    cleanupVaultFiles(tmp);

    MockHardwareKeyPort backoff_hw;
    const VaultOptions fast_opts{1000, &backoff_hw, true};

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

        // Regrese REV-MED-09: druhy createWithPin na existujicim trezoru musi selhat bez prepisu!
        const Status overwrite_st = vault.createWithPin("654321");
        CHECK(!overwrite_st.ok());
        CHECK(overwrite_st.code == ErrorCode::Busy);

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
            std::vector<uint8_t> raw = slurpFile(tmp);
            const std::vector<uint8_t> backup = raw;
            std::memset(raw.data() + 13, 0, 12);
            overwriteRawFile(tmp, raw);

            auto tampered = vault.unlockWithPin("123456", t0 + 3000ull);
            CHECK(!tampered.ok());
            CHECK(tampered.code == ErrorCode::VerificationFailed);

            overwriteRawFile(tmp, backup);
        }

        // Saturace pri preteceni now_ms + backoff (UINT64_MAX - 10).
        auto wrong_sat = vault.unlockWithPin("888888", std::numeric_limits<uint64_t>::max() - 10ull);
        CHECK(!wrong_sat.ok());
        CHECK(vault.lockoutUntilMs() == std::numeric_limits<uint64_t>::max());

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

    cleanupVaultFiles(tmp);
}

TEST_CASE("totp: TotpVault s HW-wrapped klicem pres VaultKeyPort a ochrana proti prepisu") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_hw.vault";
    cleanupVaultFiles(tmp);

    MockHardwareKeyPort hw_port;
    auto entry = parseOtpAuthUri("otpauth://totp/HW:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30");
    REQUIRE(entry.ok());
    const TotpEntryId eid = entry.value().id;

    {
        TotpVault vault(tmp.string());
        REQUIRE(vault.createWithHardwareKey(hw_port).ok());
        // Druhy pokus o createWithHardwareKey bez resetVault musi selhat!
        CHECK(vault.createWithHardwareKey(hw_port).code == ErrorCode::Busy);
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
        REQUIRE(vault.resetVault().ok());
        CHECK(!vault.isUnlocked());
        CHECK(!std::filesystem::exists(tmp));
        CHECK(!std::filesystem::exists(std::filesystem::path(tmp.string() + ".keyport")));
    }

    cleanupVaultFiles(tmp);
}

TEST_CASE("totp: REV-HIGH-09 - FileKeyPort (.keyport 0600), odstraneni verejneho fallbacku a ochrana proti rollbacku") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_rollback.vault";
    const auto kp  = std::filesystem::path(tmp.string() + ".keyport");
    cleanupVaultFiles(tmp);

    VaultOptions default_port_opts;
    default_port_opts.pin_kdf_iterations       = 1000;
    default_port_opts.backoff_key_port         = nullptr;   // pouzije vychozi lokalni FileKeyPort
    default_port_opts.allow_fast_kdf_for_tests = true;

    // 1. Vytvoreni trezoru vygeneruje privatni .keyport s pravy 0600.
    {
        TotpVault vault(tmp.string(), default_port_opts);
        REQUIRE(vault.createWithPin("135791").ok());
        REQUIRE(std::filesystem::exists(kp));
        auto is_priv = ithaca::io::isPrivateFile(kp.string());
        REQUIRE(is_priv.ok());
        CHECK(is_priv.value());
    }

    // 2. Ulozime zalohu v1 souboru trezoru (failed_attempts == 0, epocha == 1).
    const std::vector<uint8_t> backup_v1 = slurpFile(tmp);

    // 3. Chybny PIN zvysi failed_attempts na 1 a posune epochu v .keyport na 2.
    {
        TotpVault vault(tmp.string(), default_port_opts);
        const Status st = vault.unlockWithPin("000000", 50000ull);
        CHECK(!st.ok());
        CHECK(st.code == ErrorCode::VerificationFailed);
        CHECK(vault.failedAttempts() == 1);
    }
    const std::vector<uint8_t> state_v2 = slurpFile(tmp);

    // 4. Utocnik vrati starsi zalohu backup_v1 souboru trezoru z disku (rollback utok!) ->
    //    odemceni i se spravnym PINem MUSI okamzite selhat s VerificationFailed!
    overwriteRawFile(tmp, backup_v1);
    {
        TotpVault vault(tmp.string(), default_port_opts);
        const Status st = vault.unlockWithPin("135791", 90000ull);
        CHECK(!st.ok());
        CHECK(st.code == ErrorCode::VerificationFailed);
    }

    // 5. Vraceni aktualniho state_v2 odemkne trezor korektne (a posune epochu na 3 pri vynulovani failed_attempts).
    overwriteRawFile(tmp, state_v2);
    {
        TotpVault vault(tmp.string(), default_port_opts);
        REQUIRE(vault.unlockWithPin("135791", 90000ull).ok());
        CHECK(vault.isUnlocked());

        // Smazani .keyport z disku znemozni dalsi odemceni (zadny bezklicovy SHA-256 fallback neexistuje!).
        vault.lock();
        std::error_code ec;
        std::filesystem::remove(kp, ec);
        const Status no_kp = vault.unlockWithPin("135791", 95000ull);
        CHECK(!no_kp.ok());
        CHECK(no_kp.code == ErrorCode::VerificationFailed);

        // resetVault bezpecne uklidi zbyvajici soubory a dovoli vytvorit novy trezor.
        REQUIRE(vault.resetVault().ok());
        CHECK(!std::filesystem::exists(tmp));
        REQUIRE(vault.createWithPin("246810").ok());
        REQUIRE(vault.resetVault().ok());
    }

    // 6. Test vlastniho VaultKeyPort s epochou (EpochMockKeyPort): rollback po pridani polozky selze.
    EpochMockKeyPort epoch_port;
    VaultOptions epoch_opts{1000, &epoch_port, true};
    {
        TotpVault vault(tmp.string(), epoch_opts);
        REQUIRE(vault.createWithPin("246810").ok());
        CHECK(epoch_port.currentEpoch() == 1);
        const std::vector<uint8_t> snap1 = slurpFile(tmp);

        auto entry = parseOtpAuthUri("otpauth://totp/Bank:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        REQUIRE(entry.ok());
        REQUIRE(vault.addEntry(std::move(entry.value())).ok());
        REQUIRE(vault.save().ok());
        CHECK(epoch_port.currentEpoch() == 2);
        vault.lock();

        // Rollback souboru na snap1 (epocha 1 < ulozena epocha 2) musi selhat!
        overwriteRawFile(tmp, snap1);
        const Status rb = vault.unlockWithPin("246810", 100000ull);
        CHECK(!rb.ok());
        CHECK(rb.code == ErrorCode::VerificationFailed);
    }

    cleanupVaultFiles(tmp);
}

TEST_CASE("totp: REV-HIGH-10 - tvrde meze kdf_iterations [600000, 2000000] a ochrana proti 0xFFFFFFFF CPU DoS") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_kdf_bounds.vault";
    cleanupVaultFiles(tmp);

    // 1. V produkcnim rezimu (allow_fast_kdf_for_tests == false) je cokoliv mimo [600000, 2000000] odmitnuto.
    {
        VaultOptions low_prod{599999, nullptr, false};
        TotpVault v_low(tmp.string(), low_prod);
        CHECK(v_low.createWithPin("123456").code == ErrorCode::InvalidArgument);

        VaultOptions high_prod{2000001, nullptr, false};
        TotpVault v_high(tmp.string(), high_prod);
        CHECK(v_high.createWithPin("123456").code == ErrorCode::InvalidArgument);
    }

    // 2. I s allow_fast_kdf_for_tests == true plati tvrde meze [1000, 2000000].
    {
        VaultOptions too_fast{999, nullptr, true};
        TotpVault v_fast(tmp.string(), too_fast);
        CHECK(v_fast.createWithPin("123456").code == ErrorCode::InvalidArgument);

        VaultOptions too_high{2000001, nullptr, true};
        TotpVault v_high(tmp.string(), too_high);
        CHECK(v_high.createWithPin("123456").code == ErrorCode::InvalidArgument);
    }

    // 3. Vytvorime trezor s 1000 iteracemi (pro test) a podvrhneme kdf_iterations v hlavicce na 0xFFFFFFFF.
    {
        VaultOptions fast_opts{1000, nullptr, true};
        TotpVault vault(tmp.string(), fast_opts);
        REQUIRE(vault.createWithPin("123456").ok());
        vault.lock();

        // Bez allow_fast_kdf_for_tests musi otevreni souboru s 1000 iteracemi okamzite selhat s Format.
        TotpVault prod_vault(tmp.string());
        CHECK(prod_vault.unlockWithPin("123456", 10000ull).code == ErrorCode::Format);

        // Podvrzena hlavicka s kdf_iterations = 0xFFFFFFFF (offset 9..12) musi selhat za < 10 ms s Format!
        std::vector<uint8_t> raw = slurpFile(tmp);
        REQUIRE(raw.size() > 16);
        raw[9]  = 0xFF;
        raw[10] = 0xFF;
        raw[11] = 0xFF;
        raw[12] = 0xFF;
        overwriteRawFile(tmp, raw);

        const auto t_start = std::chrono::steady_clock::now();
        const Status dos_st = prod_vault.unlockWithPin("123456", 10000ull);
        const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t_start).count();
        CHECK(!dos_st.ok());
        CHECK(dos_st.code == ErrorCode::Format);
        CHECK(elapsed_ms < 25);
    }

    cleanupVaultFiles(tmp);
}

TEST_CASE("totp: verifyCodeAt v konstantnim case bez exportu seedu") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_verify.vault";
    cleanupVaultFiles(tmp);

    VaultOptions fast_opts{1000, nullptr, true};
    TotpVault vault(tmp.string(), fast_opts);
    REQUIRE(vault.createWithPin("123456").ok());

    auto e1 = parseOtpAuthUri("otpauth://totp/Svc1:a@test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30");
    auto e2 = parseOtpAuthUri("otpauth://totp/Svc2:b@test?secret=JBSWY3DPEHPK3PXP&digits=6&period=30");
    REQUIRE(e1.ok());
    REQUIRE(e2.ok());
    const TotpEntryId id1 = e1.value().id;
    const TotpEntryId id2 = e2.value().id;
    const auto expected_e1_t59 = generateTotp(e1.value(), 59ull);
    const auto expected_e2_t59 = generateTotp(e2.value(), 59ull);
    REQUIRE(expected_e1_t59.ok());
    REQUIRE(expected_e2_t59.ok());

    REQUIRE(vault.addEntry(std::move(e1.value())).ok());
    REQUIRE(vault.addEntry(std::move(e2.value())).ok());

    // Overeni konkretni polozky i vsech polozek (nullptr).
    auto m1 = vault.verifyCodeAt(&id1, expected_e1_t59.value(), 59ull);
    REQUIRE(m1.ok());
    CHECK(m1.value());

    auto m1_wrong = vault.verifyCodeAt(&id1, "000000", 59ull);
    REQUIRE(m1_wrong.ok());
    CHECK(!m1_wrong.value());

    auto m2 = vault.verifyCodeAt(&id2, expected_e2_t59.value(), 59ull);
    REQUIRE(m2.ok());
    CHECK(m2.value());

    auto m_any = vault.verifyCodeAt(nullptr, expected_e2_t59.value(), 59ull);
    REQUIRE(m_any.ok());
    CHECK(m_any.value());

    // Predchozi 30s okno (t=29) nesmi projit pro t=59.
    const auto code_t29 = vault.generateCode(id1, 29ull);
    REQUIRE(code_t29.ok());
    if (code_t29.value() != expected_e1_t59.value()) {
        auto m_prev = vault.verifyCodeAt(&id1, code_t29.value(), 59ull);
        REQUIRE(m_prev.ok());
        CHECK(!m_prev.value());
    }

    // Neplatny format code6 -> InvalidArgument, neexistujici id -> NotFound, zamceny trezor -> VerificationFailed.
    CHECK(vault.verifyCodeAt(&id1, "12345", 59ull).error().code == ErrorCode::InvalidArgument);
    CHECK(vault.verifyCodeAt(&id1, "1234567", 59ull).error().code == ErrorCode::InvalidArgument);
    CHECK(vault.verifyCodeAt(&id1, "12345a", 59ull).error().code == ErrorCode::InvalidArgument);

    TotpEntryId missing{};
    missing.fill(0xFE);
    CHECK(vault.verifyCodeAt(&missing, "123456", 59ull).error().code == ErrorCode::NotFound);

    vault.lock();
    CHECK(vault.verifyCodeAt(nullptr, "123456", 59ull).error().code == ErrorCode::VerificationFailed);

    cleanupVaultFiles(tmp);
}
