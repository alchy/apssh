// @component apchat_totp-tests
// @purpose   Unit testy izolovane enklavy apchat_totp: RFC 6238, C-05/C-08 PlatformVaultKeyPort, L-23 shredding, H-10 epocha, M-11/M-12, L-25.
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

// Garantuje nulovy unik testovacich polozek v macOS Keychain / DPAPI / Linux keyring i na disku.
void cleanupVaultFiles(const std::filesystem::path& p) {
    PlatformVaultKeyPort kp(p.string());
    (void)kp.destroyKey();
    std::error_code ec;
    std::filesystem::remove(p, ec);
    std::filesystem::remove(std::filesystem::path(p.string() + ".keyport"), ec);
}

// Softwarova testovaci implementace HW VaultKeyPort bez epochy (vychozi Unsupported).
class MockHardwareKeyPort final : public VaultKeyPort {
public:
    explicit MockHardwareKeyPort(uint8_t fill_byte = 0x5C) {
        kek_.fill(fill_byte);
    }

    Result<std::vector<uint8_t>> wrapKey(ByteView raw_master_key) override {
        if (destroyed_) return makeError(ErrorCode::VerificationFailed, "mock: key destroyed");
        std::array<uint8_t, 12> nonce{};
        if (const Status st = ithaca::crypto::randomBytes(nonce); !st.ok()) return st;
        auto ct = ithaca::crypto::aeadSeal(ithaca::crypto::AeadAlgorithm::Aes256Gcm, kek_, nonce, {}, raw_master_key);
        if (!ct.ok()) return ct.error();
        std::vector<uint8_t> out(nonce.begin(), nonce.end());
        out.insert(out.end(), ct.value().begin(), ct.value().end());
        return out;
    }

    Result<ithaca::crypto::SecretBytes> unwrapKey(ByteView wrapped_key) override {
        if (destroyed_) return makeError(ErrorCode::VerificationFailed, "mock: key destroyed");
        if (wrapped_key.size() <= 12) return makeError(ErrorCode::Format, "mock: short wrapped key");
        return ithaca::crypto::aeadOpen(ithaca::crypto::AeadAlgorithm::Aes256Gcm, kek_,
                                        wrapped_key.subspan(0, 12), {}, wrapped_key.subspan(12));
    }

    Status destroyKey() override {
        ithaca::crypto::secureZero(kek_.data(), kek_.size());
        destroyed_ = true;
        return okStatus();
    }

private:
    std::array<uint8_t, 32> kek_{};
    bool                    destroyed_ = false;
};

// Testovaci HW VaultKeyPort s monotonni epochou a simulaci padu procesu pred writeEpoch (H-10, M-11).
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

    Result<uint64_t> readEpoch() override {
        if (!has_epoch_) return makeError(ErrorCode::NotFound, "epoch_mock: uninitialized");
        return epoch_;
    }

    Status writeEpoch(uint64_t epoch) override {
        if (fail_next_write_epoch_) {
            fail_next_write_epoch_ = false;
            return makeError(ErrorCode::Io, "epoch_mock: simulated crash before writeEpoch completed");
        }
        if (has_epoch_ && epoch < epoch_) {
            return makeError(ErrorCode::VerificationFailed, "epoch_mock: rollback");
        }
        has_epoch_ = true;
        epoch_     = epoch;
        ++write_epoch_calls_;
        return okStatus();
    }

    Status destroyKey() override {
        if ( ithaca::crypto::randomBytes(kek_).ok() ) {
            has_epoch_ = false;
            epoch_     = 0;
            return okStatus();
        }
        return makeError(ErrorCode::Internal, "epoch_mock: randomBytes failed");
    }

    void failNextWriteEpoch(bool v = true) noexcept { fail_next_write_epoch_ = v; }
    uint64_t currentEpoch() const noexcept { return epoch_; }
    uint32_t writeEpochCalls() const noexcept { return write_epoch_calls_; }

private:
    std::array<uint8_t, 32> kek_{};
    bool                    has_epoch_             = false;
    uint64_t                epoch_                 = 0;
    uint32_t                write_epoch_calls_     = 0;
    bool                    fail_next_write_epoch_ = false;
};

}  // namespace

TEST_CASE("totp: zlate RFC 6238 testovaci vektory pro SHA1, SHA256 a SHA512") {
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

    CHECK(!parseOtpAuthUri("otpauth://hotp/Test?secret=GEZDGNBV").ok());
    CHECK(!parseOtpAuthUri("javascript:alert(1)").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?issuer=NoSecret").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?secret=NOT_BASE32!!!").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?secret=GEZDGNBV&digits=5").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Test?secret=GEZDGNBV&period=15").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/Bad%00Name?secret=GEZDGNBV").ok());

    CHECK(!parseOtpAuthUri("otpauth://totp/:?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/ApChat:?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/ApChat:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=").ok());
    CHECK(!parseOtpAuthUri("otpauth://totp/alice?issuer=&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").ok());
}

TEST_CASE("totp: TotpVault PIN+HW Argon2id, zamceni/odemceni, monotonni backoff, persist-before-KDF a limity") {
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
        CHECK(!vault.createWithPin("12345").ok());
        CHECK(!vault.createWithPin("12345a").ok());

        REQUIRE(vault.createWithPin("123456").ok());
        CHECK(vault.isUnlocked());
        CHECK(!std::filesystem::exists(std::filesystem::path(tmp.string() + ".keyport")));

        const Status overwrite_st = vault.createWithPin("654321");
        CHECK(!overwrite_st.ok());
        CHECK(overwrite_st.code == ErrorCode::Busy);

        REQUIRE(vault.addEntry(std::move(entry.value())).ok());

        TotpEntry oversized;
        oversized.issuer.assign(70000, 'x');
        oversized.secret = ithaca::crypto::SecretBytes(asBytes("12345678901234567890"));
        CHECK(!vault.addEntry(std::move(oversized)).ok());

        REQUIRE(vault.save().ok());

        auto code = vault.generateCode(eid, 59ull);
        REQUIRE(code.ok());
        CHECK(code.value() == "94287082");

        vault.lock();
        CHECK(!vault.isUnlocked());
        CHECK(!vault.generateCode(eid, 59ull).ok());
        CHECK(!vault.listEntries().ok());
    }

    // Znovu otevreme ze souboru: chybny PIN -> exponencialni backoff + M-11 monotonni cas.
    {
        TotpVault vault(tmp.string(), fast_opts);
        const uint64_t t0 = 100000ull;
        auto wrong1 = vault.unlockWithPin("000000", t0);
        CHECK(!wrong1.ok());
        CHECK(vault.failedAttempts() == 1);
        CHECK(vault.lockoutUntilMs() == t0 + 1000ull);

        // Behem backoffu je i spravny PIN zablokovan (Busy).
        auto blocked = vault.unlockWithPin("123456", t0 + 500ull);
        CHECK(!blocked.ok());
        CHECK(blocked.code == ErrorCode::Busy);

        // M-11: Pokus pretocit now_ms zpet (< last_attempt_ms_) behem backoffu i po nem musi selhat!
        auto rewound_locked = vault.unlockWithPin("123456", 500ull);
        CHECK(!rewound_locked.ok());
        CHECK(rewound_locked.code == ErrorCode::Busy);

        // Druha chyba po uplynuti 1s -> 2s backoff.
        auto wrong2 = vault.unlockWithPin("999999", t0 + 1000ull);
        CHECK(!wrong2.ok());
        CHECK(vault.failedAttempts() == 2);
        CHECK(vault.lockoutUntilMs() == t0 + 1000ull + 2000ull);

        // Rucni vynulovani backoff poli v souboru (offset 13..24) musi byt odhaleno jako VerificationFailed!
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

        // M-11: Po odemceni a zamceni je pretoceni now_ms zpet (< max_seen_now_ms) stale odmitnuto!
        vault.lock();
        auto rewound_after = vault.unlockWithPin("123456", t0 + 5000ull);
        CHECK(!rewound_after.ok());
        CHECK(rewound_after.code == ErrorCode::InvalidArgument);

        REQUIRE(vault.unlockWithPin("123456", std::numeric_limits<uint64_t>::max()).ok());
        auto code = vault.generateCode(eid, 59ull);
        REQUIRE(code.ok());
        CHECK(code.value() == "94287082");
        REQUIRE(vault.resetVault().ok());
    }

    // Overeni I/O chyby v createWithPin -> trezor musi zustat zamceny a nesmi zanechat Keychain tajemstvi.
    {
        VaultOptions bad_opts;
        bad_opts.pin_kdf_iterations       = 1000;
        bad_opts.allow_fast_kdf_for_tests = true;
        TotpVault bad_path("/nonexistent_dir_xyz_999/sub/vault.bin", bad_opts);
        CHECK(!bad_path.createWithPin("123456").ok());
        CHECK(!bad_path.isUnlocked());
        PlatformVaultKeyPort check_kp("/nonexistent_dir_xyz_999/sub/vault.bin");
        CHECK(check_kp.readEpoch().error().code == ErrorCode::NotFound);
    }

    cleanupVaultFiles(tmp);
}

TEST_CASE("totp: C-05, C-08, L-23 - PlatformVaultKeyPort (0 .keyport souboru), kombinace PIN+HW, dualni HW slot a skartace") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_c05_l23.vault";
    const auto kp  = std::filesystem::path(tmp.string() + ".keyport");
    cleanupVaultFiles(tmp);

    VaultOptions default_port_opts;
    default_port_opts.pin_kdf_iterations       = 1000;
    default_port_opts.backoff_key_port         = nullptr;   // automaticky PlatformVaultKeyPort (OS Keychain/DPAPI/Keyring)
    default_port_opts.allow_fast_kdf_for_tests = true;

    auto entry = parseOtpAuthUri("otpauth://totp/Enclave:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30");
    REQUIRE(entry.ok());
    const TotpEntryId eid = entry.value().id;

    // 1. C-08: Vytvoreni trezoru NESMI vytvorit zadny plaintext .keyport soubor na disku!
    MockHardwareKeyPort bio_port(0x91);
    {
        TotpVault vault(tmp.string(), default_port_opts);
        REQUIRE(vault.createWithPin("135791").ok());
        CHECK(!std::filesystem::exists(kp));
        REQUIRE(std::filesystem::exists(tmp));
        auto is_priv = ithaca::io::isPrivateFile(tmp.string());
        REQUIRE(is_priv.ok());
        CHECK(is_priv.value());

        REQUIRE(vault.addEntry(std::move(entry.value())).ok());
        REQUIRE(vault.save().ok());

        // C-05: Povoleni biometrickeho / HW slotu na PIN trezoru (dual-slot PIN + HW).
        CHECK(!vault.hasHardwareUnlock());
        REQUIRE(vault.enableHardwareUnlock(bio_port).ok());
        CHECK(vault.hasHardwareUnlock());
        CHECK(!std::filesystem::exists(kp));
    }

    // 2. Dual-slot: odemceni jak pres HW biometricky port, tak pres PIN!
    {
        TotpVault vault(tmp.string(), default_port_opts);
        REQUIRE(vault.unlockWithHardwareKey(bio_port).ok());
        CHECK(vault.isUnlocked());
        CHECK(vault.generateCode(eid, 59ull).value() == "94287082");
        vault.lock();

        REQUIRE(vault.unlockWithPin("135791", 20000ull).ok());
        CHECK(vault.isUnlocked());
        CHECK(vault.generateCode(eid, 59ull).value() == "94287082");
    }

    // 3. C-05: Zkopirovani souboru trezoru k jinemu HW/Keychain klíci (offline kradez souboru bez K_hw) ->
    //    i se ZNALOSTI PRESNEHO 6MISTNEHO PINu ("135791") MUSI desifrovani selhat!
    const std::vector<uint8_t> stolen_vault_copy = slurpFile(tmp);
    {
        MockHardwareKeyPort wrong_hw_port(0x22);
        VaultOptions wrong_hw_opts{1000, &wrong_hw_port, true};
        TotpVault offline_attacker(tmp.string(), wrong_hw_opts);
        const Status crack_st = offline_attacker.unlockWithPin("135791", 30000ull);
        CHECK(!crack_st.ok());
        CHECK(crack_st.code == ErrorCode::VerificationFailed);
    }

    // 4. L-23: True Cryptographic Shredding pri resetVault()!
    //    Utocnik ma kopii `stolen_vault_copy` porizenou PRED resetVault() a zna presny PIN "135791".
    //    Po resetVault() je OS Keychain/DPAPI/Keyring tajemstvi zniceno -> obnovena kopie NELZE odemknout!
    {
        TotpVault vault(tmp.string(), default_port_opts);
        REQUIRE(vault.resetVault().ok());
        CHECK(!std::filesystem::exists(tmp));
        CHECK(!std::filesystem::exists(kp));

        // Utocnik obnovi ukradenou kopii souboru zpatky na puvodni cestu a zkusi presny PIN:
        overwriteRawFile(tmp, stolen_vault_copy);
        const Status after_shred = vault.unlockWithPin("135791", 40000ull);
        CHECK(!after_shred.ok());
        CHECK(after_shred.code == ErrorCode::VerificationFailed);

        // I kdyz uzivatel vytvori novy trezor na stejne ceste (novy nahodny KEK v Keychainu),
        // stara kopie stolen_vault_copy je stale kryptograficky mrtva!
        REQUIRE(vault.resetVault().ok());
        REQUIRE(vault.createWithPin("135791").ok());
        vault.lock();

        overwriteRawFile(tmp, stolen_vault_copy);
        const Status after_recreate = vault.unlockWithPin("135791", 50000ull);
        CHECK(!after_recreate.ok());
        CHECK(after_recreate.code == ErrorCode::VerificationFailed);

        REQUIRE(vault.resetVault().ok());
    }

    // 5. PIN-only testovaci trezor (allow_pin_only_for_tests = true) MUSI byt v produkci odmitnut!
    {
        VaultOptions pin_only_opts;
        pin_only_opts.pin_kdf_iterations       = 1000;
        pin_only_opts.allow_fast_kdf_for_tests = true;
        pin_only_opts.allow_pin_only_for_tests = true;

        TotpVault test_vault(tmp.string(), pin_only_opts);
        REQUIRE(test_vault.createWithPin("123456").ok());
        test_vault.lock();

        VaultOptions prod_like_opts;
        prod_like_opts.pin_kdf_iterations       = 1000;
        prod_like_opts.allow_fast_kdf_for_tests = true;
        prod_like_opts.allow_pin_only_for_tests = false;

        TotpVault prod_vault(tmp.string(), prod_like_opts);
        const Status rej = prod_vault.unlockWithPin("123456", 10000ull);
        CHECK(!rej.ok());
        CHECK(rej.code == ErrorCode::Format);

        REQUIRE(test_vault.resetVault().ok());
        REQUIRE(prod_vault.resetVault().ok());
    }

    cleanupVaultFiles(tmp);
}

TEST_CASE("totp: H-10 & M-11 - crash-safe zotaveni monotonni epochy (N, N+1), zamitnuti rollbacku a fail-closed persist-before-KDF") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_h10_epoch.vault";
    cleanupVaultFiles(tmp);

    EpochMockKeyPort epoch_port;
    VaultOptions epoch_opts{1000, &epoch_port, true};

    // 1. Vytvorime trezor (epocha = 1) a ulozime zalohu snap_epoch1.
    TotpEntryId saved_id{};
    std::vector<uint8_t> snap_epoch1;
    std::vector<uint8_t> snap_crashed_epoch2;
    {
        TotpVault vault(tmp.string(), epoch_opts);
        REQUIRE(vault.createWithPin("246810").ok());
        CHECK(epoch_port.currentEpoch() == 1);
        snap_epoch1 = slurpFile(tmp);

        // 2. Simulujeme pad procesu tesne PO atomickem zapisu souboru trezoru (file_epoch = 2),
        //    ale PRED dokoncenim writeEpoch(2) (hw_epoch zustane 1!).
        auto entry = parseOtpAuthUri("otpauth://totp/Bank:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30");
        REQUIRE(entry.ok());
        saved_id = entry.value().id;
        REQUIRE(vault.addEntry(std::move(entry.value())).ok());

        epoch_port.failNextWriteEpoch(true);
        const Status crashed_save = vault.save();
        CHECK(!crashed_save.ok());
        CHECK(crashed_save.code == ErrorCode::Io);

        // Na disku je platny novy soubor s file_epoch == 2, zatimco HW port ma stale hw_epoch == 1!
        CHECK(epoch_port.currentEpoch() == 1);
        snap_crashed_epoch2 = slurpFile(tmp);
    }

    // 3. M-11 fail-closed: pokud behem normalniho stavu (epoch 1 == 1) selze writeEpoch pred KDF,
    //    odemceni selze fail-closed s Io!
    {
        overwriteRawFile(tmp, snap_epoch1);
        TotpVault vault(tmp.string(), epoch_opts);
        epoch_port.failNextWriteEpoch(true);
        const Status fc = vault.unlockWithPin("246810", 10000ull);
        CHECK(!fc.ok());
        CHECK(fc.code == ErrorCode::Io);
        CHECK(!vault.isUnlocked());
        CHECK(epoch_port.currentEpoch() == 1);
    }

    // 4. H-10 zotaveni: vratime soubor z preruseneho commitu (file_epoch = 2, hw_epoch = 1).
    //    Chybny PIN NESMI posunout hw_epoch na 2 pred AEAD overenim payloadu!
    overwriteRawFile(tmp, snap_crashed_epoch2);
    {
        TotpVault vault(tmp.string(), epoch_opts);
        const Status wrong_st = vault.unlockWithPin("000000", 20000ull);
        CHECK(!wrong_st.ok());
        CHECK(wrong_st.code == ErrorCode::VerificationFailed);
        CHECK(epoch_port.currentEpoch() == 1);

        // Po uplynuti 1s backoffu spravny PIN overi AEAD payloadu, uzdravi hw_epoch na 2 a zachrani polozku!
        REQUIRE(vault.unlockWithPin("246810", 22000ull).ok());
        CHECK(vault.isUnlocked());
        CHECK(epoch_port.currentEpoch() == 2);

        auto list = vault.listEntries();
        REQUIRE(list.ok());
        REQUIRE(list.value().size() == 1);
        CHECK(list.value()[0].id == saved_id);
        CHECK(vault.generateCode(saved_id, 59ull).value() == "94287082");
        vault.lock();

        // 5. Jakykoli pokus o rollback na snap_epoch1 (file_epoch = 1 < hw_epoch = 2) MUSI selhat!
        const std::vector<uint8_t> healed_epoch2 = slurpFile(tmp);
        overwriteRawFile(tmp, snap_epoch1);
        const Status rb = vault.unlockWithPin("246810", 30000ull);
        CHECK(!rb.ok());
        CHECK(rb.code == ErrorCode::VerificationFailed);

        // 6. Stejne tak podvrzeny skok file_epoch > hw_epoch + 1 (napr. zapis souboru s epochou 4 pri hw_epoch = 2) selze!
        overwriteRawFile(tmp, healed_epoch2);
        REQUIRE(vault.unlockWithPin("246810", 35000ull).ok());
        REQUIRE(vault.save().ok());   // hw_epoch = 3
        REQUIRE(vault.save().ok());   // hw_epoch = 4
        const std::vector<uint8_t> snap_epoch4 = slurpFile(tmp);

        // Vytvorime novy EpochMockKeyPort se stejnym KEK na hw_epoch = 2 -> file_epoch = 4 > 2 + 1 MUSI selhat!
        EpochMockKeyPort lagging_port;
        REQUIRE(lagging_port.writeEpoch(2).ok());
        VaultOptions lag_opts{1000, &lagging_port, true};
        overwriteRawFile(tmp, snap_epoch4);
        TotpVault lag_vault(tmp.string(), lag_opts);
        const Status jump_st = lag_vault.unlockWithPin("246810", 40000ull);
        CHECK(!jump_st.ok());
        CHECK(jump_st.code == ErrorCode::VerificationFailed);
    }

    cleanupVaultFiles(tmp);
}

TEST_CASE("totp: TotpVault s HW-wrapped klicem pres VaultKeyPort a ochrana proti prepisu") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_hw.vault";
    cleanupVaultFiles(tmp);

    MockHardwareKeyPort hw_port;
    EpochMockKeyPort    bport;
    VaultOptions        opts{1000, &bport, true};

    auto entry = parseOtpAuthUri("otpauth://totp/HW:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30");
    REQUIRE(entry.ok());
    const TotpEntryId eid = entry.value().id;

    {
        TotpVault vault(tmp.string(), opts);
        REQUIRE(vault.createWithHardwareKey(hw_port).ok());
        CHECK(vault.createWithHardwareKey(hw_port).code == ErrorCode::Busy);
        REQUIRE(vault.addEntry(std::move(entry.value())).ok());

        // H-10 zotaveni i pro unlockWithHardwareKey (file_epoch = 2, hw_epoch = 1)!
        bport.failNextWriteEpoch(true);
        CHECK(vault.save().code == ErrorCode::Io);
        CHECK(bport.currentEpoch() == 1);
        vault.lock();
    }
    {
        TotpVault vault(tmp.string(), opts);
        REQUIRE(vault.unlockWithHardwareKey(hw_port).ok());
        CHECK(bport.currentEpoch() == 2);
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

TEST_CASE("totp: tvrde meze KDF / Argon2id parametru a ochrana proti 0xFFFFFFFF DoS") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_kdf_bounds.vault";
    cleanupVaultFiles(tmp);

    MockHardwareKeyPort hw;

    // 1. V produkcnim rezimu (allow_fast_kdf_for_tests == false) je cokoliv mimo povolene meze odmitnuto.
    {
        VaultOptions low_prod{599999, &hw, false};
        TotpVault v_low(tmp.string(), low_prod);
        CHECK(v_low.createWithPin("123456").code == ErrorCode::InvalidArgument);

        VaultOptions high_prod{2000001, &hw, false};
        TotpVault v_high(tmp.string(), high_prod);
        CHECK(v_high.createWithPin("123456").code == ErrorCode::InvalidArgument);

        VaultOptions low_mem_prod{600000, &hw, false, false, 8192, 3, 1};
        TotpVault v_low_mem(tmp.string(), low_mem_prod);
        CHECK(v_low_mem.createWithPin("123456").code == ErrorCode::InvalidArgument);
    }

    // 2. I s allow_fast_kdf_for_tests == true plati tvrde meze [1000, 2000000] a DoS strop 256 MiB.
    {
        VaultOptions too_fast{999, &hw, true};
        TotpVault v_fast(tmp.string(), too_fast);
        CHECK(v_fast.createWithPin("123456").code == ErrorCode::InvalidArgument);

        VaultOptions too_high{2000001, &hw, true};
        TotpVault v_high(tmp.string(), too_high);
        CHECK(v_high.createWithPin("123456").code == ErrorCode::InvalidArgument);

        VaultOptions huge_mem{1000, &hw, true, false, 524288, 3, 1};
        TotpVault v_huge(tmp.string(), huge_mem);
        CHECK(v_huge.createWithPin("123456").code == ErrorCode::InvalidArgument);
    }

    // 3. Testovaci trezor (64 KiB Argon2id) a podvrzena hlavicka s 0xFFFFFFFF na offsetu 9..12 selze za < 25 ms s Format!
    {
        VaultOptions fast_opts{1000, &hw, true};
        TotpVault vault(tmp.string(), fast_opts);
        REQUIRE(vault.createWithPin("123456").ok());
        vault.lock();

        VaultOptions prod_opts{600000, &hw, false};
        TotpVault prod_vault(tmp.string(), prod_opts);
        CHECK(prod_vault.unlockWithPin("123456", 10000ull).code == ErrorCode::Format);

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

TEST_CASE("totp: M-12 & L-25 - verifyCodeAt ochrana proti brute-force orakulu (optional_id + 5 pokusu / 30s) a deduplikace URI") {
    const auto tmp = std::filesystem::temp_directory_path() / "test_apchat_totp_verify.vault";
    cleanupVaultFiles(tmp);

    MockHardwareKeyPort hw;
    VaultOptions fast_opts{1000, &hw, true};
    TotpVault vault(tmp.string(), fast_opts);
    REQUIRE(vault.createWithPin("123456").ok());

    // Prazdny trezor: nullptr wildcard je odmitnut (0 != 1 polozka).
    CHECK(vault.verifyCodeAt(nullptr, "123456", 59ull).error().code == ErrorCode::InvalidArgument);

    const std::string uri1 =
        "otpauth://totp/Svc1:a@test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Svc1&digits=6&period=30";
    const std::string uri2 =
        "otpauth://totp/Svc2:b@test?secret=JBSWY3DPEHPK3PXP&issuer=Svc2&digits=6&period=30";

    // L-25: Dvojite naskenovani identickeho otpauth:// URI kamerou nevytvori duplikat a vrati stejne ID!
    auto info1_first = vault.importUri(uri1);
    REQUIRE(info1_first.ok());
    auto info1_dup = vault.importUri(uri1);
    REQUIRE(info1_dup.ok());
    CHECK(info1_dup.value().id == info1_first.value().id);
    REQUIRE(vault.listEntries().value().size() == 1);

    const TotpEntryId id1 = info1_first.value().id;
    const auto expected_e1_t59 = vault.generateCode(id1, 59ull);
    REQUIRE(expected_e1_t59.ok());

    // Pri prave 1 polozce v trezoru je nullptr povolen.
    auto single_wild = vault.verifyCodeAt(nullptr, expected_e1_t59.value(), 59ull);
    REQUIRE(single_wild.ok());
    CHECK(single_wild.value());

    // Pridame druhou odlisnou polozku -> trezor ma 2 polozky, takze nullptr wildcard MUSI byt odmitnut (M-12)!
    auto info2 = vault.importUri(uri2);
    REQUIRE(info2.ok());
    const TotpEntryId id2 = info2.value().id;
    const auto expected_e2_t59 = vault.generateCode(id2, 59ull);
    REQUIRE(expected_e2_t59.ok());

    CHECK(vault.verifyCodeAt(nullptr, expected_e2_t59.value(), 59ull).error().code == ErrorCode::InvalidArgument);

    // Overeni konkretnich polozek s explicitnim optional_id funguje v konstantnim case.
    REQUIRE(vault.verifyCodeAt(&id1, expected_e1_t59.value(), 59ull).value());
    REQUIRE(vault.verifyCodeAt(&id2, expected_e2_t59.value(), 59ull).value());

    // M-12: Max 5 neuspesnych pokusu v jednom 30s okne (t=59 -> step 1), 6. pokus vraci Busy lockout!
    const std::string wrong_code = (expected_e1_t59.value() == "000000") ? "999999" : "000000";
    for (uint32_t i = 0; i < kMaxVerifyFailuresPerWindow; ++i) {
        auto w = vault.verifyCodeAt(&id1, wrong_code, 59ull);
        REQUIRE(w.ok());
        CHECK(!w.value());
    }
    // 6. pokus ve stejnem 30s okne je zamitnut s Busy I PRO SPRAVNY KOD!
    auto locked_out = vault.verifyCodeAt(&id1, expected_e1_t59.value(), 59ull);
    CHECK(!locked_out.ok());
    CHECK(locked_out.error().code == ErrorCode::Busy);

    // Pretoceni casu zpet do predchoziho 30s okna (t=29 < 59) je zamitnuto s Busy!
    CHECK(vault.verifyCodeAt(&id1, expected_e1_t59.value(), 29ull).error().code == ErrorCode::Busy);

    // V nasledujicim 30s TOTP okne (t=60 -> step 2) overeni opet normalne funguje!
    const auto expected_e1_t60 = vault.generateCode(id1, 60ull);
    REQUIRE(expected_e1_t60.ok());
    auto next_win = vault.verifyCodeAt(&id1, expected_e1_t60.value(), 60ull);
    REQUIRE(next_win.ok());
    CHECK(next_win.value());

    // Neplatny format code6 -> InvalidArgument, neexistujici id -> NotFound, zamceny trezor -> VerificationFailed.
    CHECK(vault.verifyCodeAt(&id1, "12345", 60ull).error().code == ErrorCode::InvalidArgument);
    CHECK(vault.verifyCodeAt(&id1, "1234567", 60ull).error().code == ErrorCode::InvalidArgument);
    CHECK(vault.verifyCodeAt(&id1, "12345a", 60ull).error().code == ErrorCode::InvalidArgument);

    TotpEntryId missing{};
    missing.fill(0xFE);
    CHECK(vault.verifyCodeAt(&missing, "123456", 60ull).error().code == ErrorCode::NotFound);

    vault.lock();
    CHECK(vault.verifyCodeAt(&id1, "123456", 60ull).error().code == ErrorCode::VerificationFailed);

    cleanupVaultFiles(tmp);
}
