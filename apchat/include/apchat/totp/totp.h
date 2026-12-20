// @component apchat_totp
// @purpose   Izolovana enklava TOTP (RFC 6238): HMAC-SHA1/256/512, Base32, parser otpauth:// a sifrovany trezor TotpVault.
// @depends   core, crypto
// @thread    any
//
// Fyzicky oddelena knihovna: smi zaviset jen na core, crypto (a io v implementaci trezoru).
// NIKDY nelinkovat do apchat_core, apchat_service ani sitovych vrstev!
#pragma once

#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::totp {

using namespace ::ithaca;

using ByteView    = std::span<const uint8_t>;
using TotpEntryId = std::array<uint8_t, 16>;

inline constexpr size_t   kMinPinDigits                   = 6;
inline constexpr size_t   kMaxPinDigits                   = 32;
inline constexpr uint32_t kDefaultPinKdfIterations        = 600000;
inline constexpr uint32_t kMinPinKdfIterations            = 600000;
inline constexpr uint32_t kMaxPinKdfIterations            = 2000000;
inline constexpr uint32_t kMinFastTestKdfIterations       = 1000;
inline constexpr uint32_t kDefaultVaultArgon2MemKib       = 32768;    // 32 MiB produkcni Argon2id
inline constexpr uint32_t kMinVaultArgon2MemKib           = 16384;    // 16 MiB produkcni minimum
inline constexpr uint32_t kMaxVaultArgon2MemKib           = 262144;   // 256 MiB DoS strop
inline constexpr uint32_t kDefaultVaultArgon2Iterations   = 3;
inline constexpr uint32_t kMinVaultArgon2Iterations       = 2;
inline constexpr uint32_t kMaxVaultArgon2Iterations       = 16;
inline constexpr uint8_t  kDefaultVaultArgon2Parallelism  = 1;
inline constexpr uint8_t  kMaxVaultArgon2Parallelism      = 4;
inline constexpr size_t   kMaxVaultEntries                = 1024;
inline constexpr size_t   kMaxEntryFieldBytes             = 65535;
inline constexpr uint64_t kMaxBackoffMs                   = 900ull * 1000;   // 15 minut
inline constexpr uint32_t kMaxVerifyFailuresPerWindow     = 5;               // max 5 chyb / 30s okno (M-12)

enum class TotpAlgorithm : uint8_t { Sha1, Sha256, Sha512 };

const char* totpAlgorithmName(TotpAlgorithm alg) noexcept;

struct TotpEntry {
    TotpEntryId         id{};
    std::string         issuer;
    std::string         account;
    TotpAlgorithm       algorithm = TotpAlgorithm::Sha1;
    uint8_t             digits = 6;       // 6..8
    uint32_t            period = 30;      // 30 nebo 60 s
    crypto::SecretBytes secret;           // surovy klic (nikdy v std::string)
};

// Verejny nahled polozky bez tajneho seedu (pro seznam v UI).
struct TotpEntryInfo {
    TotpEntryId   id{};
    std::string   issuer;
    std::string   account;
    TotpAlgorithm algorithm = TotpAlgorithm::Sha1;
    uint8_t       digits = 6;
    uint32_t      period = 30;
};

struct TotpImportStats {
    size_t added              = 0;
    size_t skipped_duplicates = 0;
};

// RFC 4648 Base32 dekoder primo do SecretBytes. Ignoruje mezery/pomlcky a volitelne '='.
Result<crypto::SecretBytes> decodeBase32Secret(std::string_view encoded);
// RFC 4648 Base32 koder (velka pismena bez paddingu '='). Volajici musi vystup vynulovat pres secureZero.
std::string encodeBase32Secret(ByteView secret);

// RFC 6238 TOTP generator (HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512, 6..8 cislic, perioda 30/60 s).
Result<std::string> generateTotp(const TotpEntry& entry, uint64_t unix_time_sec);
Result<std::string> generateTotpRaw(ByteView secret, TotpAlgorithm algorithm, uint8_t digits,
                                    uint32_t period, uint64_t unix_time_sec);

// Prisny parser `otpauth://totp/...` URI. Odmita hotp, prazdny account/issuer a ridici znaky.
Result<TotpEntry> parseOtpAuthUri(std::string_view uri);
// Formatuje polozku do standardniho `otpauth://totp/...` URI (s URL-enkodovanim).
// Vystup obsahuje tajny secret - volajici musi retezec po pouziti vynulovat pres secureZero.
Result<std::string> formatOtpAuthUri(const TotpEntry& entry);

// Injektovany port pro HW-wrapped klic trezoru a volitelnou monotonni epochu (Secure Enclave / StrongBox / TPM).
class VaultKeyPort {
public:
    virtual ~VaultKeyPort() = default;
    // Zabali 32 B master/hardware klic trezoru v HW cipu / ulozisti OS.
    virtual Result<std::vector<uint8_t>> wrapKey(ByteView raw_master_key) = 0;
    // Rozbali master/hardware klic zpet do SecretBytes.
    virtual Result<crypto::SecretBytes>  unwrapKey(ByteView wrapped_key) = 0;
    // Volitelne cteni monotonni epochy pro ochranu proti rollbacku souboru trezoru z disku.
    // Vychozi chovani vraci ErrorCode::Unsupported (= port epochu neposkytuje).
    virtual Result<uint64_t> readEpoch() {
        return makeError(ErrorCode::Unsupported, "VaultKeyPort: epoch not supported");
    }
    // Volitelny zapis monotonni epochy.
    virtual Status writeEpoch(uint64_t /*epoch*/) {
        return makeError(ErrorCode::Unsupported, "VaultKeyPort: epoch not supported");
    }
    // Trvala kryptograficka skartace HW/OS tajemstvi pri resetVault (L-23).
    virtual Status destroyKey() {
        return okStatus();
    }
};

// Vestaveny produkcni VaultKeyPort nad ithaca::crypto::PlatformSecretStore
// (macOS Keychain, Windows DPAPI, Linux kernel user keyring @u - NULA plaintext .keyport souboru na disku!).
class PlatformVaultKeyPort final : public VaultKeyPort {
public:
    explicit PlatformVaultKeyPort(std::string_view vault_path);
    ~PlatformVaultKeyPort() override = default;

    Result<std::vector<uint8_t>> wrapKey(ByteView raw_master_key) override;
    Result<crypto::SecretBytes>  unwrapKey(ByteView wrapped_key) override;
    Result<uint64_t>             readEpoch() override;
    Status                       writeEpoch(uint64_t epoch) override;
    Status                       destroyKey() override;

private:
    std::string          account_;
    std::string          metadata_dir_;
    std::vector<uint8_t> aad_;
};

// Nastaveni trezoru (vychozi hodnoty jsou produkcni Argon2id + PlatformVaultKeyPort parametry).
struct VaultOptions {
    uint32_t      pin_kdf_iterations       = kDefaultPinKdfIterations;
    VaultKeyPort* backoff_key_port         = nullptr;   // volitelny HW port pro K_hw + backoff + epochu
    bool          allow_fast_kdf_for_tests = false;     // jen pro C++ unit testy
    bool          allow_pin_only_for_tests = false;     // jen pro C++ unit testy (bez PlatformVaultKeyPort)
    uint32_t      argon2_mem_kib           = kDefaultVaultArgon2MemKib;
    uint32_t      argon2_iterations        = kDefaultVaultArgon2Iterations;
    uint8_t       argon2_parallelism       = kDefaultVaultArgon2Parallelism;
};

// Oddeleny sifrovany trezor `apchat.totp.vault` (Argon2id + HW K_hw + HKDF-SHA256 + AES-256-GCM + atomicky writePrivateFile).
// Nikdy nesdili stav ani klice s `apchat.store`.
class TotpVault {
public:
    explicit TotpVault(std::string vault_path, VaultOptions options = {});
    ~TotpVault();

    TotpVault(const TotpVault&) = delete;
    TotpVault& operator=(const TotpVault&) = delete;

    // Vytvori novy prazdny trezor chraneny kombinaci Argon2id(PIN) + K_hw z VaultKeyPort a ulozi ho na disk.
    // Selze, pokud soubor trezoru jiz existuje (vyzaduje explicitni resetVault).
    Status createWithPin(std::string_view pin);
    // Vytvori novy prazdny trezor chraneny HW-wrapped klicem pres VaultKeyPort a ulozi ho na disk.
    // Selze, pokud soubor trezoru jiz existuje (vyzaduje explicitni resetVault).
    Status createWithHardwareKey(VaultKeyPort& key_port);
    // Povoleni biometrickeho / HW slotu na jiz odemcenem PIN trezoru (zabali master_key_ primo pres key_port).
    Status enableHardwareUnlock(VaultKeyPort& key_port);
    bool   hasHardwareUnlock() const noexcept;

    // Zamkne trezor v RAM, vynuluje tajemstvi, znici OS/HW klic v VaultKeyPort (L-23) a skartuje soubor trezoru.
    Status resetVault();

    // Odemkne trezor ze souboru pomoci PINu (vynucuje monotonni exponencialni backoff a persist-before-KDF).
    Status unlockWithPin(std::string_view pin, uint64_t now_ms);
    // Odemkne trezor ze souboru pomoci PINu s casem ctenym primo z monotonniho hodinoveho zdroje enklavy.
    Status unlockWithPinNow(std::string_view pin);
    // Odemkne trezor ze souboru pomoci HW-wrapped klice (cisty HW rezim i dualni PIN+HW rezim).
    Status unlockWithHardwareKey(VaultKeyPort& key_port);

    // Okamzite vynuluje vsechny seedy i master klic v pameti a zamkne trezor.
    void lock() noexcept;
    bool isUnlocked() const noexcept { return unlocked_; }

    // Sprava polozek (jen v odemcenem stavu; addEntry / importUri deduplikuji identicke otpauth:// polozky).
    Status                                addEntry(TotpEntry entry);
    Result<TotpEntryInfo>                 addOrDeduplicateEntry(TotpEntry entry);
    Result<TotpEntryInfo>                 importUri(std::string_view otpauth_uri);
    Result<TotpImportStats>               importEntries(const std::vector<TotpEntry>& imported);
    Status                                removeEntry(const TotpEntryId& id);
    Result<std::vector<TotpEntryInfo>>    listEntries() const;
    Result<std::vector<TotpEntry>>        exportEntries() const;
    Result<std::string>                   exportEntryUri(const TotpEntryId& id) const;
    Result<std::string>                   generateCode(const TotpEntryId& id, uint64_t unix_time_sec) const;

    // Overi 6 ASCII cislic v konstantnim case proti oknu `unix_time_sec` (resp. system_clock) bez exportu seedu.
    // Vyzaduje `optional_id != nullptr`, pokud trezor neobsahuje prave 1 polozku, a omezuje pocet
    // neuspesnych overeni na max 5 za jedno 30s TOTP okno (M-12).
    Result<bool>                          verifyCodeAt(const TotpEntryId* optional_id, std::string_view code6,
                                                       uint64_t unix_time_sec) const;
    Result<bool>                          verifyCurrentCode(const TotpEntryId* optional_id,
                                                            std::string_view code6) const;

    // Atomicky ulozi soucasny stav trezoru na disk.
    Status save();

    // Stav backoffu z posledniho nacteni / pokusu o PIN.
    uint32_t failedAttempts() const noexcept { return failed_attempts_; }
    uint64_t lockoutUntilMs() const noexcept { return lockout_until_ms_; }

    // Vypocet exponencialniho zpozdeni v ms podle poctu chybnych pokusu.
    static uint64_t computeBackoffMs(uint32_t failed_attempts) noexcept;

private:
    enum class UnlockMode : uint8_t { None = 0, Pin = 1, Hardware = 2, PinAndHardware = 3 };

    VaultKeyPort*  activeBackoffPort() const noexcept;
    Result<uint64_t> resolveMonotonicNowMs(uint64_t caller_now_ms, uint64_t persisted_max_seen_ms,
                                           uint64_t lockout_until_ms);
    Status         serializeAndSaveLocked();

    std::string                           vault_path_;
    VaultOptions                          options_;
    std::unique_ptr<VaultKeyPort>         default_key_port_;
    bool                                  unlocked_            = false;
    UnlockMode                            mode_                = UnlockMode::None;
    uint32_t                              argon2_mem_kib_      = kDefaultVaultArgon2MemKib;
    uint32_t                              argon2_iterations_   = kDefaultVaultArgon2Iterations;
    uint8_t                               argon2_parallelism_  = kDefaultVaultArgon2Parallelism;
    uint8_t                               vault_flags_         = 0;
    std::array<uint8_t, 16>               salt_{};
    std::vector<uint8_t>                  pin_wrapped_mk_;
    std::vector<uint8_t>                  wrapped_key_;
    std::vector<uint8_t>                  backoff_wrapped_key_;
    uint32_t                              failed_attempts_     = 0;
    uint64_t                              lockout_until_ms_    = 0;
    uint64_t                              max_seen_now_ms_     = 0;
    std::chrono::steady_clock::time_point boot_steady_{};
    uint64_t                              boot_sys_ms_         = 0;
    bool                                  has_disk_anchor_     = false;
    uint64_t                              disk_anchor_ms_      = 0;
    std::chrono::steady_clock::time_point disk_anchor_steady_{};
    uint64_t                              last_attempt_ms_     = 0;
    mutable bool                          has_verify_window_   = false;
    mutable uint64_t                      verify_window_id_    = 0;
    mutable uint32_t                      verify_failed_in_window_ = 0;
    mutable std::chrono::steady_clock::time_point verify_lockout_steady_{};
    crypto::SecretBytes                   master_key_;
    std::vector<TotpEntry>                entries_;
};

}  // namespace apchat::totp
