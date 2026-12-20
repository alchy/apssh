// @component apchat_totp
// @purpose   Izolovany export/import TOTP enklavy: RFC 9106 Argon2id, sifrovany .aptotp (4 KiB padding) a offline multi-QR (Base45).
// @depends   core, crypto
// @thread    any
//
// Soucast fyzicky oddelene enklavy `apchat_totp` - nikdy nelinkovat do `apchat_core` ani sitovych vrstev.
#pragma once

#include <apchat/totp/totp.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::totp {

inline constexpr size_t   kAptotpHeaderSize         = 50;
inline constexpr size_t   kAptotpPaddingBlock       = 4096;
inline constexpr size_t   kMinExportPassphraseLen   = 12;      // min. pocet slozenych Unicode codepointu
inline constexpr size_t   kMaxExportPassphraseBytes = 1024;
inline constexpr uint32_t kMinExportArgon2MemKib    = 16384;   // 16 MiB produkcni minimum
inline constexpr uint32_t kDefaultArgon2MemKib      = 65536;   // 64 MiB
inline constexpr uint32_t kDefaultArgon2Iterations  = 3;
inline constexpr uint8_t  kDefaultArgon2Parallelism = 1;

inline constexpr size_t   kMultiQrHeaderSize        = 18;
inline constexpr size_t   kMultiQrPinDigits         = 6;
inline constexpr size_t   kMaxMultiQrAccounts       = 50;
inline constexpr size_t   kMaxMultiQrFrames         = 256;
inline constexpr size_t   kMaxMultiQrPayloadBytes   = 65536;
inline constexpr size_t   kMaxMultiQrFrameChars     = 8192;
inline constexpr size_t   kDefaultMultiQrChunkBytes = 200;

using TransferId = std::array<uint8_t, 8>;

// Parametry RFC 9106 Argon2id (vychozi jsou produkcni hodnoty z docs/migration.md).
struct Argon2idParams {
    uint32_t mem_kib     = kDefaultArgon2MemKib;
    uint32_t iterations  = kDefaultArgon2Iterations;
    uint8_t  parallelism = kDefaultArgon2Parallelism;
};

// RFC 9106 Argon2id KDF (cista C++20 implementace nad Blake2b bez externich zavislosti).
Result<crypto::SecretBytes> argon2idDerive(ByteView password, ByteView salt, const Argon2idParams& params,
                                           size_t out_len, ByteView secret = {}, ByteView associated_data = {});

// Generuje silnou nahodnou prenosovou frazi (24 znaku Crockford Base32 po 4 znacich, 120 bitu entropie).
Result<std::string> generateExportPassphrase();

// Normalizuje UTF-8 heslo/frazi do kanonicke formy NFC (napr. macOS NFD diakritika / kana -> NFC)
// do SecretBytes (automaticke secureZero pri zaniku). Odmita > 1024 B a neplatne UTF-8 sekvence.
Result<crypto::SecretBytes> normalizePassphraseNfc(std::string_view utf8_passphrase);

struct AptotpExportOptions {
    Argon2idParams kdf{};
    bool           pad_to_4k                 = true;
    bool           allow_small_mem_for_tests = false;   // jen pro C++ unit testy (< 16384 KiB)
};

struct AptotpImportOptions {
    uint32_t max_mem_kib     = 262144;   // DoS limit (256 MiB)
    uint32_t max_iterations  = 16;
    uint8_t  max_parallelism = 4;
};

// Exportuje polozky TOTP do sifrovaneho binarniho formatu `.aptotp` (50 B AAD hlavicka, Argon2id, AES-256-GCM, 4 KiB padding).
Result<std::vector<uint8_t>> exportAptotp(const std::vector<TotpEntry>& entries, std::string_view passphrase,
                                          const AptotpExportOptions& options = {});

// Overi a desifruje `.aptotp` soubor (deduplikuje polozky podle `id`).
Result<std::vector<TotpEntry>> importAptotp(ByteView aptotp_bytes, std::string_view passphrase,
                                            const AptotpImportOptions& options = {});

struct TotpImportStats {
    size_t added              = 0;
    size_t skipped_duplicates = 0;
};

// Slouci importovane polozky do odemceneho TotpVault s deduplikaci podle `TotpEntry::id`.
Result<TotpImportStats> mergeTotpEntries(TotpVault& vault, const std::vector<TotpEntry>& imported);

// RFC 9285 Base45 koder a dekoder pro QR alfanumericky rezim.
std::string                  encodeBase45(ByteView data);
Result<std::vector<uint8_t>> decodeBase45(std::string_view encoded);

// Vysledek offline multi-QR exportu (klice a Base45 QR ramce).
struct MultiQrExport {
    TransferId               transfer_id{};
    crypto::SecretBytes      qr_key;      // 32 B nahodny klic K_qr
    std::vector<std::string> qr_frames;   // Base45 zakodovane ramce s 18 B hlavickou AQ1
};

// Zasifruje 1..50 TOTP uctu jednim AES-256-GCM pod HKDF-SHA256(K_qr, salt=transfer_id, info="totp-qr-v1"||pin6)
// a rozdeli do Base45 multi-QR ramcu.
Result<MultiQrExport> exportMultiQr(const std::vector<TotpEntry>& entries, std::string_view pin6,
                                    size_t max_chunk_bytes = kDefaultMultiQrChunkBytes);

// Skladac multi-QR ramcu v libovolnem poradi (overuje hlavicku AQ1, transfer_id, CRC-16 a AEAD + PIN).
class MultiQrAssembler {
public:
    Status addFrame(std::string_view base45_frame);

    bool   isComplete() const noexcept;
    size_t receivedCount() const noexcept { return chunks_.size(); }
    size_t totalCount() const noexcept { return frame_count_; }

    // Po prijeti vsech ramcu overi a desifruje ucty pomoci K_qr a 6mistneho PINu.
    Result<std::vector<TotpEntry>> finalize(ByteView qr_key, std::string_view pin6) const;

private:
    bool                               has_header_  = false;
    TransferId                         transfer_id_{};
    uint16_t                           frame_count_ = 0;
    uint8_t                            flags_       = 0;
    std::map<uint16_t, std::vector<uint8_t>> chunks_;
};

}  // namespace apchat::totp
