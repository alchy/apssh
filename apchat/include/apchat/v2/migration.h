// @component apchat_service_v2
// @purpose   Migrace Telefon A -> Telefon B (.apbackup Argon2id + 64 KiB streamovane AES-256-GCM chunky + P2P Wi-Fi Noise PSK ramcovani) s re-sifrovanim pod novym master_key a staging overenim.
// @depends   core, crypto, apchat_store_v2
// @thread    worker
#pragma once

#include <apchat/v2/service.h>
#include <apchat/v2/store.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/x25519.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

inline constexpr size_t   kMigrationChunkPlainBytes      = 65536;   // 64 KiB
inline constexpr size_t   kMigrationHeaderBytes          = 51;
inline constexpr size_t   kMigrationPskBytes             = 32;
inline constexpr uint32_t kDefaultBackupKdfMemKib        = 65536;   // 64 MiB Argon2id
inline constexpr uint32_t kDefaultBackupKdfIterations    = 3;       // t = 3 Argon2id
inline constexpr uint32_t kDefaultBackupKdfParallelism   = 1;       // p = 1 Argon2id
inline constexpr uint32_t kMinArgon2idMemKib             = 16384;   // 16 MiB
inline constexpr uint32_t kMaxArgon2idMemKib             = 262144;  // 256 MiB
inline constexpr uint32_t kMinArgon2idIterations         = 1;
inline constexpr uint32_t kMaxArgon2idIterations         = 16;
inline constexpr uint32_t kMinArgon2idParallelism        = 1;
inline constexpr uint32_t kMaxArgon2idParallelism        = 4;
inline constexpr uint32_t kMinLegacyPbkdf2Iterations     = 200000;
inline constexpr uint32_t kMaxLegacyPbkdf2Iterations     = 2000000;
inline constexpr uint64_t kMaxBackupDbSizeBytes          = 256ull * 1024ull * 1024ull;  // 256 MiB
inline constexpr size_t   kMinBackupPassphraseBytes      = 12;

// Prenasena data uctu, relay pinu a nastaveni (nikdy HW DeviceKeys ani TOTP!).
struct MigrationAccountData {
    crypto::SecretBytes                    user_private_key;     // 32 B P-256 skalar nebo prazdne
    UserFp                                 user_fp{};
    std::string                            primary_relay;
    std::optional<crypto::X25519PublicKey> primary_service_key;
    std::optional<RelayEndpointConfig>     secondary_relay;
    std::vector<uint8_t>                   signed_device_list;
    AppSettingsRecord                      app_settings;

    ~MigrationAccountData() {
        secureWipe();
    }

    MigrationAccountData() = default;
    MigrationAccountData(MigrationAccountData&&) noexcept = default;
    MigrationAccountData& operator=(MigrationAccountData&&) noexcept = default;
    MigrationAccountData(const MigrationAccountData& other)
        : user_private_key(other.user_private_key.clone()),
          user_fp(other.user_fp),
          primary_relay(other.primary_relay),
          primary_service_key(other.primary_service_key),
          secondary_relay(other.secondary_relay),
          signed_device_list(other.signed_device_list),
          app_settings(other.app_settings) {}
    MigrationAccountData& operator=(const MigrationAccountData& other) {
        if (this != &other) {
            secureWipe();
            user_private_key    = other.user_private_key.clone();
            user_fp             = other.user_fp;
            primary_relay       = other.primary_relay;
            primary_service_key = other.primary_service_key;
            secondary_relay     = other.secondary_relay;
            signed_device_list  = other.signed_device_list;
            app_settings        = other.app_settings;
        }
        return *this;
    }

    void secureWipe() noexcept {
        if (!user_private_key.empty()) {
            crypto::secureZero(user_private_key.data(), user_private_key.size());
            user_private_key = crypto::SecretBytes{};
        }
    }
};

struct BackupExportOptions {
    bool     include_blobs     = true;
    uint32_t kdf_iterations    = kDefaultBackupKdfIterations;
    uint32_t kdf_mem_kib       = kDefaultBackupKdfMemKib;
    uint32_t kdf_parallelism   = kDefaultBackupKdfParallelism;
    bool     use_legacy_pbkdf2 = false;
};

struct BackupImportResult {
    MigrationAccountData account;
    size_t               blobs_imported    = 0;
    uint64_t             db_bytes_restored = 0;
};

// Exportuje atomicky snapshot apchat_v2.db + ucet/relay piny/nastaveni + volitelne bloby
// do sifrovaneho souboru `.apbackup` (Argon2id 64 MiB/t=3/p=1 + streamovane 64 KiB AES-256-GCM chunky).
Status exportApBackup(ChatStoreV2& store, BlobStoreV2* blob_store, const MigrationAccountData& account,
                      std::string_view passphrase, const std::string& out_file_path,
                      BackupExportOptions options = {});

// Striktne overi meze KDF pred vypoctem, rozbali a zkontroluje vse vcetne verifyEof()
// do sifrovaneho staging adresare PRED prepsanim zive DB a re-sifruje pod novym master_key.
Result<BackupImportResult> importApBackup(const std::string& in_file_path, std::string_view passphrase,
                                          ChatStoreV2& dest_store, BlobStoreV2* dest_blob_store);

// ---- P2P Wi-Fi Noise PSK kanal (jednorazovy 256b PSK z QR + X25519 efemerni klice) ----

Result<crypto::SecretBytes> generateMigrationPsk();

struct DecryptedMigrationChunk {
    crypto::SecretBytes plaintext;
    bool                is_final = false;
};

class MigrationPskChannel {
public:
    static Result<MigrationPskChannel> create(ByteView psk, ByteView local_ephemeral_priv,
                                              const crypto::X25519PublicKey& local_ephemeral_pub,
                                              const crypto::X25519PublicKey& remote_ephemeral_pub,
                                              bool is_initiator);
    ~MigrationPskChannel();

    MigrationPskChannel(MigrationPskChannel&& other) noexcept;
    MigrationPskChannel& operator=(MigrationPskChannel&& other) noexcept;
    MigrationPskChannel(const MigrationPskChannel&) = delete;
    MigrationPskChannel& operator=(const MigrationPskChannel&) = delete;

    // Zasifruje 0..64 KiB chunk (AES-256-GCM + AAD s transcript_hash/seq/is_final + SHA-256).
    Result<std::vector<uint8_t>>    sealChunk(ByteView plaintext, bool is_final);
    // Overi SHA-256, poradi sekvence a AES-256-GCM tag a vrati desifrovany plaintext.
    Result<DecryptedMigrationChunk> openChunk(ByteView wire_chunk);

    const crypto::Sha256Digest& transcriptHash() const noexcept { return transcript_hash_; }

private:
    MigrationPskChannel() = default;
    void wipeKeys() noexcept;

    crypto::SecretBytes     tx_key_;
    crypto::SecretBytes     rx_key_;
    std::array<uint8_t, 12> tx_base_nonce_{};
    std::array<uint8_t, 12> rx_base_nonce_{};
    crypto::Sha256Digest    transcript_hash_{};
    uint64_t                tx_seq_      = 0;
    uint64_t                rx_seq_      = 0;
    bool                    tx_finished_ = false;
    bool                    rx_finished_ = false;
};

}  // namespace apchat::v2
