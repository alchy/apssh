// @component apchat_service_v2
// @purpose   Implementace migrace Telefon A -> Telefon B (.apbackup 64 KiB AEAD chunky + P2P Wi-Fi Noise PSK kanal).
// @depends   core, crypto, ap_codec, apchat_store_v2, mbedtls
// @thread    worker
#include <apchat/v2/migration.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>

#include <mbedtls/sha256.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace apchat::v2 {
namespace {

namespace fs = std::filesystem;

constexpr std::array<uint8_t, 8> kBackupMagic = {'A', 'P', 'B', 'K', 'U', 'P', 0x00, 0x01};
constexpr uint8_t kKdfIdPbkdf2Hkdf            = 0x02;
constexpr uint8_t kAeadIdAes256Gcm            = 0x01;
constexpr uint8_t kFlagIncludeBlobs           = 0x01;
constexpr size_t  kChunkWireOverhead          = 8 + 1 + 4 + crypto::kAeadTagSize + crypto::kSha256Size;  // 61 B

struct FileGuard {
    std::FILE* fp = nullptr;
    ~FileGuard() {
        if (fp != nullptr) std::fclose(fp);
    }
    explicit FileGuard(std::FILE* f) noexcept : fp(f) {}
    FileGuard(const FileGuard&) = delete;
    FileGuard& operator=(const FileGuard&) = delete;
};

struct Sha256CtxGuard {
    mbedtls_sha256_context ctx{};
    Sha256CtxGuard() { mbedtls_sha256_init(&ctx); }
    ~Sha256CtxGuard() { mbedtls_sha256_free(&ctx); }
    Sha256CtxGuard(const Sha256CtxGuard&) = delete;
    Sha256CtxGuard& operator=(const Sha256CtxGuard&) = delete;
};

void appendBe32(std::vector<uint8_t>& dst, uint32_t v) {
    dst.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    dst.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void appendBe64(std::vector<uint8_t>& dst, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        dst.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
    }
}

uint32_t readBe32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t readBe64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

std::array<uint8_t, 12> deriveChunkNonce(const std::array<uint8_t, 12>& base_nonce, uint64_t seq) noexcept {
    std::array<uint8_t, 12> out = base_nonce;
    for (int i = 0; i < 8; ++i) {
        out[4 + i] ^= static_cast<uint8_t>((seq >> ((7 - i) * 8)) & 0xFFu);
    }
    return out;
}

std::array<uint8_t, 41> makeChunkAad(const crypto::Sha256Digest& context_hash, uint64_t seq, bool is_final) noexcept {
    std::array<uint8_t, 41> aad{};
    std::memcpy(aad.data(), context_hash.data(), 32);
    for (int i = 0; i < 8; ++i) {
        aad[32 + i] = static_cast<uint8_t>((seq >> ((7 - i) * 8)) & 0xFFu);
    }
    aad[40] = is_final ? 1u : 0u;
    return aad;
}

// Odvozeni 32 B klice pro .apbackup (RFC 2898 PBKDF2-HMAC-SHA256 + HKDF-SHA256).
Result<crypto::SecretBytes> deriveBackupKey(std::string_view passphrase, ByteView salt, uint32_t iterations,
                                            ByteView header_bytes) {
    if (passphrase.size() < kMinBackupPassphraseBytes) {
        return makeError(ErrorCode::InvalidArgument, "migration: passphrase must be at least 12 characters");
    }
    if (salt.size() != 16 || iterations == 0) {
        return makeError(ErrorCode::InvalidArgument, "migration: invalid KDF parameters");
    }

    const ByteView pw(reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size());
    // PBKDF2-HMAC-SHA256, blok 1 (32 B): U_1 = HMAC(pw, salt || INT_32_BE(1)), U_i = HMAC(pw, U_{i-1}).
    std::array<uint8_t, 20> salt_blk{};
    std::memcpy(salt_blk.data(), salt.data(), 16);
    salt_blk[19] = 1u;

    auto u_res = crypto::hmacSha256(pw, salt_blk);
    if (!u_res.ok()) return u_res.error();
    crypto::Sha256Digest u = u_res.value();
    crypto::Sha256Digest t = u;
    for (uint32_t i = 1; i < iterations; ++i) {
        auto next_u = crypto::hmacSha256(pw, u);
        if (!next_u.ok()) {
            crypto::secureZero(u.data(), u.size());
            crypto::secureZero(t.data(), t.size());
            return next_u.error();
        }
        u = next_u.value();
        for (size_t b = 0; b < t.size(); ++b) {
            t[b] ^= u[b];
        }
    }
    crypto::secureZero(u.data(), u.size());

    constexpr std::string_view kInfoPrefix = "apchat-apbackup-key/1";
    std::vector<uint8_t> info;
    info.reserve(kInfoPrefix.size() + header_bytes.size());
    info.insert(info.end(), kInfoPrefix.begin(), kInfoPrefix.end());
    info.insert(info.end(), header_bytes.begin(), header_bytes.end());

    auto final_key = crypto::hkdfSha256(salt, t, info, crypto::kAeadKeySize);
    crypto::secureZero(t.data(), t.size());
    return final_key;
}

std::vector<uint8_t> encodeAccountDataCbor(const MigrationAccountData& account) {
    codec::CborValue m = codec::CborValue::map();
    m.set("v", codec::CborValue::unsignedInteger(1));
    m.set("user_fp", codec::CborValue::bytes(account.user_fp));
    m.set("user_private_key", codec::CborValue::bytes(account.user_private_key.view()));
    m.set("primary_relay", codec::CborValue::text(account.primary_relay));
    if (account.primary_service_key.has_value()) {
        m.set("primary_service_key", codec::CborValue::bytes(*account.primary_service_key));
    } else {
        m.set("primary_service_key", codec::CborValue::bytes(ByteView{}));
    }
    if (account.secondary_relay.has_value()) {
        codec::CborValue sec = codec::CborValue::map();
        sec.set("host", codec::CborValue::text(account.secondary_relay->host));
        if (account.secondary_relay->service_key.has_value()) {
            sec.set("service_key", codec::CborValue::bytes(*account.secondary_relay->service_key));
        } else {
            sec.set("service_key", codec::CborValue::bytes(ByteView{}));
        }
        m.set("secondary_relay", std::move(sec));
    }
    m.set("signed_device_list", codec::CborValue::bytes(account.signed_device_list));

    codec::CborValue st = codec::CborValue::map();
    st.set("is_invisible", codec::CborValue::boolean(account.app_settings.is_invisible));
    st.set("is_sleep", codec::CborValue::boolean(account.app_settings.is_sleep));
    st.set("theme_mode", codec::CborValue::text(account.app_settings.theme_mode));
    st.set("palette", codec::CborValue::text(account.app_settings.palette));
    st.set("wallpaper", codec::CborValue::text(account.app_settings.wallpaper));
    st.set("surface_alpha_milli",
           codec::CborValue::unsignedInteger(static_cast<uint64_t>(
               std::clamp(account.app_settings.surface_alpha, 0.0, 1.0) * 1000.0 + 0.5)));
    st.set("lock_screen_privacy", codec::CborValue::text(account.app_settings.lock_screen_privacy));
    st.set("notification_sounds_json", codec::CborValue::text(account.app_settings.notification_sounds_json));
    st.set("exif_strip", codec::CborValue::boolean(account.app_settings.exif_strip));
    m.set("app_settings", std::move(st));

    return codec::encodeCbor(m);
}

Result<MigrationAccountData> decodeAccountDataCbor(ByteView bytes) {
    auto val = codec::decodeCbor(bytes);
    if (!val.ok()) return val.error();
    const codec::CborValue& m = val.value();
    if (!m.isMap()) return makeError(ErrorCode::Format, "migration: account CBOR must be map");

    const auto* v_v   = m.find("v");
    const auto* fp_v  = m.find("user_fp");
    const auto* pk_v  = m.find("user_private_key");
    const auto* pr_v  = m.find("primary_relay");
    const auto* psk_v = m.find("primary_service_key");
    const auto* sr_v  = m.find("secondary_relay");
    const auto* sdl_v = m.find("signed_device_list");
    const auto* st_v  = m.find("app_settings");
    if (!v_v || !v_v->isUnsigned() || v_v->asUnsigned() != 1 ||
        !fp_v || !fp_v->isBytesOfSize(32) ||
        !pk_v || !pk_v->isBytes() ||
        !pr_v || !pr_v->isText() ||
        !psk_v || !psk_v->isBytes() ||
        !sdl_v || !sdl_v->isBytes() ||
        !st_v || !st_v->isMap()) {
        return makeError(ErrorCode::Format, "migration: invalid account CBOR fields");
    }

    MigrationAccountData out;
    std::memcpy(out.user_fp.data(), fp_v->asBytes().data(), 32);
    if (!pk_v->asBytes().empty()) {
        if (pk_v->asBytes().size() != 32) {
            return makeError(ErrorCode::Format, "migration: user_private_key must be 32 B");
        }
        out.user_private_key = crypto::SecretBytes(pk_v->asBytes());
    }
    out.primary_relay = std::string(pr_v->asText());
    if (!psk_v->asBytes().empty()) {
        if (psk_v->asBytes().size() != 32) {
            return makeError(ErrorCode::Format, "migration: primary_service_key must be 32 B");
        }
        crypto::X25519PublicKey pk{};
        std::memcpy(pk.data(), psk_v->asBytes().data(), 32);
        out.primary_service_key = pk;
    }
    if (sr_v != nullptr && sr_v->isMap()) {
        const auto* host_v = sr_v->find("host");
        const auto* sk_v   = sr_v->find("service_key");
        if (!host_v || !host_v->isText() || !sk_v || !sk_v->isBytes()) {
            return makeError(ErrorCode::Format, "migration: invalid secondary_relay");
        }
        RelayEndpointConfig ep;
        ep.host = std::string(host_v->asText());
        if (!sk_v->asBytes().empty()) {
            if (sk_v->asBytes().size() != 32) {
                return makeError(ErrorCode::Format, "migration: secondary service_key must be 32 B");
            }
            crypto::X25519PublicKey sk{};
            std::memcpy(sk.data(), sk_v->asBytes().data(), 32);
            ep.service_key = sk;
        }
        out.secondary_relay = std::move(ep);
    }
    out.signed_device_list.assign(sdl_v->asBytes().begin(), sdl_v->asBytes().end());

    const auto* inv_v = st_v->find("is_invisible");
    const auto* slp_v = st_v->find("is_sleep");
    const auto* thm_v = st_v->find("theme_mode");
    const auto* pal_v = st_v->find("palette");
    const auto* wal_v = st_v->find("wallpaper");
    const auto* alp_v = st_v->find("surface_alpha_milli");
    const auto* lck_v = st_v->find("lock_screen_privacy");
    const auto* snd_v = st_v->find("notification_sounds_json");
    const auto* exf_v = st_v->find("exif_strip");
    if (!inv_v || !inv_v->isBoolean() || !slp_v || !slp_v->isBoolean() ||
        !thm_v || !thm_v->isText() || !pal_v || !pal_v->isText() ||
        !wal_v || !wal_v->isText() || !alp_v || !alp_v->isUnsigned() ||
        !lck_v || !lck_v->isText() || !snd_v || !snd_v->isText() ||
        !exf_v || !exf_v->isBoolean()) {
        return makeError(ErrorCode::Format, "migration: invalid app_settings in account CBOR");
    }
    out.app_settings.is_invisible             = inv_v->asBoolean();
    out.app_settings.is_sleep                 = slp_v->asBoolean();
    out.app_settings.theme_mode               = std::string(thm_v->asText());
    out.app_settings.palette                  = std::string(pal_v->asText());
    out.app_settings.wallpaper                = std::string(wal_v->asText());
    out.app_settings.surface_alpha            = static_cast<double>(alp_v->asUnsigned()) / 1000.0;
    out.app_settings.lock_screen_privacy      = std::string(lck_v->asText());
    out.app_settings.notification_sounds_json = std::string(snd_v->asText());
    out.app_settings.exif_strip               = exf_v->asBoolean();
    return out;
}

struct ManifestBlobEntry {
    BlobId               blob_id{};
    uint64_t             size_bytes = 0;
    crypto::Sha256Digest sha256{};
};

struct BackupManifest {
    uint64_t                       db_size      = 0;
    crypto::Sha256Digest           db_sha256{};
    uint64_t                       account_size = 0;
    crypto::Sha256Digest           account_sha256{};
    std::vector<ManifestBlobEntry> blobs;
};

std::vector<uint8_t> encodeManifestCbor(const BackupManifest& mf) {
    codec::CborValue m = codec::CborValue::map();
    m.set("v", codec::CborValue::unsignedInteger(1));
    m.set("db_size", codec::CborValue::unsignedInteger(mf.db_size));
    m.set("db_sha256", codec::CborValue::bytes(mf.db_sha256));
    m.set("account_size", codec::CborValue::unsignedInteger(mf.account_size));
    m.set("account_sha256", codec::CborValue::bytes(mf.account_sha256));

    codec::CborValue arr = codec::CborValue::array();
    for (const auto& b : mf.blobs) {
        codec::CborValue bm = codec::CborValue::map();
        bm.set("blob_id", codec::CborValue::bytes(b.blob_id));
        bm.set("size", codec::CborValue::unsignedInteger(b.size_bytes));
        bm.set("sha256", codec::CborValue::bytes(b.sha256));
        arr.append(std::move(bm));
    }
    m.set("blobs", std::move(arr));
    return codec::encodeCbor(m);
}

Result<BackupManifest> decodeManifestCbor(ByteView bytes) {
    auto val = codec::decodeCbor(bytes);
    if (!val.ok()) return val.error();
    const codec::CborValue& m = val.value();
    if (!m.isMap()) return makeError(ErrorCode::Format, "migration: manifest must be CBOR map");

    const auto* v_v    = m.find("v");
    const auto* dbs_v  = m.find("db_size");
    const auto* dbh_v  = m.find("db_sha256");
    const auto* acs_v  = m.find("account_size");
    const auto* ach_v  = m.find("account_sha256");
    const auto* blbs_v = m.find("blobs");
    if (!v_v || !v_v->isUnsigned() || v_v->asUnsigned() != 1 ||
        !dbs_v || !dbs_v->isUnsigned() ||
        !dbh_v || !dbh_v->isBytesOfSize(32) ||
        !acs_v || !acs_v->isUnsigned() ||
        !ach_v || !ach_v->isBytesOfSize(32) ||
        !blbs_v || !blbs_v->isArray()) {
        return makeError(ErrorCode::Format, "migration: invalid manifest fields");
    }

    BackupManifest mf;
    mf.db_size      = dbs_v->asUnsigned();
    mf.account_size = acs_v->asUnsigned();
    std::memcpy(mf.db_sha256.data(), dbh_v->asBytes().data(), 32);
    std::memcpy(mf.account_sha256.data(), ach_v->asBytes().data(), 32);

    for (size_t i = 0; i < blbs_v->size(); ++i) {
        const auto& item = blbs_v->at(i);
        if (!item.isMap()) return makeError(ErrorCode::Format, "migration: invalid blob manifest entry");
        const auto* id_v  = item.find("blob_id");
        const auto* sz_v  = item.find("size");
        const auto* h_v   = item.find("sha256");
        if (!id_v || !id_v->isBytesOfSize(BlobId{}.size()) || !sz_v || !sz_v->isUnsigned() ||
            !h_v || !h_v->isBytesOfSize(32)) {
            return makeError(ErrorCode::Format, "migration: invalid blob manifest entry fields");
        }
        ManifestBlobEntry be;
        std::memcpy(be.blob_id.data(), id_v->asBytes().data(), be.blob_id.size());
        be.size_bytes = sz_v->asUnsigned();
        std::memcpy(be.sha256.data(), h_v->asBytes().data(), 32);
        mf.blobs.push_back(be);
    }
    return mf;
}

Result<std::vector<uint8_t>> sealStreamChunk(ByteView key, const std::array<uint8_t, 12>& base_nonce,
                                             const crypto::Sha256Digest& context_hash, uint64_t seq,
                                             ByteView plaintext, bool is_final) {
    if (plaintext.size() > kMigrationChunkPlainBytes) {
        return makeError(ErrorCode::InvalidArgument, "migration: chunk exceeds 64 KiB");
    }
    const auto nonce = deriveChunkNonce(base_nonce, seq);
    const auto aad   = makeChunkAad(context_hash, seq, is_final);

    auto ct_res = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, key, nonce, aad, plaintext);
    if (!ct_res.ok()) return ct_res.error();
    const auto& ct = ct_res.value();

    auto ct_hash = crypto::sha256(ct);
    if (!ct_hash.ok()) return ct_hash.error();

    std::vector<uint8_t> wire;
    wire.reserve(kChunkWireOverhead + plaintext.size());
    appendBe64(wire, seq);
    wire.push_back(is_final ? 1u : 0u);
    appendBe32(wire, static_cast<uint32_t>(plaintext.size()));
    wire.insert(wire.end(), ct.begin(), ct.end());
    wire.insert(wire.end(), ct_hash.value().begin(), ct_hash.value().end());
    return wire;
}

Result<DecryptedMigrationChunk> openStreamChunk(ByteView key, const std::array<uint8_t, 12>& base_nonce,
                                                const crypto::Sha256Digest& context_hash, uint64_t expected_seq,
                                                ByteView wire_chunk) {
    if (wire_chunk.size() < kChunkWireOverhead) {
        return makeError(ErrorCode::Format, "migration: chunk too short");
    }
    const uint64_t seq       = readBe64(wire_chunk.data());
    const uint8_t  fin_byte  = wire_chunk[8];
    const uint32_t plain_len = readBe32(wire_chunk.data() + 9);
    if (seq != expected_seq) {
        return makeError(ErrorCode::VerificationFailed, "migration: chunk sequence mismatch");
    }
    if (fin_byte != 0u && fin_byte != 1u) {
        return makeError(ErrorCode::Format, "migration: invalid chunk final flag");
    }
    if (plain_len > kMigrationChunkPlainBytes) {
        return makeError(ErrorCode::Format, "migration: chunk plain_len exceeds 64 KiB");
    }
    const size_t expected_wire_len = kChunkWireOverhead + static_cast<size_t>(plain_len);
    if (wire_chunk.size() != expected_wire_len) {
        return makeError(ErrorCode::Format, "migration: chunk wire length mismatch");
    }

    const bool     is_final = (fin_byte == 1u);
    const ByteView ct_tag   = wire_chunk.subspan(13, static_cast<size_t>(plain_len) + crypto::kAeadTagSize);
    const ByteView sha_wire = wire_chunk.subspan(13 + ct_tag.size(), crypto::kSha256Size);

    auto computed_hash = crypto::sha256(ct_tag);
    if (!computed_hash.ok()) return computed_hash.error();
    if (!crypto::constantTimeEqual(computed_hash.value(), sha_wire)) {
        return makeError(ErrorCode::VerificationFailed, "migration: chunk SHA-256 mismatch");
    }

    const auto nonce = deriveChunkNonce(base_nonce, seq);
    const auto aad   = makeChunkAad(context_hash, seq, is_final);
    auto pt = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key, nonce, aad, ct_tag);
    if (!pt.ok()) {
        return makeError(ErrorCode::VerificationFailed, "migration: chunk AEAD authentication failed");
    }

    DecryptedMigrationChunk out;
    out.plaintext = std::move(pt.value());
    out.is_final  = is_final;
    return out;
}

// Streamovany zapisovac 64 KiB chunku do souboru .apbackup.
class ChunkedBackupWriter {
public:
    ChunkedBackupWriter(std::FILE* fp, ByteView key, std::array<uint8_t, 12> base_nonce,
                        crypto::Sha256Digest header_hash)
        : fp_(fp), key_(key), base_nonce_(base_nonce), header_hash_(header_hash) {
        buf_.reserve(kMigrationChunkPlainBytes);
    }

    ~ChunkedBackupWriter() {
        if (!buf_.empty()) {
            crypto::secureZero(buf_.data(), buf_.size());
        }
    }

    Status write(ByteView data) {
        size_t pos = 0;
        while (pos < data.size()) {
            const size_t space = kMigrationChunkPlainBytes - buf_.size();
            const size_t take  = std::min(space, data.size() - pos);
            buf_.insert(buf_.end(), data.data() + pos, data.data() + pos + take);
            pos += take;
            if (buf_.size() == kMigrationChunkPlainBytes) {
                if (const Status st = flushChunk(false); !st.ok()) return st;
            }
        }
        return okStatus();
    }

    Status finish() {
        return flushChunk(true);
    }

private:
    Status flushChunk(bool is_final) {
        auto wire = sealStreamChunk(key_, base_nonce_, header_hash_, seq_, buf_, is_final);
        if (!buf_.empty()) {
            crypto::secureZero(buf_.data(), buf_.size());
            buf_.clear();
        }
        if (!wire.ok()) return wire.error();
        if (std::fwrite(wire.value().data(), 1, wire.value().size(), fp_) != wire.value().size()) {
            return makeError(ErrorCode::Io, "migration: failed to write encrypted chunk");
        }
        ++seq_;
        return okStatus();
    }

    std::FILE*              fp_ = nullptr;
    ByteView                key_;
    std::array<uint8_t, 12> base_nonce_{};
    crypto::Sha256Digest    header_hash_{};
    std::vector<uint8_t>    buf_;
    uint64_t                seq_ = 0;
};

// Streamovany cteci proud 64 KiB chunku ze souboru .apbackup.
class ChunkedBackupReader {
public:
    ChunkedBackupReader(std::FILE* fp, ByteView key, std::array<uint8_t, 12> base_nonce,
                        crypto::Sha256Digest header_hash)
        : fp_(fp), key_(key), base_nonce_(base_nonce), header_hash_(header_hash) {}

    ~ChunkedBackupReader() {
        if (!buf_.empty()) {
            crypto::secureZero(buf_.data(), buf_.size());
        }
    }

    Status readExact(uint8_t* dst, size_t len) {
        size_t done = 0;
        while (done < len) {
            if (buf_pos_ >= buf_.size()) {
                if (eof_) {
                    return makeError(ErrorCode::Format, "migration: unexpected end of backup stream");
                }
                if (const Status st = readNextChunk(); !st.ok()) return st;
                if (buf_.empty() && eof_) {
                    return makeError(ErrorCode::Format, "migration: unexpected end of backup stream");
                }
            }
            const size_t avail = buf_.size() - buf_pos_;
            const size_t take  = std::min(avail, len - done);
            std::memcpy(dst + done, buf_.data() + buf_pos_, take);
            buf_pos_ += take;
            done += take;
        }
        return okStatus();
    }

    Status verifyEof() {
        if (buf_pos_ < buf_.size()) {
            return makeError(ErrorCode::Format, "migration: trailing bytes in backup stream");
        }
        if (!eof_) {
            if (const Status st = readNextChunk(); !st.ok()) return st;
            if (!eof_ || buf_pos_ < buf_.size()) {
                return makeError(ErrorCode::Format, "migration: expected final chunk");
            }
        }
        // Zkontrolujeme, ze za finalnim chunkem nejsou zadne prebytecne bajty v souboru.
        uint8_t extra = 0;
        if (std::fread(&extra, 1, 1, fp_) != 0) {
            return makeError(ErrorCode::Format, "migration: trailing data after final chunk");
        }
        return okStatus();
    }

private:
    Status readNextChunk() {
        if (!buf_.empty()) {
            crypto::secureZero(buf_.data(), buf_.size());
            buf_.clear();
            buf_pos_ = 0;
        }
        std::array<uint8_t, 13> hdr{};
        if (std::fread(hdr.data(), 1, hdr.size(), fp_) != hdr.size()) {
            return makeError(ErrorCode::Format, "migration: truncated chunk header");
        }
        const uint32_t plain_len = readBe32(hdr.data() + 9);
        if (plain_len > kMigrationChunkPlainBytes) {
            return makeError(ErrorCode::Format, "migration: invalid chunk length");
        }
        const size_t rest_len = static_cast<size_t>(plain_len) + crypto::kAeadTagSize + crypto::kSha256Size;
        std::vector<uint8_t> wire(hdr.size() + rest_len);
        std::memcpy(wire.data(), hdr.data(), hdr.size());
        if (std::fread(wire.data() + hdr.size(), 1, rest_len, fp_) != rest_len) {
            return makeError(ErrorCode::Format, "migration: truncated chunk body");
        }

        auto dec = openStreamChunk(key_, base_nonce_, header_hash_, seq_, wire);
        if (!dec.ok()) return dec.error();
        ++seq_;
        eof_ = dec.value().is_final;
        buf_.assign(dec.value().plaintext.data(), dec.value().plaintext.data() + dec.value().plaintext.size());
        crypto::secureZero(dec.value().plaintext.data(), dec.value().plaintext.size());
        buf_pos_ = 0;
        return okStatus();
    }

    std::FILE*              fp_ = nullptr;
    ByteView                key_;
    std::array<uint8_t, 12> base_nonce_{};
    crypto::Sha256Digest    header_hash_{};
    std::vector<uint8_t>    buf_;
    size_t                  buf_pos_ = 0;
    uint64_t                seq_ = 0;
    bool                    eof_ = false;
};

}  // namespace

Status exportApBackup(ChatStoreV2& store, BlobStoreV2* blob_store, const MigrationAccountData& account,
                      std::string_view passphrase, const std::string& out_file_path,
                      BackupExportOptions options) {
    if (out_file_path.empty()) {
        return makeError(ErrorCode::InvalidArgument, "migration: out_file_path is empty");
    }
    if (passphrase.size() < kMinBackupPassphraseBytes) {
        return makeError(ErrorCode::InvalidArgument, "migration: passphrase must be at least 12 characters");
    }

    // 1. Atomicky snapshot DB (v RAM jako SecretBytes, nikdy plaintext na disku).
    auto db_snap_res = store.exportPlaintextBackup();
    if (!db_snap_res.ok()) return db_snap_res.error();
    crypto::SecretBytes db_bytes = std::move(db_snap_res.value());
    auto wipe_db = [&]() noexcept {
        if (!db_bytes.empty()) crypto::secureZero(db_bytes.data(), db_bytes.size());
    };

    auto db_hash = crypto::sha256(db_bytes.view());
    if (!db_hash.ok()) {
        wipe_db();
        return db_hash.error();
    }

    // 2. Zakodovani uctu, relay pinu a nastaveni do CBOR.
    std::vector<uint8_t> account_cbor = encodeAccountDataCbor(account);
    auto wipe_acc = [&]() noexcept {
        if (!account_cbor.empty()) crypto::secureZero(account_cbor.data(), account_cbor.size());
    };
    auto acc_hash = crypto::sha256(account_cbor);
    if (!acc_hash.ok()) {
        wipe_db();
        wipe_acc();
        return acc_hash.error();
    }

    // 3. Priprava manifestu (vcetne volitelnych blobu s SHA-256).
    BackupManifest mf;
    mf.db_size        = db_bytes.size();
    mf.db_sha256      = db_hash.value();
    mf.account_size   = account_cbor.size();
    mf.account_sha256 = acc_hash.value();

    if (options.include_blobs && blob_store != nullptr) {
        auto ids_res = blob_store->listBlobIds();
        if (!ids_res.ok()) {
            wipe_db();
            wipe_acc();
            return ids_res.error();
        }
        std::vector<uint8_t> read_buf(kMigrationChunkPlainBytes);
        for (const BlobId& bid : ids_res.value()) {
            auto sz_res = blob_store->blobPlainSize(bid);
            if (!sz_res.ok()) {
                crypto::secureZero(read_buf.data(), read_buf.size());
                wipe_db();
                wipe_acc();
                return sz_res.error();
            }
            Sha256CtxGuard sha;
            mbedtls_sha256_starts(&sha.ctx, 0);
            uint64_t off = 0;
            while (off < sz_res.value()) {
                const size_t want = static_cast<size_t>(std::min<uint64_t>(read_buf.size(), sz_res.value() - off));
                auto rd = blob_store->readAt(bid, off, std::span<uint8_t>(read_buf.data(), want));
                if (!rd.ok() || rd.value() != want) {
                    crypto::secureZero(read_buf.data(), read_buf.size());
                    wipe_db();
                    wipe_acc();
                    return rd.ok() ? makeError(ErrorCode::Io, "migration: short blob read") : rd.error();
                }
                mbedtls_sha256_update(&sha.ctx, read_buf.data(), want);
                off += want;
            }
            ManifestBlobEntry entry;
            entry.blob_id    = bid;
            entry.size_bytes = sz_res.value();
            mbedtls_sha256_finish(&sha.ctx, entry.sha256.data());
            mf.blobs.push_back(entry);
        }
        crypto::secureZero(read_buf.data(), read_buf.size());
    }

    std::vector<uint8_t> manifest_cbor = encodeManifestCbor(mf);
    auto manifest_hash = crypto::sha256(manifest_cbor);
    if (!manifest_hash.ok()) {
        wipe_db();
        wipe_acc();
        return manifest_hash.error();
    }

    // 4. Hlavicka .apbackup (51 B) + KDF.
    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, 12> base_nonce{};
    if (const Status st = crypto::randomBytes(salt); !st.ok()) {
        wipe_db();
        wipe_acc();
        return st;
    }
    if (const Status st = crypto::randomBytes(base_nonce); !st.ok()) {
        wipe_db();
        wipe_acc();
        return st;
    }

    std::vector<uint8_t> header;
    header.reserve(kMigrationHeaderBytes);
    header.insert(header.end(), kBackupMagic.begin(), kBackupMagic.end());
    header.push_back(kKdfIdPbkdf2Hkdf);
    header.push_back(kAeadIdAes256Gcm);
    appendBe32(header, options.kdf_mem_kib);
    appendBe32(header, options.kdf_iterations);
    appendBe32(header, options.kdf_parallelism);
    header.push_back((options.include_blobs && !mf.blobs.empty()) ? kFlagIncludeBlobs : 0u);
    header.insert(header.end(), salt.begin(), salt.end());
    header.insert(header.end(), base_nonce.begin(), base_nonce.end());

    auto header_hash = crypto::sha256(header);
    if (!header_hash.ok()) {
        wipe_db();
        wipe_acc();
        return header_hash.error();
    }
    auto key_res = deriveBackupKey(passphrase, salt, options.kdf_iterations, header);
    if (!key_res.ok()) {
        wipe_db();
        wipe_acc();
        return key_res.error();
    }
    crypto::SecretBytes key = std::move(key_res.value());

    // 5. Zapis do docasneho souboru + atomicky rename.
    std::error_code ec;
    const fs::path out_path(out_file_path);
    if (out_path.has_parent_path() && !out_path.parent_path().empty()) {
        fs::create_directories(out_path.parent_path(), ec);
    }
    const std::string tmp_path = out_file_path + ".tmp";
    {
        FileGuard fg(std::fopen(tmp_path.c_str(), "wb"));
        if (fg.fp == nullptr) {
            wipe_db();
            wipe_acc();
            return makeError(ErrorCode::Io, "migration: cannot open output .apbackup file");
        }
        if (std::fwrite(header.data(), 1, header.size(), fg.fp) != header.size()) {
            wipe_db();
            wipe_acc();
            return makeError(ErrorCode::Io, "migration: failed to write header");
        }

        ChunkedBackupWriter writer(fg.fp, key.view(), base_nonce, header_hash.value());
        std::vector<uint8_t> mf_prefix;
        appendBe32(mf_prefix, static_cast<uint32_t>(manifest_cbor.size()));

        Status st = writer.write(mf_prefix);
        if (st.ok()) st = writer.write(manifest_cbor);
        if (st.ok()) st = writer.write(manifest_hash.value());
        if (st.ok()) st = writer.write(db_bytes.view());
        if (st.ok()) st = writer.write(account_cbor);

        if (st.ok() && !mf.blobs.empty() && blob_store != nullptr) {
            std::vector<uint8_t> read_buf(kMigrationChunkPlainBytes);
            for (const auto& be : mf.blobs) {
                uint64_t off = 0;
                while (off < be.size_bytes) {
                    const size_t want = static_cast<size_t>(std::min<uint64_t>(read_buf.size(), be.size_bytes - off));
                    auto rd = blob_store->readAt(be.blob_id, off, std::span<uint8_t>(read_buf.data(), want));
                    if (!rd.ok() || rd.value() != want) {
                        st = rd.ok() ? makeError(ErrorCode::Io, "migration: short blob read during export")
                                     : rd.error();
                        break;
                    }
                    st = writer.write(ByteView(read_buf.data(), want));
                    if (!st.ok()) break;
                    off += want;
                }
                if (!st.ok()) break;
            }
            crypto::secureZero(read_buf.data(), read_buf.size());
        }

        if (st.ok()) st = writer.finish();
        if (!st.ok()) {
            wipe_db();
            wipe_acc();
            fs::remove(tmp_path, ec);
            return st;
        }

        std::fflush(fg.fp);
#if !defined(_WIN32)
        (void)::fsync(fileno(fg.fp));
        (void)::chmod(tmp_path.c_str(), 0600);
#endif
    }

    wipe_db();
    wipe_acc();
    crypto::secureZero(key.data(), key.size());

    fs::rename(tmp_path, out_file_path, ec);
    if (ec) {
        fs::remove(tmp_path, ec);
        return makeError(ErrorCode::Io, "migration: atomic rename of .apbackup failed");
    }
    return okStatus();
}

Result<BackupImportResult> importApBackup(const std::string& in_file_path, std::string_view passphrase,
                                          ChatStoreV2& dest_store, BlobStoreV2* dest_blob_store) {
    if (in_file_path.empty()) {
        return makeError(ErrorCode::InvalidArgument, "migration: in_file_path is empty");
    }
    if (passphrase.size() < kMinBackupPassphraseBytes) {
        return makeError(ErrorCode::InvalidArgument, "migration: passphrase must be at least 12 characters");
    }

    FileGuard fg(std::fopen(in_file_path.c_str(), "rb"));
    if (fg.fp == nullptr) {
        return makeError(ErrorCode::NotFound, "migration: .apbackup file not found");
    }

    std::array<uint8_t, kMigrationHeaderBytes> header{};
    if (std::fread(header.data(), 1, header.size(), fg.fp) != header.size()) {
        return makeError(ErrorCode::Format, "migration: truncated .apbackup header");
    }
    if (std::memcmp(header.data(), kBackupMagic.data(), kBackupMagic.size()) != 0) {
        return makeError(ErrorCode::Format, "migration: invalid .apbackup magic");
    }
    const uint8_t  kdf_id   = header[8];
    const uint8_t  aead_id  = header[9];
    const uint32_t kdf_iter = readBe32(header.data() + 14);
    if (kdf_id != kKdfIdPbkdf2Hkdf || aead_id != kAeadIdAes256Gcm || kdf_iter == 0) {
        return makeError(ErrorCode::Unsupported, "migration: unsupported .apbackup KDF/AEAD");
    }
    const ByteView salt(header.data() + 23, 16);
    std::array<uint8_t, 12> base_nonce{};
    std::memcpy(base_nonce.data(), header.data() + 39, 12);

    auto header_hash = crypto::sha256(header);
    if (!header_hash.ok()) return header_hash.error();

    auto key_res = deriveBackupKey(passphrase, salt, kdf_iter, header);
    if (!key_res.ok()) return key_res.error();
    crypto::SecretBytes key = std::move(key_res.value());
    auto wipe_key = [&]() noexcept {
        if (!key.empty()) crypto::secureZero(key.data(), key.size());
    };

    ChunkedBackupReader reader(fg.fp, key.view(), base_nonce, header_hash.value());

    // 1. Nacteni a overeni SHA-256 manifestu.
    std::array<uint8_t, 4> mf_len_buf{};
    if (const Status st = reader.readExact(mf_len_buf.data(), mf_len_buf.size()); !st.ok()) {
        wipe_key();
        return st;
    }
    const uint32_t mf_len = readBe32(mf_len_buf.data());
    if (mf_len == 0 || mf_len > 16u * 1024u * 1024u) {
        wipe_key();
        return makeError(ErrorCode::Format, "migration: invalid manifest size");
    }
    std::vector<uint8_t> mf_bytes(mf_len);
    if (const Status st = reader.readExact(mf_bytes.data(), mf_bytes.size()); !st.ok()) {
        wipe_key();
        return st;
    }
    crypto::Sha256Digest mf_sha_wire{};
    if (const Status st = reader.readExact(mf_sha_wire.data(), mf_sha_wire.size()); !st.ok()) {
        wipe_key();
        return st;
    }
    auto mf_sha_calc = crypto::sha256(mf_bytes);
    if (!mf_sha_calc.ok() || !crypto::constantTimeEqual(mf_sha_calc.value(), mf_sha_wire)) {
        wipe_key();
        return makeError(ErrorCode::VerificationFailed, "migration: manifest SHA-256 mismatch");
    }

    auto mf_res = decodeManifestCbor(mf_bytes);
    if (!mf_res.ok()) {
        wipe_key();
        return mf_res.error();
    }
    const BackupManifest& mf = mf_res.value();

    // 2. Nacteni a SHA-256 overeni SQLite snapshotu.
    crypto::SecretBytes db_bytes(static_cast<size_t>(mf.db_size));
    if (const Status st = reader.readExact(db_bytes.data(), db_bytes.size()); !st.ok()) {
        crypto::secureZero(db_bytes.data(), db_bytes.size());
        wipe_key();
        return st;
    }
    auto db_sha_calc = crypto::sha256(db_bytes.view());
    if (!db_sha_calc.ok() || !crypto::constantTimeEqual(db_sha_calc.value(), mf.db_sha256)) {
        crypto::secureZero(db_bytes.data(), db_bytes.size());
        wipe_key();
        return makeError(ErrorCode::VerificationFailed, "migration: DB snapshot SHA-256 mismatch");
    }

    // 3. Nacteni a SHA-256 overeni account CBOR.
    crypto::SecretBytes acc_bytes(static_cast<size_t>(mf.account_size));
    if (const Status st = reader.readExact(acc_bytes.data(), acc_bytes.size()); !st.ok()) {
        crypto::secureZero(db_bytes.data(), db_bytes.size());
        crypto::secureZero(acc_bytes.data(), acc_bytes.size());
        wipe_key();
        return st;
    }
    auto acc_sha_calc = crypto::sha256(acc_bytes.view());
    if (!acc_sha_calc.ok() || !crypto::constantTimeEqual(acc_sha_calc.value(), mf.account_sha256)) {
        crypto::secureZero(db_bytes.data(), db_bytes.size());
        crypto::secureZero(acc_bytes.data(), acc_bytes.size());
        wipe_key();
        return makeError(ErrorCode::VerificationFailed, "migration: account CBOR SHA-256 mismatch");
    }
    auto acc_res = decodeAccountDataCbor(acc_bytes.view());
    crypto::secureZero(acc_bytes.data(), acc_bytes.size());
    if (!acc_res.ok()) {
        crypto::secureZero(db_bytes.data(), db_bytes.size());
        wipe_key();
        return acc_res.error();
    }

    // 4. Import a re-sifrovani DB pod novym master_key Telefonu B.
    if (const Status st = dest_store.importPlaintextBackup(db_bytes.view()); !st.ok()) {
        crypto::secureZero(db_bytes.data(), db_bytes.size());
        acc_res.value().secureWipe();
        wipe_key();
        return st;
    }
    crypto::secureZero(db_bytes.data(), db_bytes.size());

    // 5. Streamovany import a re-sifrovani blobu do dest_blob_store (48 KiB bloky + SHA-256 overeni).
    size_t blobs_imported = 0;
    if (!mf.blobs.empty()) {
        std::vector<uint8_t> block_buf(kBlobChunkPlainBytes);
        for (const auto& be : mf.blobs) {
            if (dest_blob_store == nullptr) {
                // Preskocime data blobu, pokud cilove uloziste neni predano.
                uint64_t rem = be.size_bytes;
                while (rem > 0) {
                    const size_t take = static_cast<size_t>(std::min<uint64_t>(block_buf.size(), rem));
                    if (const Status st = reader.readExact(block_buf.data(), take); !st.ok()) {
                        crypto::secureZero(block_buf.data(), block_buf.size());
                        acc_res.value().secureWipe();
                        wipe_key();
                        return st;
                    }
                    rem -= take;
                }
                continue;
            }
            if (be.size_bytes == 0) {
                if (const Status st = dest_blob_store->writeChunk(be.blob_id, 0, ByteView{}, true); !st.ok()) {
                    crypto::secureZero(block_buf.data(), block_buf.size());
                    acc_res.value().secureWipe();
                    wipe_key();
                    return st;
                }
            } else {
                uint64_t off = 0;
                while (off < be.size_bytes) {
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(kBlobChunkPlainBytes, be.size_bytes - off));
                    if (const Status st = reader.readExact(block_buf.data(), take); !st.ok()) {
                        crypto::secureZero(block_buf.data(), block_buf.size());
                        acc_res.value().secureWipe();
                        wipe_key();
                        return st;
                    }
                    const bool is_final = (off + take >= be.size_bytes);
                    if (const Status st = dest_blob_store->writeChunk(
                            be.blob_id, off, ByteView(block_buf.data(), take), is_final);
                        !st.ok()) {
                        crypto::secureZero(block_buf.data(), block_buf.size());
                        acc_res.value().secureWipe();
                        wipe_key();
                        return st;
                    }
                    off += take;
                }
            }
            if (const Status st = dest_blob_store->finalizeBlob(be.blob_id, be.sha256); !st.ok()) {
                crypto::secureZero(block_buf.data(), block_buf.size());
                acc_res.value().secureWipe();
                wipe_key();
                return st;
            }
            ++blobs_imported;
        }
        crypto::secureZero(block_buf.data(), block_buf.size());
    }

    if (const Status st = reader.verifyEof(); !st.ok()) {
        acc_res.value().secureWipe();
        wipe_key();
        return st;
    }

    wipe_key();

    BackupImportResult out;
    out.account           = std::move(acc_res.value());
    out.blobs_imported    = blobs_imported;
    out.db_bytes_restored = mf.db_size;
    return out;
}

// =================================================================================================
// P2P Wi-Fi Noise PSK kanal
// =================================================================================================

Result<crypto::SecretBytes> generateMigrationPsk() {
    return crypto::randomSecret(kMigrationPskBytes);
}

Result<MigrationPskChannel> MigrationPskChannel::create(ByteView psk, ByteView local_ephemeral_priv,
                                                        const crypto::X25519PublicKey& local_ephemeral_pub,
                                                        const crypto::X25519PublicKey& remote_ephemeral_pub,
                                                        bool is_initiator) {
    if (psk.size() != kMigrationPskBytes) {
        return makeError(ErrorCode::InvalidArgument, "migration_psk: PSK must be 32 bytes");
    }
    auto dh_res = crypto::x25519SharedSecret(local_ephemeral_priv, remote_ephemeral_pub);
    if (!dh_res.ok()) return dh_res.error();
    crypto::SecretBytes dh = std::move(dh_res.value());

    // Kanonicky transcript: "apchat-migration-psk/1" || pub_init || pub_resp.
    const auto& pub_init = is_initiator ? local_ephemeral_pub : remote_ephemeral_pub;
    const auto& pub_resp = is_initiator ? remote_ephemeral_pub : local_ephemeral_pub;

    constexpr std::string_view kDomain = "apchat-migration-psk/1";
    std::vector<uint8_t> transcript;
    transcript.reserve(kDomain.size() + 64);
    transcript.insert(transcript.end(), kDomain.begin(), kDomain.end());
    transcript.insert(transcript.end(), pub_init.begin(), pub_init.end());
    transcript.insert(transcript.end(), pub_resp.begin(), pub_resp.end());

    auto t_hash = crypto::sha256(transcript);
    if (!t_hash.ok()) {
        crypto::secureZero(dh.data(), dh.size());
        return t_hash.error();
    }

    // IKM = dh || psk (64 B), salt = psk (32 B).
    crypto::SecretBytes ikm(dh.size() + psk.size());
    std::memcpy(ikm.data(), dh.data(), dh.size());
    std::memcpy(ikm.data() + dh.size(), psk.data(), psk.size());
    crypto::secureZero(dh.data(), dh.size());

    auto deriveDir = [&](std::string_view label) -> Result<crypto::SecretBytes> {
        std::vector<uint8_t> info;
        info.reserve(label.size() + t_hash.value().size());
        info.insert(info.end(), label.begin(), label.end());
        info.insert(info.end(), t_hash.value().begin(), t_hash.value().end());
        return crypto::hkdfSha256(psk, ikm.view(), info, 32 + 12);
    };

    auto k_i2r = deriveDir("i2r");
    auto k_r2i = deriveDir("r2i");
    crypto::secureZero(ikm.data(), ikm.size());
    if (!k_i2r.ok()) return k_i2r.error();
    if (!k_r2i.ok()) return k_r2i.error();

    MigrationPskChannel ch;
    ch.transcript_hash_ = t_hash.value();
    auto& tx_mat = is_initiator ? k_i2r.value() : k_r2i.value();
    auto& rx_mat = is_initiator ? k_r2i.value() : k_i2r.value();

    ch.tx_key_ = crypto::SecretBytes(ByteView(tx_mat.data(), 32));
    ch.rx_key_ = crypto::SecretBytes(ByteView(rx_mat.data(), 32));
    std::memcpy(ch.tx_base_nonce_.data(), tx_mat.data() + 32, 12);
    std::memcpy(ch.rx_base_nonce_.data(), rx_mat.data() + 32, 12);

    crypto::secureZero(k_i2r.value().data(), k_i2r.value().size());
    crypto::secureZero(k_r2i.value().data(), k_r2i.value().size());
    return ch;
}

MigrationPskChannel::~MigrationPskChannel() {
    wipeKeys();
}

MigrationPskChannel::MigrationPskChannel(MigrationPskChannel&& other) noexcept
    : tx_key_(std::move(other.tx_key_)),
      rx_key_(std::move(other.rx_key_)),
      tx_base_nonce_(other.tx_base_nonce_),
      rx_base_nonce_(other.rx_base_nonce_),
      transcript_hash_(other.transcript_hash_),
      tx_seq_(other.tx_seq_),
      rx_seq_(other.rx_seq_),
      tx_finished_(other.tx_finished_),
      rx_finished_(other.rx_finished_) {
    crypto::secureZero(other.tx_base_nonce_.data(), other.tx_base_nonce_.size());
    crypto::secureZero(other.rx_base_nonce_.data(), other.rx_base_nonce_.size());
}

MigrationPskChannel& MigrationPskChannel::operator=(MigrationPskChannel&& other) noexcept {
    if (this != &other) {
        wipeKeys();
        tx_key_          = std::move(other.tx_key_);
        rx_key_          = std::move(other.rx_key_);
        tx_base_nonce_   = other.tx_base_nonce_;
        rx_base_nonce_   = other.rx_base_nonce_;
        transcript_hash_ = other.transcript_hash_;
        tx_seq_          = other.tx_seq_;
        rx_seq_          = other.rx_seq_;
        tx_finished_     = other.tx_finished_;
        rx_finished_     = other.rx_finished_;
        crypto::secureZero(other.tx_base_nonce_.data(), other.tx_base_nonce_.size());
        crypto::secureZero(other.rx_base_nonce_.data(), other.rx_base_nonce_.size());
    }
    return *this;
}

void MigrationPskChannel::wipeKeys() noexcept {
    if (!tx_key_.empty()) {
        crypto::secureZero(tx_key_.data(), tx_key_.size());
        tx_key_ = crypto::SecretBytes{};
    }
    if (!rx_key_.empty()) {
        crypto::secureZero(rx_key_.data(), rx_key_.size());
        rx_key_ = crypto::SecretBytes{};
    }
    crypto::secureZero(tx_base_nonce_.data(), tx_base_nonce_.size());
    crypto::secureZero(rx_base_nonce_.data(), rx_base_nonce_.size());
}

Result<std::vector<uint8_t>> MigrationPskChannel::sealChunk(ByteView plaintext, bool is_final) {
    if (tx_finished_) {
        return makeError(ErrorCode::InvalidArgument, "migration_psk: channel already finished");
    }
    if (tx_key_.size() != 32) {
        return makeError(ErrorCode::Internal, "migration_psk: uninitialized tx_key");
    }
    auto res = sealStreamChunk(tx_key_.view(), tx_base_nonce_, transcript_hash_, tx_seq_, plaintext, is_final);
    if (!res.ok()) return res.error();
    ++tx_seq_;
    if (is_final) tx_finished_ = true;
    return res;
}

Result<DecryptedMigrationChunk> MigrationPskChannel::openChunk(ByteView wire_chunk) {
    if (rx_finished_) {
        return makeError(ErrorCode::InvalidArgument, "migration_psk: channel already received final chunk");
    }
    if (rx_key_.size() != 32) {
        return makeError(ErrorCode::Internal, "migration_psk: uninitialized rx_key");
    }
    auto res = openStreamChunk(rx_key_.view(), rx_base_nonce_, transcript_hash_, rx_seq_, wire_chunk);
    if (!res.ok()) return res.error();
    ++rx_seq_;
    if (res.value().is_final) rx_finished_ = true;
    return res;
}

}  // namespace apchat::v2
